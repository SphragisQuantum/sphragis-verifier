// The chain as one line of blocks from the genesis: every header rule, every payment rule, the balances, the key
// rules and the reserve. A block is checked completely before the next one; a refused block changes nothing.
use std::collections::{HashMap, HashSet};

use num_bigint::BigUint;

use crate::block::{decode_block, scrypt_hash, Block, Header};
use crate::bytes::{hex, Hash};
use crate::difficulty::{next_target, work_of};
use crate::payment::{size_of, Kind, Payment};
use crate::randomx::RandomX;
use crate::rules::{min_fee, Keys, Network, Pow, MAX_AHEAD, MEDIAN_BLOCKS, REWARD_WAIT};

#[derive(Clone, Debug)]
pub struct Entry {
    pub id: Hash,
    pub height: u64,
    pub time: u64,
    pub miner: Hash,
    pub difficulty: BigUint,
    pub work: BigUint,
    pub reward: u128, // the scheduled reward plus the reserve's rest share, without fees
    pub fees: u128,
    pub size: usize,
    pub released: u128, // coins this block released from the reserve
}

impl Entry {
    pub fn genesis(network: &Network) -> Entry {
        let zero = BigUint::from(0u8);
        Entry { id: network.genesis, height: 0, time: network.start_time, miner: [0; 32], difficulty: zero.clone(), work: zero, reward: 0, fees: 0, size: 0, released: 0 }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Account {
    pub balance: u128, // without rewards that are still waiting
    pub nonce: u64,
    pub keys: Vec<Keys>, // every key pair the account used, oldest first, from its first payment on
}

#[derive(Clone, Debug)]
pub struct Waiting {
    pub id: Hash,
    pub set: u32,
    pub signers: Vec<Keys>,
    pub at: u64, // the first block it is in force for
}

#[derive(Clone, Debug)]
pub struct ReserveState {
    pub released: u128,
    pub deposits: HashSet<String>,
    pub set: u32,
    pub signers: Vec<Keys>,
    pub waiting: Option<Waiting>,
    pub changes: Vec<Hash>,
}

#[derive(Clone)]
pub struct Chain {
    pub network: Network,
    pub entries: Vec<Entry>, // by height, from the genesis
    pub accounts: HashMap<Hash, Account>,
    pub reserve: Option<ReserveState>,
    pub signatures_checked: u64,
    pub payments_checked: u64,
    pub skip_work: bool, // for the self-test and unit tests only: leaves out the proof of work
}

// What a block changes, worked out before anything is kept.
struct Pending<'a> {
    chain: &'a Chain,
    changed: HashMap<Hash, Account>,
}
impl Pending<'_> {
    fn get(&self, address: &Hash) -> Account {
        self.changed.get(address).or_else(|| self.chain.accounts.get(address)).cloned().unwrap_or_default()
    }
    fn give(&mut self, address: Hash, amount: u128) {
        let mut account = self.get(&address);
        account.balance += amount;
        self.changed.insert(address, account);
    }
}

// The reserve as a block starts, with what the block adds so far.
struct BlockReserve {
    state: ReserveState,
    recent: u128, // released in the blocks before this one that count for the daily limit
    added: HashSet<String>,
    block: u128,
}

// The key rules. Returns the keys that must have signed, the account's keys after the item, and its generation.
pub fn key_rules(p: &Payment, account: &Account) -> Result<(Keys, Vec<Keys>, u32), String> {
    let mut keys = account.keys.clone();
    let signer = match (&p.carried, account.keys.last()) {
        (Some(own), Some(current)) if own != current => return Err("signed with keys this account no longer uses".into()),
        (Some(_), Some(current)) => current.clone(),
        (Some(own), None) => {
            keys = vec![own.clone()]; // the first payment stores the keys
            own.clone()
        }
        (None, Some(current)) => current.clone(),
        (None, None) => return Err("this account's keys aren't on the chain yet, so its first payment must carry them".into()),
    };
    let generation = (keys.len() - 1) as u32;
    if p.kind == Kind::KeyChange {
        if p.generation != generation {
            return Err(format!("a key change for key generation {}, but the account is on {generation}", p.generation));
        }
        let next = p.new_keys.clone().unwrap();
        if keys.contains(&next) {
            return Err("a key change to keys this account used before".into());
        }
        keys.push(next);
    }
    Ok((signer, keys, generation))
}

impl Chain {
    pub fn new(network: Network) -> Chain {
        let reserve = network.reserve.as_ref().map(|r| ReserveState { released: 0, deposits: HashSet::new(), set: 0, signers: r.signers.clone(), waiting: None, changes: vec![] });
        Chain { entries: vec![Entry::genesis(&network)], network, accounts: HashMap::new(), reserve, signatures_checked: 0, payments_checked: 0, skip_work: false }
    }

    pub fn tip(&self) -> &Entry {
        self.entries.last().unwrap()
    }

    // An account as the node's API shows it: `balance` includes the rewards still waiting, `spendable` doesn't.
    pub fn account(&self, address: &Hash) -> (u128, Account) {
        let account = self.accounts.get(address).cloned().unwrap_or_default();
        let from = (self.entries.len() as u64).saturating_sub(REWARD_WAIT - 1).max(1) as usize;
        let waiting: u128 = self.entries[from..].iter().filter(|e| &e.miner == address).map(|e| e.reward + e.fees).sum();
        (account.balance + waiting, account)
    }

    // One second after the middle of the last 11 blocks' times (the genesis counts, with the start time).
    pub fn earliest_time(&self) -> u64 {
        let mut times: Vec<u64> = self.entries.iter().rev().take(MEDIAN_BLOCKS).map(|e| e.time).collect();
        times.sort();
        times[times.len() / 2] + 1
    }

    // Checks and adds one block. `now` is the clock, for the rule on blocks too far ahead.
    pub fn add(&mut self, bytes: &[u8], now: u64, randomx: Option<&mut RandomX>) -> Result<&Entry, String> {
        let block = decode_block(bytes, &self.network)?;
        let mut entry = self.check_header(&block, now, randomx)?;
        entry.size = block.size;
        self.apply(entry, &block.payments)?;
        Ok(self.tip())
    }

    // Everything a header shows by itself: parent, height, time, checkpoint and proof of work.
    pub fn check_header(&self, block: &Block, now: u64, randomx: Option<&mut RandomX>) -> Result<Entry, String> {
        let Header { height, previous, time, miner, .. } = block.header;
        let tip = self.tip();
        if previous != tip.id || height != tip.height + 1 {
            return Err(format!("block {height} has the wrong height or parent"));
        }
        if time < self.earliest_time() {
            return Err(format!("block {height}'s time is too old (earlier than the middle of the last {MEDIAN_BLOCKS} blocks plus one second)"));
        }
        if let Some((_, id)) = self.network.checkpoints.iter().find(|(h, _)| *h == height) {
            if *id != hex(&block.id) {
                return Err(format!("block {height} is not the checkpoint block"));
            }
        }
        if time > now + MAX_AHEAD {
            return Err(format!("block {height}'s time is more than {MAX_AHEAD} seconds ahead of the clock"));
        }
        let target = next_target(&self.network, &self.entries, time);
        if !self.skip_work {
            let hash = match self.network.pow {
                Pow::Scrypt => scrypt_hash(&block.header_bytes),
                Pow::RandomX { .. } => {
                    let key = self.entries[self.network.randomx_key_height(height) as usize].id;
                    let rx = randomx.ok_or("a RandomX network needs RandomX")?;
                    BigUint::from_bytes_be(&rx.hash(&key, &block.header_bytes))
                }
            };
            if hash > target {
                return Err(format!("block {height} does not have enough work"));
            }
        }
        let difficulty = work_of(&target);
        Ok(Entry {
            id: block.id, height, time, miner, work: &tip.work + &difficulty, difficulty, reward: 0,
            fees: block.payments.iter().map(|p| p.fee).sum(), size: 0, released: 0,
        })
    }

    // The payments of a block on top of the tip, then its reward, all or nothing.
    pub fn apply(&mut self, mut entry: Entry, payments: &[Payment]) -> Result<(), String> {
        let height = entry.height;
        let mut reserve = self.reserve.as_ref().map(|state| self.block_reserve(state, height));
        let mut pending = Pending { chain: self, changed: HashMap::new() };
        let mut signatures = 0;
        for (n, p) in payments.iter().enumerate() {
            if matches!(p.kind, Kind::Release | Kind::SignerChange) {
                let reserve = reserve.as_mut().ok_or("this network has no reserve, so it takes no releases or signer changes")?;
                pending.chain.reserve_rules(p, n, height, reserve)?;
                signatures += 6;
                if p.kind == Kind::Release {
                    pending.give(p.to.unwrap(), p.amount);
                }
                continue;
            }
            let from = p.from.unwrap();
            let sender = pending.get(&from);
            if p.nonce != sender.nonce {
                return Err(format!("payment {}: the counter is {}, but the account's is {}", hex(&p.id), p.nonce, sender.nonce));
            }
            if p.expires != 0 && height > p.expires {
                return Err(format!("payment {}: expired at block {}", hex(&p.id), p.expires));
            }
            if sender.balance < p.amount + p.fee {
                return Err(format!("payment {}: the sender doesn't have enough coins", hex(&p.id)));
            }
            let (signer, keys, _) = key_rules(p, &sender).map_err(|e| format!("payment {}: {e}", hex(&p.id)))?;
            if !p.check(&signer) {
                return Err(format!("payment {}: a bad signature", hex(&p.id)));
            }
            signatures += 2;
            pending.changed.insert(from, Account { balance: sender.balance - p.amount - p.fee, nonce: sender.nonce + 1, keys });
            if p.amount > 0 {
                pending.give(p.to.unwrap(), p.amount);
            }
        }
        // The reward of the block REWARD_WAIT - 1 below is spendable from the next block on.
        if height >= REWARD_WAIT {
            let paid = &self.entries[(height - REWARD_WAIT + 1) as usize];
            pending.give(paid.miner, paid.reward + paid.fees);
        }
        let changed = pending.changed;
        entry.reward = self.network.reward_at(height) + self.network.rest_share(height, self.reserve.as_ref().map_or(0, |r| r.released));
        if let Some(BlockReserve { mut state, added, block, .. }) = reserve {
            state.released += block;
            state.deposits.extend(added);
            entry.released = block;
            self.reserve = Some(state);
        }
        self.accounts.extend(changed);
        self.signatures_checked += signatures;
        self.payments_checked += payments.len() as u64;
        self.entries.push(entry);
        Ok(())
    }

    fn block_reserve(&self, state: &ReserveState, height: u64) -> BlockReserve {
        let rules = self.network.reserve.as_ref().unwrap();
        let mut state = state.clone();
        if let Some(w) = state.waiting.take_if(|w| height >= w.at) {
            state.set = w.set; // a signer change takes effect with this block
            state.signers = w.signers;
        }
        let first = (height + 1).saturating_sub(rules.daily_blocks).max(1) as usize;
        let recent = self.entries.get(first..).map_or(0, |recent| recent.iter().map(|e| e.released).sum());
        BlockReserve { state, recent, added: HashSet::new(), block: 0 }
    }

    // A release or signer change, item `n` of a block at `height`. Signatures last, as they cost the most.
    fn reserve_rules(&self, p: &Payment, n: usize, height: u64, reserve: &mut BlockReserve) -> Result<(), String> {
        let rules = self.network.reserve.as_ref().unwrap();
        let state = &mut reserve.state;
        if p.expires != 0 && height > p.expires {
            return Err(format!("a reserve item expired at block {}", p.expires));
        }
        if p.kind == Kind::Release {
            if p.set != state.set {
                return Err(format!("a release signed by set {}, but set {} is in force", p.set, state.set));
            }
            if height > rules.window {
                return Err(format!("releases end at block {}", rules.window));
            }
            let key = p.deposit_key();
            if state.deposits.contains(&key) || reserve.added.contains(&key) {
                return Err(format!("a release of deposit {key}, which was released before"));
            }
            let coins = p.amount + p.fee; // the fee is created too, for the miner
            if state.released + reserve.block + coins > rules.cap {
                return Err("a release over the reserve's cap".into());
            }
            if reserve.recent + reserve.block + coins > rules.daily {
                return Err(format!("a release over the daily limit of the last {} blocks", rules.daily_blocks));
            }
            if p.fee < min_fee(size_of(5).unwrap()) {
                return Err("a release's fee is below the lowest fee".into());
            }
            if !p.check_signers(&state.signers) {
                return Err("a release with a bad signature".into());
            }
            reserve.added.insert(key);
            reserve.block += coins;
            return Ok(());
        }
        if n != 0 {
            return Err("a signer change must be the first item of its block".into());
        }
        if state.waiting.is_some() {
            return Err("a signer change is already waiting to take effect".into());
        }
        if p.set != state.set + 1 {
            return Err(format!("a signer change to set {}, but the next set is {}", p.set, state.set + 1));
        }
        if !p.check_signers(&state.signers) {
            return Err("a signer change with a bad signature".into());
        }
        state.waiting = Some(Waiting { id: p.id, set: p.set, signers: p.new_signers.clone(), at: height + rules.delay });
        state.changes.push(p.id);
        Ok(())
    }
}
