// Proves that the checks refuse what they must, on real blocks kept by `sync`: each test changes one thing in a real
// block or payment and expects it to be refused for the right reason. Header and payment rules are tested with the
// proof of work left out, so the rule under test is the one that refuses.
use num_bigint::BigUint;

use crate::api::Cache;
use crate::block::{decode_block, Block, HEADER_SIZE};
use crate::bytes::hex;
use crate::chain::Chain;
use crate::payment::{self, Kind, Payment};
use crate::rules::{self, Network, REWARD_WAIT};
use crate::{compare_block, data_folder, now, randomx_for, Report};

struct Tally {
    passed: u32,
    failed: u32,
}

impl Tally {
    fn expect(&mut self, what: &str, ok: bool) {
        if ok {
            self.passed += 1;
            println!("  ok: {what}");
        } else {
            self.failed += 1;
            println!("  FAILED: {what}");
        }
    }
    // Refused, with an error that mentions `why`.
    fn refused<T>(&mut self, what: &str, result: Result<T, String>, why: &str) {
        let ok = matches!(&result, Err(e) if e.contains(why));
        if !ok {
            println!("    (got {})", match result { Ok(_) => "accepted".into(), Err(e) => e });
        }
        self.expect(what, ok);
    }
}

fn changed(p: &Payment, network: &Network, change: impl Fn(&mut Vec<u8>, usize)) -> Payment {
    let mut bytes = p.bytes.clone();
    let signed = payment::form(bytes[0]).unwrap().2;
    change(&mut bytes, signed);
    payment::decode(&bytes, network).unwrap()
}

fn set_be(bytes: &mut [u8], value: u64) {
    let n = bytes.len();
    bytes.copy_from_slice(&value.to_be_bytes()[8 - n..]);
}

pub fn run(network: Network) -> Result<(), String> {
    let fetched = Cache::new(&data_folder(&network))?.load();
    if fetched.is_empty() {
        return Err(format!("no kept blocks in data/{}: run sync --network {} first", network.key, network.key));
    }
    let blocks: Vec<Vec<u8>> = fetched.iter().map(|f| f.bytes()).collect::<Result<_, _>>()?;
    let mut rx = randomx_for(&network)?;
    let mut t = Tally { passed: 0, failed: 0 };
    let mut chain = Chain::new(network.clone());
    let at = blocks.iter().position(|b| b.len() > HEADER_SIZE).unwrap_or(0);
    let mut rewards_tested = false;

    for (i, bytes) in blocks.iter().enumerate() {
        if i == at {
            test_block(&mut t, &chain, bytes, &mut rx)?;
        }
        if chain.tip().height == REWARD_WAIT - 1 && !rewards_tested {
            rewards_tested = true;
            test_rewards(&mut t, &chain, bytes, &mut rx);
        }
        chain.add(bytes, now(), rx.as_mut()).map_err(|e| format!("kept block {} refused: {e}", i + 1))?;
    }

    println!("Genesis:");
    let mut other = network.clone();
    other.block_seconds += 1;
    other.genesis = crate::bytes::sha256(&[other.genesis_settings().as_bytes()]);
    t.expect("one setting changed gives another genesis id", other.genesis != network.genesis);
    let mut skip = Chain::new(other);
    skip.skip_work = true;
    t.refused("block 1 is refused on a network with another genesis", skip.add(&blocks[0], now(), rx.as_mut()), "parent");

    println!("Comparison with the node:");
    let entry = chain.entries[1].clone();
    let view = &fetched[0].block;
    let mut report = Report::default();
    compare_block(&entry, view, &mut report);
    t.expect("block 1 agrees with the node's view of it", report.disagreements.is_empty());
    for (field, value) in [("reward", "1"), ("difficulty", "1"), ("id", "00"), ("size", "118")] {
        let mut wrong = view.clone();
        wrong[field] = value.into();
        let mut report = Report { quiet: true, ..Report::default() };
        compare_block(&entry, &wrong, &mut report);
        t.expect(&format!("a node that shows another {field} for block 1 is reported"), report.disagreements.len() == 1);
    }

    println!("Self-test over {} {} blocks: {} checks passed, {} failed", blocks.len(), network.name, t.passed, t.failed);
    if t.failed > 0 { Err("the self-test failed".into()) } else { Ok(()) }
}

// The first block with payments (or block 1), on top of `chain`, changed in every way that must be refused.
fn test_block(t: &mut Tally, chain: &Chain, bytes: &[u8], rx: &mut Option<crate::randomx::RandomX>) -> Result<(), String> {
    let network = &chain.network;
    let block = decode_block(bytes, network)?;
    let h = block.header.height;
    println!("Block {h} ({} payments, {} bytes):", block.payments.len(), bytes.len());
    t.expect("the block as the node has it is accepted", chain.clone().add(bytes, now(), rx.as_mut()).is_ok());

    let mut nonce = bytes.to_vec();
    nonce[116] ^= 0x55;
    t.refused("a changed nonce is refused (proof of work)", chain.clone().add(&nonce, now(), rx.as_mut()), "enough work");
    if let (Some(rx), rules::Pow::RandomX { .. }) = (rx.as_mut(), network.pow) {
        let wrong_key = rx.hash(&block.id, &block.header_bytes);
        let target = crate::difficulty::next_target(network, &chain.entries, block.header.time);
        t.expect("hashed with the wrong RandomX key, the block has too little work", BigUint::from_bytes_be(&wrong_key) > target);
    }

    let mut lax = chain.clone();
    lax.skip_work = true;
    let header_change = |at: usize, value: &[u8]| {
        let mut b = bytes.to_vec();
        b[at..at + value.len()].copy_from_slice(value);
        b
    };
    let mut body = bytes.to_vec();
    if bytes.len() > HEADER_SIZE {
        let last = body.len() - 1;
        body[last] ^= 1;
        t.refused("a changed byte in the body is refused (payments hash)", lax.clone().add(&body, now(), None), "payments hash");
    } else {
        body.push(0);
        t.refused("a byte added to the body is refused", lax.clone().add(&body, now(), None), "unknown form");
    }
    t.refused("a block an hour ahead of the clock is refused", lax.clone().add(&header_change(101, &(now() + 3600).to_be_bytes()), now(), None), "ahead");
    t.refused("a block older than the middle of the last 11 is refused", lax.clone().add(&header_change(101, &chain.network.start_time.to_be_bytes()), now(), None), "too old");
    t.refused("a block with the wrong height is refused", lax.clone().add(&header_change(1, &(h as u32 + 1).to_be_bytes()), now(), None), "wrong height");
    t.refused("a block with another parent is refused", lax.clone().add(&header_change(5, &[7; 32]), now(), None), "parent");
    t.refused("a block of an unknown version is refused", lax.clone().add(&header_change(0, &[2]), now(), None), "version");
    let mut small = lax.clone();
    small.network.block_sizes = vec![(1, bytes.len() - 1)];
    t.refused("a block over the size limit is refused", small.add(bytes, now(), None), "over the limit");
    let mut pinned = lax.clone();
    pinned.network.checkpoints = vec![(h, "00")];
    t.refused("a block that isn't the checkpoint block is refused", pinned.add(bytes, now(), None), "checkpoint");

    if block.payments.is_empty() {
        println!("  (no payments kept on this network yet, so no payment tests)");
        return Ok(());
    }
    test_payments(t, &lax, &block)
}

fn test_payments(t: &mut Tally, lax: &Chain, block: &Block) -> Result<(), String> {
    let network = &lax.network;
    let entry = lax.check_header(block, now(), None)?;
    let apply = |chain: &Chain, payments: Vec<Payment>| chain.clone().apply(entry.clone(), &payments);
    let p = &block.payments[0];
    let rest = || block.payments[1..].to_vec();
    let with_first = |q: Payment| [vec![q], rest()].concat();
    println!("Payment {} (form {}):", hex(&p.id), p.bytes[0]);
    t.expect("the payments as they are are accepted", apply(lax, block.payments.clone()).is_ok());

    let mut q = p.clone();
    q.signatures[0].0[100] ^= 1;
    t.refused("a changed ML-DSA signature is refused", apply(lax, with_first(q)), "bad signature");
    let mut q = p.clone();
    q.signatures[0].1[5000] ^= 1;
    t.refused("a changed SLH-DSA signature is refused", apply(lax, with_first(q)), "bad signature");
    if p.kind == Kind::Payment {
        let q = changed(p, network, |b, s| b[s - 21] ^= 1); // the amount's last byte
        t.refused("a changed amount is refused (signature)", apply(lax, with_first(q)), "bad signature");
    }
    let q = changed(p, network, |b, s| b[s - 13] ^= 1); // the fee's last byte
    t.refused("a changed fee is refused (signature)", apply(lax, with_first(q)), "bad signature");
    let q = changed(p, network, |b, s| set_be(&mut b[s - 12..s - 4], p.nonce + 1));
    t.refused("a wrong counter is refused", apply(lax, with_first(q)), "counter");
    t.refused("the same payment twice in a block is refused (counter)", apply(lax, [vec![p.clone(), p.clone()], rest()].concat()), "counter");
    let q = changed(p, network, |b, s| set_be(&mut b[s - 4..s], block.header.height - 1));
    t.refused("a payment that expired at the block before is refused", apply(lax, with_first(q)), "expired");
    let q = changed(p, network, |b, s| set_be(&mut b[s - 4..s], block.header.height));
    let result = apply(lax, with_first(q));
    t.expect("... but not as expired at its last block (only its signature fails)", matches!(&result, Err(e) if !e.contains("expired")));

    let from = p.from.unwrap();
    let mut poor = lax.clone();
    poor.accounts.entry(from).or_default().balance = p.amount + p.fee - 1;
    t.refused("a sender one unit short of amount and fee is refused", apply(&poor, block.payments.clone()), "enough coins");
    let mut moved = lax.clone();
    let mut other_keys = p.carried.clone().unwrap_or_else(|| lax.accounts[&from].keys.last().unwrap().clone());
    other_keys.hash[0] ^= 1;
    moved.accounts.entry(from).or_default().keys = vec![other_keys.clone()];
    let result = apply(&moved, block.payments.clone());
    t.refused("keys the account no longer uses are refused", result, if p.carried.is_some() { "no longer uses" } else { "bad signature" });
    if p.carried.is_none() {
        let mut keyless = lax.clone();
        keyless.accounts.entry(from).or_default().keys.clear();
        t.refused("a short-form payment from an account without keys on the chain is refused", apply(&keyless, block.payments.clone()), "aren't on the chain");
    }
    let keys = p.carried.clone().unwrap_or_else(|| lax.accounts[&from].keys.last().unwrap().clone());
    t.expect("both signatures check with the right keys", p.check(&keys));
    t.expect("someone else's SLH-DSA key is refused", !p.check(&other_keys));
    for key in ["testnet", "mainnet", "rehearsal"].into_iter().filter(|k| *k != network.key) {
        let elsewhere = payment::decode(&p.bytes, &rules::network(key).unwrap()).unwrap();
        t.expect(&format!("the same payment is refused on {key} (signatures name the network and genesis)"), !elsewhere.check(&keys));
    }
    let fees: u128 = block.payments.iter().map(|p| p.fee).sum();
    let mut done = lax.clone();
    done.apply(entry.clone(), &block.payments)?;
    t.expect("the block's fees go to its miner, with the scheduled reward", done.tip().fees == fees && done.tip().reward == network.reward_at(block.header.height));
    Ok(())
}

// At block 19: no reward is spendable yet; block 20 makes block 1's reward spendable.
fn test_rewards(t: &mut Tally, chain: &Chain, block20: &[u8], rx: &mut Option<crate::randomx::RandomX>) {
    println!("Rewards (block {}):", REWARD_WAIT);
    let first = chain.entries[1].clone();
    let (balance, account) = chain.account(&first.miner);
    t.expect("at block 19 block 1's reward is counted but not spendable", account.balance == 0 && balance >= first.reward);
    let mut next = chain.clone();
    if next.add(block20, now(), rx.as_mut()).is_ok() {
        let (_, account) = next.account(&first.miner);
        t.expect("block 20 makes block 1's reward and fees spendable", account.balance >= first.reward + first.fees);
    } else {
        t.expect("block 20 is accepted", false);
    }
}
