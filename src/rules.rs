// The numbers every node must agree on, and the networks built from them. The genesis id is worked out here from
// the settings, so a wrong setting shows at once as a genesis that differs from the network's published one.
use num_bigint::BigUint;

use crate::bytes::{hex, sha256, unhex, Hash};

pub const COIN: u128 = 100_000_000;
pub const REWARD_WAIT: u64 = 20; // a reward is spendable from 20 blocks after its own
pub const MEDIAN_BLOCKS: usize = 11;
pub const MAX_AHEAD: u64 = 600; // seconds a block may be ahead of the clock
pub const DIFFICULTY_BLOCKS: usize = 90;
pub const FEE_PER_KB: u128 = 10_000;
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

// The lowest fee for an item of `size` bytes: 0.0001 coins per 1,000 bytes, rounded up. A rule only for releases.
pub fn min_fee(size: usize) -> u128 {
    (size as u128 * FEE_PER_KB + 999) / 1000
}

#[derive(Clone, Copy, Debug)]
pub struct Reward {
    pub first: u128,
    pub halving: u64, // 0: never halves
    pub tail: u128,
}

pub const FLAT_REWARD: Reward = Reward { first: 10 * COIN, halving: 0, tail: 0 };
// About 500 million coins from halvings every 2,102,400 blocks, then 2 coins a block forever.
pub const MAINNET_REWARD: Reward = Reward { first: 500_000_000 * COIN / (2 * 2_102_400), halving: 2_102_400, tail: 2 * COIN };

#[derive(Clone, Debug, PartialEq)]
pub struct Keys {
    pub lattice: Vec<u8>, // ML-DSA-65 public key, 1,952 bytes
    pub hash: Vec<u8>,    // SLH-DSA-SHA2-128s public key, 32 bytes
}

#[derive(Clone, Debug)]
pub struct Reserve {
    pub cap: u128,
    pub daily: u128,
    pub daily_blocks: u64,
    pub window: u64,
    pub delay: u64,
    pub spread: u64,
    pub signers: Vec<Keys>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Pow {
    Scrypt,
    RandomX { epoch: u64, lag: u64 },
}

#[derive(Clone, Debug)]
pub struct Network {
    pub key: &'static str,
    pub name: String,
    pub block_seconds: u64,
    pub easiest: BigUint,
    pub start_time: u64,
    pub reward: Reward,
    pub pow: Pow,
    pub reserve: Option<Reserve>,
    pub block_sizes: Vec<(u64, usize)>, // (from height, largest block in bytes), in order of height
    pub checkpoints: Vec<(u64, &'static str)>,
    pub genesis: Hash,
    pub expected_genesis: &'static str, // published by the network; empty for test networks
    pub api: &'static str,
}

const ONE_MB: Vec<(u64, usize)> = Vec::new();

pub fn two_256() -> BigUint {
    BigUint::from(1u8) << 256u32
}

impl Network {
    #[allow(clippy::too_many_arguments)]
    pub fn new(key: &'static str, name: &str, block_seconds: u64, start_work: u64, start_time: u64, reward: Reward, pow: Pow, reserve: Option<Reserve>, block_sizes: Vec<(u64, usize)>) -> Network {
        let block_sizes = if block_sizes.is_empty() { vec![(1, 1_000_000)] } else { block_sizes };
        let mut network = Network {
            key, name: name.into(), block_seconds, easiest: two_256() / BigUint::from(start_work) - 1u8, start_time, reward, pow, reserve,
            block_sizes, checkpoints: vec![], genesis: [0; 32], expected_genesis: "", api: "",
        };
        network.genesis = sha256(&[network.genesis_settings().as_bytes()]);
        network
    }

    // The text the genesis id is the SHA-256 of. Settings added later appear only when a network uses them.
    pub fn genesis_settings(&self) -> String {
        let Reward { first, halving, tail } = self.reward;
        let mut text = format!("Sphragis genesis v1\n{}\n{}\n{}\n{}\n{first}\n{halving}\n{tail}", self.name, self.block_seconds, self.easiest, self.start_time);
        if let Pow::RandomX { epoch, lag } = self.pow {
            text += &format!("\nrandomx\n{epoch}\n{lag}");
        }
        if let Some(r) = &self.reserve {
            let keys: String = r.signers.iter().map(|k| hex(&k.lattice) + &hex(&k.hash)).collect();
            text += &format!("\nreserve\n{}\n{}\n{}\n{}\n{}\n{}\n{keys}", r.cap, r.daily, r.daily_blocks, r.window, r.delay, r.spread);
        }
        if self.block_sizes != [(1, 1_000_000)] {
            let schedule: Vec<String> = self.block_sizes.iter().map(|(from, bytes)| format!("{from}:{bytes}")).collect();
            text += &format!("\nblocks\n{}", schedule.join(","));
        }
        text
    }

    // The scheduled reward of block `height`, without the reserve's rest share.
    pub fn reward_at(&self, height: u64) -> u128 {
        let Reward { first, halving, tail } = self.reward;
        if height < 1 {
            return 0;
        }
        if halving == 0 {
            return first;
        }
        let era = (height - 1) / halving;
        let halved = if era >= 64 { 0 } else { first >> era };
        halved.max(tail)
    }

    // After the release window, each of the next `spread` blocks also pays an equal share of what was not released.
    pub fn rest_share(&self, height: u64, released: u128) -> u128 {
        match &self.reserve {
            Some(r) if height > r.window && height <= r.window + r.spread => (r.cap - released) / r.spread as u128,
            _ => 0,
        }
    }

    pub fn max_block_size(&self, height: u64) -> usize {
        self.block_sizes.iter().rev().find(|(from, _)| *from <= height).unwrap_or(&self.block_sizes[0]).1
    }

    // The height of the block whose id is the RandomX key at `height` (0: the genesis id).
    pub fn randomx_key_height(&self, height: u64) -> u64 {
        match self.pow {
            Pow::RandomX { epoch, lag } if height > epoch + lag => (height - lag - 1) / epoch * epoch,
            _ => 0,
        }
    }
}

// mainnet.txt and rehearsal.txt: a comment line, the start time, then the 5 signers' keys in hex.
fn inputs(text: &str) -> (u64, Vec<Keys>) {
    let mut lines = text.lines().filter(|l| !l.starts_with('#') && !l.is_empty());
    let start = lines.next().unwrap().trim().parse().unwrap();
    let signers = lines
        .map(|l| {
            let bytes = unhex(l.trim()).unwrap();
            assert_eq!(bytes.len(), 1952 + 32, "a signer key is 1,984 bytes");
            Keys { lattice: bytes[..1952].to_vec(), hash: bytes[1952..].to_vec() }
        })
        .collect::<Vec<_>>();
    assert_eq!(signers.len(), 5);
    (start, signers)
}

pub const MAINNET_BLOCK_SIZES: [(u64, usize); 3] = [(1, 1_000_000), (525_601, 2_000_000), (1_051_201, 4_000_000)];

fn mainnet_rules(key: &'static str, name: &str, text: &str) -> Network {
    let (start, signers) = inputs(text);
    let reserve = Reserve { cap: 500_000_000 * COIN, daily: 2_000_000 * COIN, daily_blocks: 1440, window: 1_051_200, delay: 1440, spread: 2_102_400, signers };
    Network::new(key, name, 60, 1_200_000, start, MAINNET_REWARD, Pow::RandomX { epoch: 2048, lag: 64 }, Some(reserve), MAINNET_BLOCK_SIZES.to_vec())
}

const START: u64 = 1_796_256_000; // 3 December 2026, 00:00 UTC

pub fn network(key: &str) -> Option<Network> {
    let mut network = match key {
        "testnet" => Network::new("testnet", "sphragis-testnet-1", 60, 2048, START, FLAT_REWARD, Pow::Scrypt, None, ONE_MB),
        "mainnet" => mainnet_rules("mainnet", "sphragis-mainnet-1", include_str!("../networks/mainnet.txt")),
        "rehearsal" => mainnet_rules("rehearsal", "sphragis-testnet-2", include_str!("../networks/rehearsal.txt")),
        _ => return None,
    };
    (network.expected_genesis, network.api) = match key {
        "testnet" => ("868a6a5046c2bc772e8fa57154a2ddd20c6d2e867b65a1d30596d8eef283ec3e", "https://sphragis.sbs/api"),
        "mainnet" => ("ce7f0fd52575f0a7f18869997d1370fe1e93c50ddea3c7ee00a98c804dca5b67", "https://mainnet.sphragis.sbs/api"),
        _ => ("983f539b0f6568154675903c06498c67b1abd7aea707ea626debaf2b731bfe37", "https://rehearsal.sphragis.sbs/api"),
    };
    // The node's checkpoint tables, as { height: id }. All are empty in this version of the node.
    network.checkpoints = vec![];
    Some(network)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_ids_match_the_networks() {
        for key in ["testnet", "mainnet", "rehearsal"] {
            let n = network(key).unwrap();
            assert_eq!(hex(&n.genesis), n.expected_genesis, "{key}");
        }
        let mut changed = network("testnet").unwrap();
        changed.block_seconds = 61;
        assert_ne!(sha256(&[changed.genesis_settings().as_bytes()]), changed.genesis);
    }

    #[test]
    fn rewards_and_schedules() {
        let m = network("mainnet").unwrap();
        assert_eq!(m.reward_at(1), 11_891_171_993);
        assert_eq!(m.reward_at(2_102_400), 11_891_171_993);
        assert_eq!(m.reward_at(2_102_401), 11_891_171_993 / 2);
        assert_eq!(m.reward_at(2_102_400 * 6 + 1), 2 * COIN); // the seventh era is below the tail
        assert_eq!(m.reward_at(0), 0);
        let t = network("testnet").unwrap();
        assert_eq!(t.reward_at(5_000_000), 10 * COIN);
        assert_eq!(m.rest_share(1_051_200, 0), 0);
        assert_eq!(m.rest_share(1_051_201, 0), 500_000_000 * COIN / 2_102_400);
        assert_eq!(m.rest_share(1_051_200 + 2_102_401, 0), 0);
        assert_eq!(m.max_block_size(1), 1_000_000);
        assert_eq!(m.max_block_size(525_601), 2_000_000);
        assert_eq!(m.max_block_size(9_999_999), 4_000_000);
        assert_eq!(m.randomx_key_height(2112), 0);
        assert_eq!(m.randomx_key_height(2113), 2048);
        assert_eq!(m.randomx_key_height(4160), 2048);
        assert_eq!(m.randomx_key_height(4161), 4096);
        assert_eq!(t.randomx_key_height(9999), 0);
        assert_eq!(min_fee(33_589), 335_890);
    }
}
