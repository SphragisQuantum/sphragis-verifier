// LWMA difficulty: the target follows the last 90 blocks, newer blocks weighing more, each wait counted as at most
// 6 block times, and at most 10 times harder than the blocks it looks at. A lower target is harder. Plus the
// emergency easing: a block 20 block times or more after its parent needs half the work, and half again for every
// 10 block times more (at most 64 halvings), never easier than the network's easiest target.
use num_bigint::BigUint;

use crate::chain::Entry;
use crate::rules::{two_256, Network, DIFFICULTY_BLOCKS};

const LONGEST: u128 = 6;
const MAX_JUMP: u128 = 10;
const EASE_AFTER: i128 = 20;
const EASE_EVERY: i128 = 10;
const MAX_EASE: i128 = 64;

// Average tries for a block with this target.
pub fn work_of(target: &BigUint) -> BigUint {
    two_256() / (target + 1u8)
}

// How many times the work halves for a block at `time` on top of `parent`.
pub fn easing(network: &Network, parent: &Entry, time: u64) -> u32 {
    if parent.height == 0 {
        return 0;
    }
    let gap = time as i128 - parent.time as i128;
    let on_time = network.block_seconds as i128;
    if gap < EASE_AFTER * on_time {
        return 0;
    }
    (1 + (gap - EASE_AFTER * on_time) / (EASE_EVERY * on_time)).min(MAX_EASE) as u32
}

// The target of the block after the last of `chain` (which starts at the genesis), at `time`.
pub fn next_target(network: &Network, chain: &[Entry], time: u64) -> BigUint {
    let parent = chain.last().unwrap();
    let target = steady_target(network, chain);
    match easing(network, parent, time) {
        0 => target,
        halvings => (((target + 1u8) << halvings) - 1u8).min(network.easiest.clone()),
    }
}

fn steady_target(network: &Network, chain: &[Entry]) -> BigUint {
    // The newest blocks after the genesis, and one more to know when the oldest of them began.
    let mined = &chain[1..];
    let blocks = &mined[mined.len().saturating_sub(DIFFICULTY_BLOCKS + 1)..];
    if blocks.len() < 2 {
        return network.easiest.clone();
    }
    // Until there are enough, the missing blocks count as on time, at the easiest difficulty.
    let on_time = network.block_seconds as u128;
    let missing = (DIFFICULTY_BLOCKS + 1 - blocks.len()) as u128;
    let mut weight = missing;
    let mut seconds = on_time * missing * (missing + 1) / 2;
    let mut work = work_of(&network.easiest) * missing;
    let mut before = blocks[0].time;
    for block in &blocks[1..] {
        let ended = block.time.max(before + 1); // a clock that goes back can't undo time already counted
        let took = (ended - before) as u128;
        before = ended;
        weight += 1;
        seconds += weight * took.min(LONGEST * on_time);
        work += &block.difficulty;
    }
    let expected = on_time * weight * (weight + 1) / 2;
    seconds = seconds.max(expected / MAX_JUMP);
    let difficulty = work * expected / (weight * seconds);
    let target = two_256() / difficulty.max(BigUint::from(1u8)) - 1u8;
    target.min(network.easiest.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(height: u64, time: u64, difficulty: u64) -> Entry {
        Entry { height, time, difficulty: BigUint::from(difficulty), ..Entry::genesis(&crate::rules::network("testnet").unwrap()) }
    }

    #[test]
    fn starts_at_the_easiest_and_eases() {
        let n = crate::rules::network("testnet").unwrap();
        let mut chain = vec![Entry::genesis(&n), entry(1, n.start_time + 60, 2048)];
        assert_eq!(next_target(&n, &chain, n.start_time + 120), n.easiest);
        assert_eq!(work_of(&n.easiest), BigUint::from(2048u32));
        // Blocks exactly on time at the starting difficulty keep it.
        for h in 2..=120 {
            chain.push(entry(h, n.start_time + 60 * h, 2048));
        }
        let target = next_target(&n, &chain, n.start_time + 60 * 121);
        assert_eq!(work_of(&target), BigUint::from(2048u32));
        // Blocks twice as fast: about twice the work.
        let mut fast = vec![Entry::genesis(&n)];
        for h in 1..=120 {
            fast.push(entry(h, n.start_time + 30 * h, 2048));
        }
        let w = work_of(&next_target(&n, &fast, n.start_time + 30 * 121));
        assert!(w > BigUint::from(4000u32) && w <= BigUint::from(4096u32), "{w}");
        // Easing: none before 20 block times, one halving at 20, two at 30.
        let parent = chain.last().unwrap().clone();
        assert_eq!(easing(&n, &parent, parent.time + 1199), 0);
        assert_eq!(easing(&n, &parent, parent.time + 1200), 1);
        assert_eq!(easing(&n, &parent, parent.time + 1800), 2);
        assert_eq!(easing(&n, &parent, parent.time + 10_000_000), 64);
        assert_eq!(easing(&n, &Entry::genesis(&n), n.start_time + 1_000_000), 0);
        assert_eq!(next_target(&n, &chain, parent.time + 1200), n.easiest); // halved 2048 is below the start: capped
    }
}
