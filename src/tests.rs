// Rules that the public chains haven't used yet (key changes, reserve releases, signer changes), tested on a small
// chain of this test's own, with keys made here. The proof of work is left out, as the payment rules are the point.
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};

use crate::block::{payments_hash, Header};
use crate::bytes::Hash;
use crate::chain::Chain;
use crate::payment::{self, address_of};
use crate::rules::{Keys, Network, Pow, Reserve, COIN, FLAT_REWARD};

const C: u64 = COIN as u64;

struct Secret {
    keys: Keys,
    lattice: ml_dsa_65::PrivateKey,
    hash: slh_dsa_sha2_128s::PrivateKey,
}

fn secret(seed: u8) -> Secret {
    let (lp, ls) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    let (hp, hs) = slh_dsa_sha2_128s::KG::keygen_with_seeds(&[seed; 16], &[seed ^ 1; 16], &[seed ^ 2; 16]);
    Secret { keys: Keys { lattice: lp.into_bytes().to_vec(), hash: hp.into_bytes().to_vec() }, lattice: ls, hash: hs }
}

fn signatures(s: &Secret, message: &[u8]) -> Vec<u8> {
    let lattice = s.lattice.try_sign_with_seed(&[9; 32], message, &[]).unwrap();
    let hash = s.hash.try_sign(message, &[], false).unwrap();
    [&lattice[..], &hash[..]].concat()
}

fn n8(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}
fn n4(v: u64) -> [u8; 4] {
    (v as u32).to_be_bytes()
}
fn keys_bytes(k: &Keys) -> Vec<u8> {
    [&k.lattice[..], &k.hash[..]].concat()
}

// Signs `signed` (which starts with its form byte) and adds the signatures.
fn sign(network: &Network, s: &Secret, signed: Vec<u8>) -> Vec<u8> {
    let label = payment::form(signed[0]).unwrap().1;
    let message = payment::message(label, network, &signed);
    [signed.clone(), signatures(s, &message)].concat()
}

fn pay(network: &Network, s: &Secret, carry: bool, to: Hash, amount: u64, fee: u64, nonce: u64) -> Vec<u8> {
    let start = if carry { [vec![1], keys_bytes(&s.keys)].concat() } else { [vec![2], address_of(&s.keys).to_vec()].concat() };
    sign(network, s, [start, to.to_vec(), n8(amount).to_vec(), n8(fee).to_vec(), n8(nonce).to_vec(), n4(0).to_vec()].concat())
}

fn key_change(network: &Network, s: &Secret, from: Hash, generation: u64, next: &Keys, fee: u64, nonce: u64) -> Vec<u8> {
    let signed = [vec![3], from.to_vec(), n4(generation).to_vec(), keys_bytes(next), n8(fee).to_vec(), n8(nonce).to_vec(), n4(0).to_vec()].concat();
    sign(network, s, signed)
}

// A release or signer change signed by signers `which` of `signers`.
fn by_signers(network: &Network, signers: &[Secret], which: [usize; 3], signed: Vec<u8>) -> Vec<u8> {
    let label = payment::form(signed[0]).unwrap().1;
    let message = payment::message(label, network, &signed);
    let bits = which.iter().fold(0u8, |b, i| b | 1 << i);
    let sigs: Vec<u8> = which.iter().flat_map(|&i| signatures(&signers[i], &message)).collect();
    [signed, vec![bits], sigs].concat()
}

fn release(network: &Network, signers: &[Secret], set: u64, deposit: u8, to: Hash, amount: u64, fee: u64) -> Vec<u8> {
    let signed = [vec![5], n4(set).to_vec(), vec![deposit; 32], n4(0).to_vec(), to.to_vec(), n8(amount).to_vec(), n8(fee).to_vec(), n4(0).to_vec()].concat();
    by_signers(network, signers, [0, 2, 4], signed)
}

fn network(signers: &[Secret]) -> Network {
    let reserve = Reserve { cap: 1000 * COIN, daily: 100 * COIN, daily_blocks: 3, window: 40, delay: 2, spread: 5, signers: signers.iter().map(|s| s.keys.clone()).collect() };
    Network::new("test", "sphragis-verifier-test", 60, 1, 1_796_256_000, FLAT_REWARD, Pow::Scrypt, Some(reserve), vec![])
}

// Adds a block of `payments` mined by `miner`, or says why it was refused (and changes nothing).
fn add(chain: &mut Chain, miner: Hash, payments: &[Vec<u8>]) -> Result<(), String> {
    let body = payments.concat();
    let tip = chain.tip().clone();
    let header = Header { height: tip.height + 1, previous: tip.id, payments: payments_hash(&body), miner, time: tip.time + 60, nonce: 0 };
    let bytes = [header.encode().unwrap(), body].concat();
    chain.add(&bytes, u64::MAX / 2, None).map(|_| ())
}

#[test]
fn rewards_payments_key_changes_and_the_reserve() {
    let signers: Vec<Secret> = (10..15).map(secret).collect();
    let network = network(&signers);
    let mut chain = Chain::new(network.clone());
    chain.skip_work = true;
    let alice = secret(1);
    let a = address_of(&alice.keys);
    let bob = address_of(&secret(2).keys);

    // Rewards wait 20 blocks.
    for _ in 0..19 {
        add(&mut chain, a, &[]).unwrap();
    }
    assert_eq!(chain.account(&a).1.balance, 0);
    assert_eq!(chain.account(&a).0, 19 * 10 * COIN);
    let early = pay(&network, &alice, true, bob, C, 20_000, 0);
    assert!(add(&mut chain, a, &[early.clone()]).unwrap_err().contains("enough coins"));
    add(&mut chain, a, &[]).unwrap();
    assert_eq!(chain.account(&a).1.balance, 10 * COIN);

    // A short-form payment before the keys are on the chain is refused; the first payment stores them.
    let short = pay(&network, &alice, false, bob, C, 20_000, 0);
    assert!(add(&mut chain, a, &[short]).unwrap_err().contains("aren't on the chain"));
    add(&mut chain, bob, &[early]).unwrap();
    assert_eq!(chain.accounts[&a].keys, vec![alice.keys.clone()]);
    assert_eq!(chain.accounts[&bob].balance, COIN);
    let replay = pay(&network, &alice, true, bob, C, 20_000, 0);
    assert!(add(&mut chain, bob, &[replay]).unwrap_err().contains("counter"));
    add(&mut chain, bob, &[pay(&network, &alice, false, bob, C, 20_000, 1)]).unwrap();

    // A key change: generation 0 to 1. The old keys then sign nothing, and can't come back.
    let next = secret(3);
    assert!(add(&mut chain, bob, &[key_change(&network, &alice, a, 1, &next.keys, 20_000, 2)]).unwrap_err().contains("generation"));
    assert!(add(&mut chain, bob, &[key_change(&network, &alice, a, 0, &alice.keys, 20_000, 2)]).unwrap_err().contains("used before"));
    add(&mut chain, bob, &[key_change(&network, &alice, a, 0, &next.keys, 20_000, 2)]).unwrap();
    assert_eq!(chain.accounts[&a].keys.len(), 2);
    assert!(add(&mut chain, bob, &[pay(&network, &alice, false, bob, C, 20_000, 3)]).unwrap_err().contains("bad signature"));
    assert!(add(&mut chain, bob, &[pay(&network, &alice, true, bob, C, 20_000, 3)]).unwrap_err().contains("no longer uses"));
    let signed_by_next = sign(&network, &next, [vec![2], a.to_vec(), bob.to_vec(), n8(C).to_vec(), n8(20_000).to_vec(), n8(3).to_vec(), n4(0).to_vec()].concat());
    add(&mut chain, bob, &[signed_by_next]).unwrap();
    assert!(add(&mut chain, bob, &[key_change(&network, &next, a, 1, &alice.keys, 20_000, 4)]).unwrap_err().contains("used before"));

    // Releases: 3 of 5 signers, a lowest fee, each deposit once, the daily limit.
    let fee = crate::rules::min_fee(payment::size_of(5).unwrap()) as u64;
    assert!(add(&mut chain, bob, &[release(&network, &signers, 0, 1, bob, 10 * C, fee - 1)]).unwrap_err().contains("lowest fee"));
    assert!(add(&mut chain, bob, &[release(&network, &signers, 1, 1, bob, 10 * C, fee)]).unwrap_err().contains("set"));
    let mut bad = release(&network, &signers, 0, 1, bob, 10 * C, fee);
    let end = bad.len() - 1;
    bad[end] ^= 1;
    assert!(add(&mut chain, bob, &[bad]).unwrap_err().contains("bad signature"));
    let before = chain.accounts.get(&bob).map_or(0, |a| a.balance);
    add(&mut chain, a, &[release(&network, &signers, 0, 1, bob, 60 * C, fee)]).unwrap();
    assert_eq!(chain.accounts[&bob].balance, before + 60 * COIN);
    assert_eq!(chain.reserve.as_ref().unwrap().released, 60 * COIN + fee as u128);
    assert!(add(&mut chain, a, &[release(&network, &signers, 0, 1, bob, C, fee)]).unwrap_err().contains("released before"));
    assert!(add(&mut chain, a, &[release(&network, &signers, 0, 2, bob, 40 * C, fee)]).unwrap_err().contains("daily limit"));
    add(&mut chain, a, &[]).unwrap();
    add(&mut chain, a, &[]).unwrap();
    add(&mut chain, a, &[release(&network, &signers, 0, 2, bob, 40 * C, fee)]).unwrap(); // 3 blocks later

    // A signer change waits `delay` blocks; until then the old set signs, after it only the new one.
    let new_set: Vec<Secret> = (20..25).map(secret).collect();
    let change = [vec![6], n4(1).to_vec(), new_set.iter().flat_map(|s| keys_bytes(&s.keys)).collect(), n4(0).to_vec()].concat();
    let change = by_signers(&network, &signers, [1, 2, 3], change);
    let from_a = sign(&network, &next, [vec![2], a.to_vec(), bob.to_vec(), n8(1).to_vec(), n8(20_000).to_vec(), n8(4).to_vec(), n4(0).to_vec()].concat());
    assert!(add(&mut chain, a, &[from_a, change.clone()]).unwrap_err().contains("first item"));
    add(&mut chain, a, &[change.clone()]).unwrap();
    assert!(add(&mut chain, a, &[change]).unwrap_err().contains("already waiting"));
    add(&mut chain, a, &[release(&network, &signers, 0, 3, bob, C, fee)]).unwrap();
    assert!(add(&mut chain, a, &[release(&network, &signers, 0, 4, bob, C, fee)]).unwrap_err().contains("set 1 is in force"));
    assert!(add(&mut chain, a, &[release(&network, &signers, 1, 4, bob, C, fee)]).unwrap_err().contains("bad signature"));
    add(&mut chain, a, &[release(&network, &new_set, 1, 4, bob, C, fee)]).unwrap();
    assert_eq!(chain.reserve.as_ref().unwrap().set, 1);
}

#[test]
fn the_reserves_rest_after_the_window() {
    let signers: Vec<Secret> = (10..15).map(secret).collect();
    let network = network(&signers);
    // Blocks 41 to 45 each pay an equal share of what was not released; block 46 doesn't.
    assert_eq!(network.rest_share(40, 0), 0);
    assert_eq!(network.rest_share(41, 100 * COIN), 900 * COIN / 5);
    assert_eq!(network.rest_share(46, 0), 0);
    let mut chain = Chain::new(network.clone());
    chain.skip_work = true;
    for _ in 0..41 {
        add(&mut chain, [1; 32], &[]).unwrap();
    }
    assert_eq!(chain.entries[40].reward, 10 * COIN);
    assert_eq!(chain.entries[41].reward, 10 * COIN + 1000 * COIN / 5);
    assert!(add(&mut chain, [1; 32], &[release(&network, &signers, 0, 1, [2; 32], C, 400_000)]).unwrap_err().contains("releases end"));
}
