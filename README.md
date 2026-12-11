# sphragis-verifier

An independent verifier of the Sphragis rules, written in Rust.

Sphragis is a proof-of-work blockchain where every payment carries two post-quantum signatures, ML-DSA-65 (FIPS 204)
and SLH-DSA-SHA2-128s (FIPS 205), and both must verify. Its main node is written in JavaScript. This program is a
second implementation of the same rules, written again from the rules rather than translated from the JavaScript.
It fetches every block from a node's public API, rebuilds each block's exact bytes, checks every block and every
payment by itself, and compares what it worked out with what the node says. If the two ever disagree, one of them
has a consensus bug.

The signatures are checked with the `fips204` and `fips205` crates, which share no code with the signature library
the JavaScript node uses. So a signature accepted by both has been checked by two separate implementations. scrypt
comes from the `scrypt` crate; RandomX is the reference implementation, compiled from source.

**This is not a full node.** It never mines, never sends a payment or a block, and holds no keys. It talks to one
node, over HTTPS, and only reads.

## Build

Rust 1.85 or later, and a C and C++ compiler (for RandomX; no cmake needed).

```bash
cargo build --release
cargo test --release
```

## Run

Check the signature libraries against NIST's ACVP known answers (in `vectors/`):

```bash
./target/release/sphragis-rs acvp
```

Fetch a whole chain from a node's public API, check every block from block 1 to the tip, and compare with the node:

```bash
./target/release/sphragis-rs sync --network testnet
./target/release/sphragis-rs sync --network mainnet
./target/release/sphragis-rs sync --network rehearsal
```

`--api <url>` names another node's API (by default `https://sphragis.sbs/api`, `https://mainnet.sphragis.sbs/api`
and `https://rehearsal.sphragis.sbs/api`). Fetched blocks are kept in `data/<network>/blocks.jsonl` once they are 6
or more blocks below the tip, so a second run only fetches what is new; every kept block is checked again each run.
The run ends with an error if any value disagrees with the node.

Prove that the checks refuse what they must, using the blocks kept by `sync`:

```bash
./target/release/sphragis-rs selftest --network testnet
./target/release/sphragis-rs selftest --network mainnet
```

## How it talks to a node

Only through the node's public HTTPS API, with `curl`, one request at a time:

- `GET /api/status`: the network, its genesis id, the tip.
- `GET /api/blocks/<height>`: the header fields (previous id, payments hash, miner, time, nonce) and the ids of the payments.
- `GET /api/signed/<payment id>`: each payment's signed bytes.
- `GET /api/accounts/<address>` and `GET /api/reserve`: the state at the tip, to compare.

From these it rebuilds each 117-byte header exactly as the chain encodes it, and the block body from the signed
payments. Nothing the API says about a block is believed: the block id, the work, the payments hash and every
signature are worked out here from the bytes, so a node that gave wrong fields would give a block that is refused.

## What it checks

- **Block form:** the 117-byte header and its version, the size limit for its height (1 MB on the testnet; 1, 2 then 4 MB on mainnet's schedule), payments filling the body exactly, the payments hash.
- **Chain:** block id, parent and height; time later than the middle of the last 11 blocks and not more than 600 s ahead of the clock; checkpoints (the node's tables are still empty on every network, so this rule has nothing to check yet).
- **Proof of work:** scrypt (N = 4096, r = 8, p = 1) on the testnet, RandomX on mainnet and the rehearsal, with the key block each height uses (the genesis, then a block every 2,048 blocks, used 64 blocks later). The hash must be at or below the target.
- **Difficulty:** LWMA over the last 90 blocks, each wait counted as at most 6 block times, at most 10 times harder, plus the emergency easing after a wait of 20 block times or more.
- **Payments:** the six byte forms (payments and key changes with or without their keys, reserve releases, signer changes), no zero amounts, counters in order, expiry, enough balance for amount and fee, the key rules (the first payment stores the keys, key generations, no reused keys), and **both** signatures over label, network name and genesis id.
- **Reserve** (mainnet's rules): releases signed by 3 of the 5 signers in force, each deposit once, the lowest fee, the daily limit and the cap, only within the release window; signer changes first in their block, one waiting at a time, in force 1,440 blocks later.
- **Rewards:** a flat 10 coins on the testnet; on mainnet's rules the halving schedule with its tail, and the reserve's rest after the window; fees paid whole to the miner; rewards spendable 20 blocks later.
- **Genesis:** the genesis id is worked out from the rules and must match the network's, so a wrong rule shows at once.

Against the API it compares, for every block: id, reward with fees, difficulty and size. At the tip: the height, the
tip id, the next block's difficulty, every account seen (balance, spendable, counter, keys stored, key generation)
and, on mainnet's rules, the reserve (released, signer set, signers in force, changes).

The rules the public chains haven't used yet (key changes, releases, signer changes, the reserve's rest) are tested
by `cargo test` on a small chain with keys made by the test.

## Results so far

| | |
|---|---|
| Testnet (`sphragis-testnet-1`, scrypt) | **662 blocks**, every one from block 1 to the tip, 6 payments, 12 signatures; 2,688 values compared with the node, all 7 accounts at the tip. |
| Mainnet (`sphragis-mainnet-1`, RandomX) | **11 blocks**, every one from block 1 to the tip; 59 values compared. |
| Rehearsal (`sphragis-testnet-2`, RandomX) | **2 blocks**, every one from block 1 to the tip; 23 values compared. |
| Signatures | NIST ACVP: ML-DSA-65 30 of 30, SLH-DSA-SHA2-128s 14 of 14 plain-form cases. |
| Self-test | testnet **35 of 35**, mainnet **18 of 18** checks refuse what they must. |
| Differences with the JavaScript node | **0** |

## Licence

MIT. See `LICENSE`. RandomX is under its own BSD 3-Clause licence; see `THIRD-PARTY-NOTICES.md`.
