// sphragis-rs: an independent verifier of the Sphragis rules. It fetches every block from a node's public HTTPS API,
// rebuilds each block's bytes, checks every block and payment with its own copy of the rules, and compares what it
// worked out with what the node says. It never mines, never sends a payment, and holds no keys.
//
//   sphragis-rs acvp [vectors folder]
//   sphragis-rs sync --network <testnet|mainnet|rehearsal> [--api URL]
//   sphragis-rs selftest [--network testnet]
mod api;
mod block;
mod bytes;
mod chain;
mod difficulty;
mod payment;
mod randomx;
mod rules;
mod selftest;
mod sig;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::time::Instant;

use serde_json::Value;

use api::{text, Api, Cache, Fetched, KEEP_DEPTH};
use bytes::{address, hex, unhex, Hash};
use chain::{Chain, Entry};
use randomx::RandomX;
use rules::{Network, Pow};

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn option(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

// data/ is made in the folder it runs from.
pub fn data_folder(network: &Network) -> PathBuf {
    PathBuf::from("data").join(network.key)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("acvp") => acvp(args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("vectors"))),
        Some("sync") => sync(&args),
        Some("selftest") => network_from(&args).and_then(|n| selftest::run(n)),
        _ => Err("usage: sphragis-rs acvp [folder] | sync --network <testnet|mainnet|rehearsal> [--api URL] | selftest [--network testnet]".into()),
    };
    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

pub fn network_from(args: &[String]) -> Result<Network, String> {
    let key = option(args, "--network").unwrap_or_else(|| "testnet".into());
    let network = rules::network(&key).ok_or(format!("unknown network {key}: use testnet, mainnet or rehearsal"))?;
    let genesis = hex(&network.genesis);
    if genesis != network.expected_genesis {
        return Err(format!("the rules give genesis {genesis}, but the network's is {}", network.expected_genesis));
    }
    println!("Network {} ({}): the genesis id worked out from the rules is the network's, {genesis}", network.name, network.key);
    Ok(network)
}

pub fn randomx_for(network: &Network) -> Result<Option<RandomX>, String> {
    match network.pow {
        Pow::RandomX { .. } => RandomX::new().map(Some),
        Pow::Scrypt => Ok(None),
    }
}

// NIST's ACVP answers for both signature schemes.
fn acvp(folder: PathBuf) -> Result<(), String> {
    let mut failed = 0;
    for (file, lattice) in [("acvp-ml-dsa-65.json", true), ("acvp-slh-dsa-sha2-128s.json", false)] {
        let path = folder.join(file);
        let data: Value = serde_json::from_slice(&std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?).map_err(|e| e.to_string())?;
        let cases = data["cases"].as_array().ok_or("no cases")?;
        let (mut right, mut skipped) = (0, 0);
        for c in cases {
            let field = |k: &str| unhex(c[k].as_str().unwrap_or("")).unwrap_or_default();
            let (pk, message, signature, context) = (field("pk"), field("message"), field("signature"), field("context"));
            let internal = c["internal"].as_bool().unwrap_or(false);
            let expected = c["passed"].as_bool().unwrap_or(false);
            let answer = match (lattice, internal) {
                (true, false) => sig::lattice_verify(&pk, &message, &signature, &context),
                (true, true) => sig::lattice_verify_internal(&pk, &message, &signature),
                (false, false) => sig::hash_verify(&pk, &message, &signature, &context),
                // The SLH-DSA crate has only the plain entry point, which builds M' = 0 | len(ctx) | ctx | M itself; an
                // internal case whose M' has that shape is run through it, the others are skipped.
                (false, true) => match message.as_slice() {
                    [0, len, rest @ ..] if rest.len() >= *len as usize => sig::hash_verify(&pk, &rest[*len as usize..], &signature, &rest[..*len as usize]),
                    _ => {
                        skipped += 1;
                        continue;
                    }
                },
            };
            if answer == expected {
                right += 1;
            } else {
                failed += 1;
                println!("  {file} case {}: got {answer}, NIST says {expected}", c["tcId"]);
            }
        }
        let note = if skipped > 0 { format!(" ({skipped} internal-only cases skipped)") } else { String::new() };
        println!("{file}: {right} of {} cases give NIST's answer{note}", cases.len() - skipped);
    }
    if failed > 0 {
        return Err(format!("{failed} ACVP cases differ"));
    }
    Ok(())
}

// What the node's API says against what was worked out here.
#[derive(Default)]
pub struct Report {
    pub compared: u64,
    pub disagreements: Vec<String>,
    pub quiet: bool, // the self-test makes disagreements on purpose
}

impl Report {
    pub fn same(&mut self, what: String, ours: impl ToString, theirs: Option<String>) {
        self.compared += 1;
        let ours = ours.to_string();
        if theirs.as_deref() != Some(ours.as_str()) {
            let theirs = theirs.unwrap_or_else(|| "nothing".into());
            if !self.quiet {
                println!("  DISAGREES: {what}: here {ours}, the node {theirs}");
            }
            self.disagreements.push(format!("{what}: here {ours}, the node {theirs}"));
        }
    }
}

fn shown(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

// A checked block against the API's view of it.
pub fn compare_block(entry: &Entry, view: &Value, report: &mut Report) {
    let h = entry.height;
    report.same(format!("block {h} id"), hex(&entry.id), shown(&view["id"]));
    report.same(format!("block {h} reward with fees"), entry.reward + entry.fees, shown(&view["reward"]));
    report.same(format!("block {h} difficulty"), &entry.difficulty, shown(&view["difficulty"]));
    report.same(format!("block {h} size"), entry.size, shown(&view["size"]));
}

fn check_block(chain: &mut Chain, fetched: &Fetched, rx: Option<&mut RandomX>, report: &mut Report) -> Result<(), String> {
    let h = fetched.height();
    let bytes = fetched.bytes()?;
    match chain.add(&bytes, now(), rx) {
        Ok(entry) => {
            let entry = entry.clone();
            compare_block(&entry, &fetched.block, report);
            Ok(())
        }
        Err(e) => {
            let what = format!("block {h} is on the node's best chain, but these rules refuse it: {e}");
            println!("  DISAGREES: {what}");
            report.disagreements.push(what);
            Err(format!("stopped at block {h}. If the node reorganised more than {KEEP_DEPTH} blocks, delete data/{} and run again", chain.network.key))
        }
    }
}

// The state at the tip against the node: the status, every account seen (balance, spendable, counter, keys) and the reserve.
fn compare_tip(chain: &Chain, api: &mut Api, report: &mut Report) -> Result<(), String> {
    let mut addresses: Vec<Hash> = chain.accounts.keys().copied().chain(chain.entries[1..].iter().map(|e| e.miner)).collect();
    addresses.sort();
    addresses.dedup();
    println!("Comparing {} accounts at block {}", addresses.len(), chain.tip().height);
    for a in &addresses {
        let view = api.need(&format!("/accounts/{}", address(a)))?;
        let (balance, account) = chain.account(a);
        let name = format!("account {}", address(a));
        report.same(format!("{name} balance"), balance, shown(&view["balance"]));
        report.same(format!("{name} spendable"), account.balance, shown(&view["spendable"]));
        report.same(format!("{name} counter"), account.nonce, shown(&view["nonce"]));
        report.same(format!("{name} keys stored"), !account.keys.is_empty(), shown(&view["keysStored"]));
        report.same(format!("{name} key generation"), account.keys.len().max(1) - 1, shown(&view["generation"]));
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    if let Some(state) = &chain.reserve {
        let view = api.need("/reserve")?;
        report.same("reserve released".into(), state.released, shown(&view["released"]));
        report.same("reserve signer set".into(), state.set, shown(&view["set"]));
        let signers: Vec<String> = state.signers.iter().map(|k| hex(&k.lattice) + &hex(&k.hash)).collect();
        let theirs: Vec<String> = view["signers"].as_array().map(|list| list.iter().map(|k| format!("{}{}", k["lattice"].as_str().unwrap_or(""), k["hash"].as_str().unwrap_or(""))).collect()).unwrap_or_default();
        report.same("reserve signers in force".into(), signers == theirs, Some("true".into()));
        report.same("reserve signer change waiting".into(), state.waiting.as_ref().map_or("none".into(), |w| hex(&w.id)), Some(view["waiting"]["id"].as_str().unwrap_or("none").into()));
        report.same("reserve signer changes".into(), state.changes.len(), Some(view["changes"].as_array().map_or(0, |c| c.len()).to_string()));
    }
    Ok(())
}

fn sync(args: &[String]) -> Result<(), String> {
    let network = network_from(args)?;
    let mut api = Api::new(&option(args, "--api").unwrap_or_else(|| network.api.into()));
    let mut report = Report::default();
    let status = api.need("/status")?;
    report.same("network name".into(), &network.name, shown(&status["network"]));
    report.same("genesis id".into(), hex(&network.genesis), shown(&status["genesis"]));
    if !report.disagreements.is_empty() {
        return Err(format!("{} is not this network's node", api.base));
    }
    let cache = Cache::new(&data_folder(&network))?;
    let mut fetched = cache.load();
    let mut rx = randomx_for(&network)?;
    let mut chain = Chain::new(network.clone());
    let started = Instant::now();
    let mut target = api::whole(&status, "height")?;
    println!("The node at {} is at block {target}; {} blocks are kept from before", api.base, fetched.len().min(target as usize));
    if fetched.len() as u64 > target {
        fetched.truncate(target as usize);
        cache.rewrite(&fetched)?;
    }
    for round in 0.. {
        while chain.tip().height < target {
            let h = chain.tip().height + 1;
            if fetched.len() < h as usize {
                let f = api::fetch_block(&mut api, h)?;
                if h + KEEP_DEPTH <= target {
                    cache.keep(&f)?;
                }
                fetched.push(f);
            }
            check_block(&mut chain, &fetched[h as usize - 1], rx.as_mut(), &mut report)?;
            if h % 100 == 0 {
                println!("  block {h} checked ({} payments, {} signatures so far, {:.0}s)", chain.payments_checked, chain.signatures_checked, started.elapsed().as_secs_f64());
            }
        }
        let status = api.need("/status")?;
        let height = api::whole(&status, "height")?;
        if height > chain.tip().height && round < 5 {
            target = height; // new blocks came meanwhile
            continue;
        }
        report.same("tip height".into(), chain.tip().height, Some(height.to_string()));
        report.same("tip id".into(), hex(&chain.tip().id), shown(&status["tip"]));
        // as the node shows it: without a time, so without the emergency easing
        let next_difficulty = difficulty::work_of(&difficulty::next_target(&network, &chain.entries, chain.tip().time));
        report.same("next block's difficulty".into(), next_difficulty, shown(&status["difficulty"]));
        compare_tip(&chain, &mut api, &mut report)?;
        let after = api.need("/status")?;
        if text(&after, "tip")? != text(&status, "tip")? && round < 5 {
            println!("A new block came while comparing; comparing again at the new tip");
            report.disagreements.retain(|d| !d.starts_with("account ") && !d.starts_with("reserve ") && !d.starts_with("tip ") && !d.starts_with("next "));
            target = api::whole(&after, "height")?;
            continue;
        }
        break;
    }
    let tip = chain.tip();
    println!(
        "\n{}: {} blocks checked (1 to {}), {} payments, {} signatures, in {:.0}s; {} values compared with the node, {} disagreements; {} API requests",
        network.name, tip.height, tip.height, chain.payments_checked, chain.signatures_checked, started.elapsed().as_secs_f64(), report.compared, report.disagreements.len(), api.requests
    );
    if report.disagreements.is_empty() { Ok(()) } else { Err(format!("{} disagreements with the node", report.disagreements.len())) }
}
