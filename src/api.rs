// The node's public HTTPS API, through curl. Blocks and their signed payments are kept in data/<network>/blocks.jsonl
// once they are deep enough not to change, so a second run fetches only what is new. Requests go one at a time.
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};

use crate::block::Header;
use crate::bytes::{parse_address, unhex, unhex32};

// Blocks this close to the tip may still be replaced (the node's reorganisation limit), so they aren't kept.
pub const KEEP_DEPTH: u64 = 6;

pub struct Api {
    pub base: String,
    pub requests: u32,
}

impl Api {
    pub fn new(base: &str) -> Api {
        Api { base: base.trim_end_matches('/').into(), requests: 0 }
    }

    // GET <base><path> as JSON. A 404 gives Ok(None). Waits and tries again a few times on errors and on 429.
    pub fn get(&mut self, path: &str) -> Result<Option<Value>, String> {
        let url = format!("{}{path}", self.base);
        let mut last = String::new();
        for attempt in 0..4 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(if last.contains("429") { 61 } else { 3 * attempt }));
            }
            self.requests += 1;
            let out = Command::new("curl")
                .args(["-sS", "--max-time", "30", "-A", "sphragis-verifier", "-w", "\n%{http_code}", &url])
                .output()
                .map_err(|e| format!("can't run curl: {e}"))?;
            let text = String::from_utf8_lossy(&out.stdout);
            let (body, code) = text.rsplit_once('\n').unwrap_or(("", ""));
            match code {
                "200" => return serde_json::from_str(body).map(Some).map_err(|e| format!("{url}: not JSON: {e}")),
                "404" => return Ok(None),
                _ => last = format!("{url}: HTTP {code} {} {}", body.chars().take(200).collect::<String>(), String::from_utf8_lossy(&out.stderr).trim()),
            }
        }
        Err(last)
    }

    pub fn need(&mut self, path: &str) -> Result<Value, String> {
        self.get(path)?.ok_or(format!("{}{path}: not found", self.base))
    }
}

// One block as fetched: the API's block view and each payment's signed bytes, in block order.
#[derive(Clone)]
pub struct Fetched {
    pub block: Value,
    pub signed: Vec<Value>, // { "payment": hex, "keys"?: { lattice, hash } }
}

pub fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key].as_str().ok_or(format!("the API gave no {key}"))
}

pub fn whole(v: &Value, key: &str) -> Result<u64, String> {
    match &v[key] {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
    .ok_or(format!("the API gave no whole number {key}"))
}

impl Fetched {
    pub fn height(&self) -> u64 {
        self.block["height"].as_u64().unwrap_or(0)
    }

    // The block's bytes, rebuilt from the API's fields: the header exactly as the chain encodes it, then the payments.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        let b = &self.block;
        let mut body = vec![];
        for s in &self.signed {
            body.extend(unhex(text(s, "payment")?)?);
        }
        let header = Header {
            height: whole(b, "height")?,
            previous: unhex32(text(b, "previous")?)?,
            payments: unhex32(text(b, "paymentsHash")?)?,
            miner: parse_address(text(b, "miner")?)?,
            time: whole(b, "time")?,
            nonce: whole(b, "number")?,
        };
        Ok([header.encode()?, body].concat())
    }
}

pub struct Cache {
    path: PathBuf,
}

impl Cache {
    pub fn new(folder: &Path) -> Result<Cache, String> {
        std::fs::create_dir_all(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        Ok(Cache { path: folder.join("blocks.jsonl") })
    }

    // The blocks kept so far, from block 1 on, stopping at the first gap or unreadable line.
    pub fn load(&self) -> Vec<Fetched> {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return vec![] };
        let mut blocks: Vec<Fetched> = vec![];
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else { break };
            let fetched = Fetched { block: v["block"].clone(), signed: v["signed"].as_array().cloned().unwrap_or_default() };
            if fetched.height() != blocks.len() as u64 + 1 {
                break;
            }
            blocks.push(fetched);
        }
        blocks
    }

    pub fn keep(&self, fetched: &Fetched) -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path).map_err(|e| e.to_string())?;
        writeln!(file, "{}", json!({ "block": fetched.block, "signed": fetched.signed })).map_err(|e| e.to_string())
    }

    // Writes the kept blocks again, for when the cache had to be cut back.
    pub fn rewrite(&self, blocks: &[Fetched]) -> Result<(), String> {
        let _ = std::fs::remove_file(&self.path);
        blocks.iter().try_for_each(|b| self.keep(b))
    }
}

// Fetches block `height` and the signed bytes of each of its payments.
pub fn fetch_block(api: &mut Api, height: u64) -> Result<Fetched, String> {
    let block = api.need(&format!("/blocks/{height}"))?;
    let mut signed = vec![];
    for p in block["payments"].as_array().ok_or("the API gave no payments list")? {
        let id = text(p, "id")?;
        // The node allows 60 of these a minute to each visitor.
        std::thread::sleep(Duration::from_millis(1100));
        signed.push(api.need(&format!("/signed/{id}"))?);
    }
    std::thread::sleep(Duration::from_millis(150));
    Ok(Fetched { block, signed })
}
