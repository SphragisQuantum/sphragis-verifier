// The six byte forms of a block item. Each field has a fixed size and the first byte names the form, so each item
// has exactly one valid byte form.
//
// 1 payment, keys included:    1 | ML-DSA key | SLH-DSA key | to 32 | amount 8 | fee 8 | counter 8 | expires 4
// 2 payment, keys on chain:    2 | from 32 | to 32 | amount 8 | fee 8 | counter 8 | expires 4
// 3 key change, keys on chain: 3 | from 32 | generation 4 | new ML-DSA key | new SLH-DSA key | fee 8 | counter 8 | expires 4
// 4 key change, keys included: 4 | ML-DSA key | SLH-DSA key | generation 4 | new keys | fee 8 | counter 8 | expires 4
//   forms 1 to 4 end with:     ML-DSA signature 3309 | SLH-DSA signature 7856
// 5 reserve release:           5 | set 4 | deposit 36 | to 32 | amount 8 | fee 8 | expires 4
// 6 signer change:             6 | set 4 | 5 x (ML-DSA key | SLH-DSA key) | expires 4
//   forms 5 and 6 end with:    which 1 | 3 x (ML-DSA signature | SLH-DSA signature)
//
// Every signature covers: label "\n" network name "\n" genesis id (32 bytes) and the signed bytes.
use crate::bytes::{hex, number, sha256, Hash};
use crate::rules::{Keys, Network};
use crate::sig::{HASH_KEY, HASH_SIG, LATTICE_KEY, LATTICE_SIG};

const KEYS: usize = LATTICE_KEY + HASH_KEY;
const PAIR: usize = LATTICE_SIG + HASH_SIG;
pub const SIGNERS: usize = 5;
pub const NEEDED: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Payment,
    KeyChange,
    Release,
    SignerChange,
}

// (kind, label, size of the signed part)
pub fn form(version: u8) -> Option<(Kind, &'static str, usize)> {
    Some(match version {
        1 => (Kind::Payment, "Sphragis payment v1", 1 + KEYS + 32 + 8 + 20),
        2 => (Kind::Payment, "Sphragis payment v2", 1 + 32 + 32 + 8 + 20),
        3 => (Kind::KeyChange, "Sphragis key change v1", 1 + 32 + 4 + KEYS + 20),
        4 => (Kind::KeyChange, "Sphragis key change v1", 1 + KEYS + 4 + KEYS + 20),
        5 => (Kind::Release, "Sphragis release v1", 1 + 4 + 36 + 32 + 8 + 8 + 4),
        6 => (Kind::SignerChange, "Sphragis signer change v1", 1 + 4 + SIGNERS * KEYS + 4),
        _ => return None,
    })
}

// The whole size of an item of this form, or None for an unknown form.
pub fn size_of(version: u8) -> Option<usize> {
    let (kind, _, signed) = form(version)?;
    Some(signed + if matches!(kind, Kind::Release | Kind::SignerChange) { 1 + NEEDED * PAIR } else { PAIR })
}

#[derive(Clone, Debug)]
pub struct Payment {
    pub bytes: Vec<u8>,
    pub kind: Kind,
    pub id: Hash,         // SHA-256 of the signed message, so it leaves out the signatures
    pub message: Vec<u8>, // what the signatures cover
    // Forms 1 to 4
    pub from: Option<Hash>,
    pub carried: Option<Keys>, // keys the item brings itself (forms 1 and 4)
    pub nonce: u64,
    pub generation: u32,
    pub new_keys: Option<Keys>,
    pub signatures: Vec<(Vec<u8>, Vec<u8>)>, // one pair, or 3 pairs for forms 5 and 6
    // Forms 1, 2 and 5
    pub to: Option<Hash>,
    pub amount: u128,
    pub fee: u128,
    pub expires: u64, // the last block it may go into; 0 for never
    // Forms 5 and 6
    pub set: u32,
    pub deposit: Option<(Hash, u32)>,
    pub which: Vec<usize>,
    pub new_signers: Vec<Keys>,
}

pub fn address_of(keys: &Keys) -> Hash {
    sha256(&[b"Sphragis address v1\n", &keys.lattice, &keys.hash])
}

pub fn message(label: &str, network: &Network, signed: &[u8]) -> Vec<u8> {
    [format!("{label}\n{}\n", network.name).as_bytes(), &network.genesis, signed].concat()
}

fn keys_at(bytes: &[u8]) -> Keys {
    Keys { lattice: bytes[..LATTICE_KEY].to_vec(), hash: bytes[LATTICE_KEY..KEYS].to_vec() }
}

// Reads fields one after another.
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (part, rest) = self.0.split_at(n);
        self.0 = rest;
        part
    }
    fn hash(&mut self) -> Hash {
        self.take(32).try_into().unwrap()
    }
    fn number(&mut self, n: usize) -> u64 {
        number(self.take(n))
    }
}

pub fn decode(bytes: &[u8], network: &Network) -> Result<Payment, String> {
    let version = *bytes.first().ok_or("an empty payment")?;
    let (kind, label, signed) = form(version).ok_or(format!("unknown payment form {version}"))?;
    let size = size_of(version).unwrap();
    if bytes.len() != size {
        return Err(format!("a form {version} item must be exactly {size} bytes, not {}", bytes.len()));
    }
    let message = message(label, network, &bytes[..signed]);
    let mut p = Payment {
        bytes: bytes.to_vec(), kind, id: sha256(&[&message]), message, from: None, carried: None, nonce: 0, generation: 0,
        new_keys: None, signatures: vec![], to: None, amount: 0, fee: 0, expires: 0, set: 0, deposit: None, which: vec![], new_signers: vec![],
    };
    let mut r = Reader(&bytes[1..]);
    match version {
        1..=4 => {
            if version == 1 || version == 4 {
                p.carried = Some(keys_at(r.take(KEYS)));
            } else {
                p.from = Some(r.hash());
            }
            if kind == Kind::KeyChange {
                p.generation = r.number(4) as u32;
                p.new_keys = Some(keys_at(r.take(KEYS)));
            } else {
                p.to = Some(r.hash());
                p.amount = r.number(8) as u128;
            }
            p.fee = r.number(8) as u128;
            p.nonce = r.number(8);
            p.expires = r.number(4);
            p.signatures = vec![(r.take(LATTICE_SIG).to_vec(), r.take(HASH_SIG).to_vec())];
            if let Some(keys) = &p.carried {
                p.from = Some(address_of(keys));
            }
            if kind == Kind::KeyChange {
                p.to = p.from; // a key change stays with its own account
                if version == 4 && p.generation != 0 {
                    return Err("a key change that carries its keys must be the account's first".into());
                }
                if p.carried.is_some() && p.carried == p.new_keys {
                    return Err("a key change must bring new keys".into());
                }
            } else if p.amount == 0 {
                return Err("a payment's amount must be more than zero".into());
            }
        }
        _ => {
            p.set = r.number(4) as u32;
            if version == 5 {
                let deposit = r.take(36);
                p.deposit = Some((deposit[..32].try_into().unwrap(), number(&deposit[32..]) as u32));
                p.to = Some(r.hash());
                p.amount = r.number(8) as u128;
                p.fee = r.number(8) as u128;
                if p.amount == 0 {
                    return Err("a release's amount must be more than zero".into());
                }
            } else {
                let keys = r.take(SIGNERS * KEYS);
                p.new_signers = keys.chunks(KEYS).map(keys_at).collect();
                for half in [0, 1] {
                    let mut seen: Vec<&[u8]> = p.new_signers.iter().map(|k| if half == 0 { &k.lattice[..] } else { &k.hash[..] }).collect();
                    seen.sort();
                    seen.dedup();
                    if seen.len() != SIGNERS {
                        return Err("the 5 new signers must all differ, in both keys".into());
                    }
                }
            }
            p.expires = r.number(4);
            let bits = r.take(1)[0];
            p.which = (0..SIGNERS).filter(|i| bits & (1 << i) != 0).collect();
            if p.which.len() != NEEDED || bits >> SIGNERS != 0 {
                return Err(format!("a reserve item must name exactly {NEEDED} of the {SIGNERS} signers"));
            }
            p.signatures = (0..NEEDED).map(|_| (r.take(LATTICE_SIG).to_vec(), r.take(HASH_SIG).to_vec())).collect();
        }
    }
    debug_assert!(r.0.is_empty());
    Ok(p)
}

impl Payment {
    // Both signatures of forms 1 to 4, against the keys that must have signed.
    pub fn check(&self, keys: &Keys) -> bool {
        let (lattice, hash) = &self.signatures[0];
        crate::sig::both(keys, &self.message, lattice, hash)
    }

    // All 6 signatures of forms 5 and 6, against the signer set in force.
    pub fn check_signers(&self, signers: &[Keys]) -> bool {
        self.which.iter().zip(&self.signatures).all(|(&i, (lattice, hash))| crate::sig::both(&signers[i], &self.message, lattice, hash))
    }

    pub fn deposit_key(&self) -> String {
        self.deposit.map(|(hash, index)| format!("{}:{index}", hex(&hash))).unwrap_or_default()
    }
}

// The items of a block body, one after another; each one's size comes from its first byte.
pub fn decode_all(body: &[u8], network: &Network) -> Result<Vec<Payment>, String> {
    let mut payments = vec![];
    let mut at = 0;
    while at < body.len() {
        let size = size_of(body[at]).ok_or("a payment in this block has an unknown form")?;
        if at + size > body.len() {
            return Err("the payments don't fill the block exactly".into());
        }
        payments.push(decode(&body[at..at + size], network)?);
        at += size;
    }
    Ok(payments)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        let sizes: Vec<usize> = (1..=6).map(|v| size_of(v).unwrap()).collect();
        assert_eq!(sizes, [13_210, 11_258, 13_206, 15_158, 33_589, 43_425]);
        assert!(size_of(0).is_none() && size_of(7).is_none());
    }

    #[test]
    fn refuses_bad_forms() {
        let network = crate::rules::network("testnet").unwrap();
        assert!(decode(&[9; 100], &network).is_err());
        assert!(decode(&vec![2; 11_257], &network).is_err());
        let mut zero = vec![0u8; 11_258];
        zero[0] = 2;
        assert!(decode(&zero, &network).unwrap_err().contains("more than zero"));
        zero[65 + 7] = 1; // amount 1
        let p = decode(&zero, &network).unwrap();
        assert_eq!((p.amount, p.kind), (1, Kind::Payment));
        let mut release = vec![0u8; 33_589];
        release[0] = 5;
        release[73 + 7] = 1; // amount 1
        release[93] = 0b00111; // signers 0, 1, 2
        assert_eq!(decode(&release, &network).unwrap().which, [0, 1, 2]);
        release[93] = 0b100011;
        assert!(decode(&release, &network).is_err());
    }
}
