// A block: the 117-byte header, then its payments one after another.
//
//   version 1 | height 4 | previous 32 | payments hash 32 | miner 32 | time 8 | nonce 8   (big-endian)
use num_bigint::BigUint;

use crate::bytes::{number, sha256, Hash};
use crate::payment::{self, Payment};
use crate::rules::{Network, MAX_SAFE_INTEGER};

pub const HEADER_SIZE: usize = 117;
const VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub height: u64,
    pub previous: Hash,
    pub payments: Hash,
    pub miner: Hash,
    pub time: u64,
    pub nonce: u64,
}

impl Header {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let height = u32::try_from(self.height).map_err(|_| "a height must fit in 4 bytes")?;
        let mut out = Vec::with_capacity(HEADER_SIZE);
        out.push(VERSION);
        out.extend(height.to_be_bytes());
        out.extend(self.previous);
        out.extend(self.payments);
        out.extend(self.miner);
        out.extend(self.time.to_be_bytes());
        out.extend(self.nonce.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Header, String> {
        if bytes.len() != HEADER_SIZE {
            return Err("a block header is 117 bytes".into());
        }
        if bytes[0] != VERSION {
            return Err(format!("unknown block version {}", bytes[0]));
        }
        let time = number(&bytes[101..109]);
        if time > MAX_SAFE_INTEGER {
            return Err("an impossible block time".into());
        }
        let hash = |at: usize| -> Hash { bytes[at..at + 32].try_into().unwrap() };
        Ok(Header { height: number(&bytes[1..5]), previous: hash(5), payments: hash(37), miner: hash(69), time, nonce: number(&bytes[109..117]) })
    }
}

pub fn block_id(header: &[u8]) -> Hash {
    sha256(&[b"Sphragis block v1\n", header])
}

// Covers every byte of the payments, signatures included.
pub fn payments_hash(body: &[u8]) -> Hash {
    sha256(&[b"Sphragis block payments v1\n", body])
}

// scrypt with N = 4096, r = 8, p = 1, the header as both password and salt, read as a big-endian number.
pub fn scrypt_hash(header: &[u8]) -> BigUint {
    let params = scrypt::Params::new(12, 8, 1, 32).unwrap();
    let mut out = [0u8; 32];
    scrypt::scrypt(header, header, &params, &mut out).unwrap();
    BigUint::from_bytes_be(&out)
}

pub struct Block {
    pub header: Header,
    pub header_bytes: Vec<u8>,
    pub id: Hash,
    pub size: usize,
    pub payments: Vec<Payment>,
}

// The size limit at its height, the payments filling the body exactly, the payments hash, then each payment's form.
pub fn decode_block(bytes: &[u8], network: &Network) -> Result<Block, String> {
    if bytes.len() < HEADER_SIZE {
        return Err("a block is at least 117 bytes".into());
    }
    let height = number(&bytes[1..5]);
    if bytes.len() > network.max_block_size(height) {
        return Err(format!("block {height} is {} bytes, over the limit of {}", bytes.len(), network.max_block_size(height)));
    }
    let header = Header::decode(&bytes[..HEADER_SIZE])?;
    let body = &bytes[HEADER_SIZE..];
    let mut at = 0;
    while at < body.len() {
        at += payment::size_of(body[at]).ok_or("a payment in this block has an unknown form")?;
    }
    if at != body.len() {
        return Err("the payments don't fill the block exactly".into());
    }
    if payments_hash(body) != header.payments {
        return Err("the payments don't match the header's payments hash".into());
    }
    Ok(Block { id: block_id(&bytes[..HEADER_SIZE]), header_bytes: bytes[..HEADER_SIZE].to_vec(), header, size: bytes.len(), payments: payment::decode_all(body, network)? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::{hex, parse_address, unhex32};

    // Testnet block 1, as the public API shows it.
    pub fn testnet_block_1() -> Header {
        Header {
            height: 1,
            previous: unhex32("868a6a5046c2bc772e8fa57154a2ddd20c6d2e867b65a1d30596d8eef283ec3e").unwrap(),
            payments: payments_hash(&[]),
            miner: parse_address("0xdb9788ef3d808ffc8d984cc611fca0e2640c9d317531d1f05e848803a0c59de9").unwrap(),
            time: 1_796_800_032,
            nonce: 24_785_943_618_522_422,
        }
    }

    #[test]
    fn header_id_and_work() {
        let header = testnet_block_1();
        assert_eq!(hex(&header.payments), "9fefbc2eaaec908156663f08d5b01dd5814ac42e3d036f8cbb330b5d04d0dfc8");
        let bytes = header.encode().unwrap();
        assert_eq!(bytes.len(), HEADER_SIZE);
        assert_eq!(Header::decode(&bytes).unwrap(), header);
        assert_eq!(hex(&block_id(&bytes)), "8d493bb5c51ff649e69db1aad299cd81aa6631fca28ed64f86dce3df4e840676");
        let network = crate::rules::network("testnet").unwrap();
        assert!(scrypt_hash(&bytes) <= network.easiest);
        let block = decode_block(&bytes, &network).unwrap();
        assert!(block.payments.is_empty());
        let mut wrong = bytes.clone();
        wrong[0] = 2;
        assert!(decode_block(&wrong, &network).is_err());
        let mut body = bytes.clone();
        body.push(2);
        assert!(decode_block(&body, &network).is_err());
    }
}
