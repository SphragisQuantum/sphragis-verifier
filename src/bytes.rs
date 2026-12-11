// Hex, big-endian numbers and the labelled SHA-256 the chain uses everywhere.
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Lower-case hex only, as the chain writes it.
pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 || !text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err(format!("not lower-case hex: {}", &text[..text.len().min(20)]));
    }
    Ok((0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect())
}

pub fn unhex32(text: &str) -> Result<Hash, String> {
    unhex(text)?.try_into().map_err(|_| format!("expected 32 bytes: {text}"))
}

// A big-endian whole number of up to 8 bytes.
pub fn number(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, &b| (n << 8) | b as u64)
}

pub fn sha256(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn address(bytes: &Hash) -> String {
    format!("0x{}", hex(bytes))
}

pub fn parse_address(text: &str) -> Result<Hash, String> {
    match text.strip_prefix("0x") {
        Some(rest) if rest.len() == 64 => unhex32(rest),
        _ => Err(format!("not a Sphragis address: {text}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_numbers() {
        assert_eq!(unhex(&hex(&[0, 1, 0xab, 0xff])).unwrap(), vec![0, 1, 0xab, 0xff]);
        assert!(unhex("AB").is_err() && unhex("abc").is_err());
        assert_eq!(number(&[1, 0, 0, 0, 0, 0, 0, 2]), (1 << 56) + 2);
        assert!(parse_address("0x1234").is_err());
    }
}
