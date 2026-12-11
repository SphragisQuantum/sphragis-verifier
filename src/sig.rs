// The two post-quantum signatures: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), both in their plain
// ("pure") form. The chain signs with an empty context. These come from the fips204 and fips205 crates, which share
// no code with the JavaScript node's signature library.
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes as _, Verifier as _};

pub const LATTICE_KEY: usize = 1952;
pub const HASH_KEY: usize = 32;
pub const LATTICE_SIG: usize = 3309;
pub const HASH_SIG: usize = 7856;

pub fn lattice_verify(key: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (<[u8; LATTICE_KEY]>::try_from(key), <[u8; LATTICE_SIG]>::try_from(signature)) else {
        return false;
    };
    ml_dsa_65::PublicKey::try_from_bytes(key).is_ok_and(|key| key.verify(message, &signature, context))
}

// ACVP "internal" cases: the message is already M' as FIPS 204 defines it.
#[allow(deprecated)]
pub fn lattice_verify_internal(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (<[u8; LATTICE_KEY]>::try_from(key), <[u8; LATTICE_SIG]>::try_from(signature)) else {
        return false;
    };
    ml_dsa_65::PublicKey::try_from_bytes(key).is_ok_and(|key| ml_dsa_65::_internal_verify(&key, message, &signature, &[]))
}

pub fn hash_verify(key: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (<[u8; HASH_KEY]>::try_from(key), <[u8; HASH_SIG]>::try_from(signature)) else {
        return false;
    };
    slh_dsa_sha2_128s::PublicKey::try_from_bytes(&key).is_ok_and(|key| key.verify(message, &signature, context))
}

// True only if both signatures over `message` are valid for these keys.
pub fn both(keys: &crate::rules::Keys, message: &[u8], lattice_sig: &[u8], hash_sig: &[u8]) -> bool {
    lattice_verify(&keys.lattice, message, lattice_sig, &[]) && hash_verify(&keys.hash, message, hash_sig, &[])
}
