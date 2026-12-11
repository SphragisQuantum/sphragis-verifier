// RandomX in light mode (the 256 MB cache, no dataset), through the C API of the vendored RandomX v1.2.3.
// Enough to check a block's work; it never mines.
use std::os::raw::{c_int, c_void};

#[allow(non_camel_case_types)]
type randomx_flags = c_int;

extern "C" {
    fn randomx_get_flags() -> randomx_flags;
    fn randomx_alloc_cache(flags: randomx_flags) -> *mut c_void;
    fn randomx_init_cache(cache: *mut c_void, key: *const c_void, key_size: usize);
    fn randomx_release_cache(cache: *mut c_void);
    fn randomx_create_vm(flags: randomx_flags, cache: *mut c_void, dataset: *mut c_void) -> *mut c_void;
    fn randomx_vm_set_cache(machine: *mut c_void, cache: *mut c_void);
    fn randomx_destroy_vm(machine: *mut c_void);
    fn randomx_calculate_hash(machine: *mut c_void, input: *const c_void, input_size: usize, output: *mut c_void);
}

pub struct RandomX {
    cache: *mut c_void,
    vm: *mut c_void,
    key: Option<Vec<u8>>,
}

// RandomX's own test vector "a"; a build that gets it wrong would call honest blocks cheats.
pub const TEST: (&[u8], &[u8], &str) =
    (b"test key 000", b"This is a test", "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f");

impl RandomX {
    pub fn new() -> Result<RandomX, String> {
        unsafe {
            let flags = randomx_get_flags();
            let cache = randomx_alloc_cache(flags);
            if cache.is_null() {
                return Err("can't get memory for the RandomX cache".into());
            }
            randomx_init_cache(cache, TEST.0.as_ptr().cast(), TEST.0.len());
            let vm = randomx_create_vm(flags, cache, std::ptr::null_mut());
            if vm.is_null() {
                randomx_release_cache(cache);
                return Err("can't start a RandomX machine".into());
            }
            let mut rx = RandomX { cache, vm, key: Some(TEST.0.to_vec()) };
            if crate::bytes::hex(&rx.hash(TEST.0, TEST.1)) != TEST.2 {
                return Err("this build of RandomX gets RandomX's own test hash wrong".into());
            }
            Ok(rx)
        }
    }

    // The 32-byte hash of `input` with `key`. A new key rebuilds the cache, which takes about a second.
    pub fn hash(&mut self, key: &[u8], input: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        unsafe {
            if self.key.as_deref() != Some(key) {
                randomx_init_cache(self.cache, key.as_ptr().cast(), key.len());
                randomx_vm_set_cache(self.vm, self.cache);
                self.key = Some(key.to_vec());
            }
            randomx_calculate_hash(self.vm, input.as_ptr().cast(), input.len(), out.as_mut_ptr().cast());
        }
        out
    }
}

impl Drop for RandomX {
    fn drop(&mut self) {
        unsafe {
            randomx_destroy_vm(self.vm);
            randomx_release_cache(self.cache);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_vector_and_key_change() {
        let mut rx = super::RandomX::new().unwrap();
        let other = rx.hash(b"another key", super::TEST.1);
        assert_ne!(crate::bytes::hex(&other), super::TEST.2);
        assert_eq!(crate::bytes::hex(&rx.hash(super::TEST.0, super::TEST.1)), super::TEST.2);
    }
}
