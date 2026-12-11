# Third-party notices

## RandomX

`vendor/randomx/src/` is RandomX v1.2.3, from
https://github.com/tevador/RandomX/archive/refs/tags/v1.2.3.tar.gz (SHA-256 of that archive:
`096af0bbe9d0dfeed6962c8541cd8f705a7ee2cfc2a6f433bcecc56941b720b8`). Its `src/` folder is kept byte for byte,
without `src/tests/`. Nothing is changed. `build.rs` compiles it with the files and flags its own `CMakeLists.txt`
names for a default build.

RandomX is under the BSD 3-Clause licence, kept with its sources in `vendor/randomx/LICENSE`.

## NIST ACVP test vectors

`vectors/acvp-ml-dsa-65.json` and `vectors/acvp-slh-dsa-sha2-128s.json` are signature verification cases from NIST's
Automated Cryptographic Validation Protocol server, https://github.com/usnistgov/ACVP-Server, commit
`a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324`: `gen-val/json-files/ML-DSA-sigVer-FIPS204/` and
`gen-val/json-files/SLH-DSA-sigVer-FIPS205/`, the ML-DSA-65 and SLH-DSA-SHA2-128s cases. Each file's `source` field
names where its cases come from. These are works of the United States government and not subject to copyright in
the United States.

## Rust crates

The crates in `Cargo.toml` (`fips204`, `fips205`, `scrypt`, `sha2`, `num-bigint`, `serde_json`, `cc`) and their
dependencies are fetched by Cargo when building and are not part of this repository. Each comes with its own licence.
