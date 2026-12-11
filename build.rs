// Compiles RandomX v1.2.3 (vendor/randomx, unchanged) into one static library, with the files and flags its own
// CMakeLists.txt uses for a default (not "native") build. Only the light-mode hashing API is called from Rust.
use std::path::PathBuf;

const SOURCES: &[&str] = &[
    "aes_hash.cpp", "argon2_ref.c", "argon2_ssse3.c", "argon2_avx2.c", "bytecode_machine.cpp", "cpu.cpp",
    "dataset.cpp", "soft_aes.cpp", "virtual_memory.c", "vm_interpreted.cpp", "allocator.cpp",
    "assembly_generator_x86.cpp", "instruction.cpp", "randomx.cpp", "superscalar.cpp", "vm_compiled.cpp",
    "vm_interpreted_light.cpp", "argon2_core.c", "blake2_generator.cpp", "instructions_portable.cpp", "reciprocal.c",
    "virtual_machine.cpp", "vm_compiled_light.cpp", "blake2/blake2b.c",
];

fn main() {
    let src = PathBuf::from("vendor/randomx/src");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    let mut files: Vec<&str> = SOURCES.to_vec();
    // RandomX turns hardware AES on only after checking the CPU at run time.
    let arch_flags: &[&str] = match arch.as_str() {
        "x86_64" => {
            files.extend(["jit_compiler_x86.cpp", "jit_compiler_x86_static.S"]);
            &["-maes"]
        }
        "aarch64" => {
            files.extend(["jit_compiler_a64.cpp", "jit_compiler_a64_static.S"]);
            if os == "macos" { &[] } else { &["-march=armv8-a+crypto"] }
        }
        _ => &[], // portable interpreter only
    };
    let base = |cpp: bool| {
        let mut build = cc::Build::new();
        build.cpp(cpp).include(&src).define("NDEBUG", None).opt_level(3).warnings(false);
        for flag in arch_flags {
            build.flag_if_supported(flag);
        }
        if cpp {
            build.flag_if_supported("-std=c++11");
        }
        if os == "linux" && arch == "aarch64" {
            build.define("HAVE_HWCAP", None);
        }
        build
    };
    let mut objects = Vec::new();
    for file in &files {
        let mut build = base(file.ends_with(".cpp"));
        if arch == "x86_64" && *file == "argon2_ssse3.c" {
            build.flag("-mssse3");
        }
        if arch == "x86_64" && *file == "argon2_avx2.c" {
            build.flag("-mavx2");
        }
        objects.extend(build.file(src.join(file)).compile_intermediates());
        println!("cargo:rerun-if-changed={}", src.join(file).display());
    }
    // One archive, linked with the C++ library.
    base(true).objects(&objects).compile("randomx");
    println!("cargo:rerun-if-changed=build.rs");
}
