fn main() {
    // The x86 COM runtime shares the main thread's stack.
    match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("gnu") => {
            println!("cargo:rustc-link-arg=--stack");
            println!("cargo:rustc-link-arg=8388608");
        }
        Ok("msvc") => println!("cargo:rustc-link-arg=/STACK:8388608"),
        _ => panic!("Use a supported Windows x86 linker"),
    }
}
