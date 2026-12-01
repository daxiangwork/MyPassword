fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");

    let lib = pkg_config::Config::new()
        .atleast_version("1.0.19")
        .probe("libsodium")
        .unwrap_or_else(|err| {
            panic!(
                "需要 libsodium >= 1.0.19（提供 HKDF-SHA-256）。当前未找到可用的库：{err}。\
                 Linux 可运行 scripts/build-libsodium.sh；macOS 可 brew install libsodium pkg-config，\
                 并把 PKG_CONFIG_PATH 指到它的 pkgconfig 目录。"
            );
        });

    println!("cargo:rustc-env=LIBSODIUM_VERSION={}", lib.version);
    for path in &lib.link_paths {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", path.display());
    }
}
