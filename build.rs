//! Builds the in-VM relay (`relay/main.rs`) as one static binary, which the
//! `SmolVM` backend embeds and copies into a VM under mediated egress.

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=relay/main.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("blast-relay");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        fs::write(&out, []).expect("write an empty relay");
        return;
    }
    let target = env::var("TARGET").expect("TARGET");
    let status = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args([
            "--edition",
            "2021",
            "-C",
            "opt-level=3",
            "-C",
            "panic=abort",
            "-C",
            "strip=symbols",
            "-C",
            "target-feature=+crt-static",
            "--target",
            &target,
            "relay/main.rs",
            "-o",
        ])
        .arg(&out)
        .status()
        .expect("run rustc for the relay");
    assert!(status.success(), "the relay did not build");
}
