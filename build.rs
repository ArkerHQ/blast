//! Builds the in-VM relay (`relay/main.rs`) as one static binary, which the
//! `SmolVM` backend embeds and copies into a VM under mediated egress.

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=relay/main.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("blast-relay");
    let os = env::var("CARGO_CFG_TARGET_OS").expect("target OS");
    if os != "linux" && os != "macos" {
        fs::write(&out, []).expect("write an empty relay");
        return;
    }
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let target = if os == "macos" {
        format!(
            "{}-unknown-linux-musl",
            env::var("CARGO_CFG_TARGET_ARCH").expect("target architecture")
        )
    } else {
        env::var("TARGET").expect("TARGET")
    };
    let mut command = Command::new(&rustc);
    if os == "macos" {
        let sysroot = Command::new(&rustc)
            .args(["--print", "sysroot"])
            .output()
            .expect("rust sysroot");
        assert!(sysroot.status.success(), "read rust sysroot");
        let linker = PathBuf::from(
            String::from_utf8(sysroot.stdout)
                .expect("sysroot path")
                .trim(),
        )
        .join("lib/rustlib")
        .join(env::var("HOST").expect("host target"))
        .join("bin/rust-lld");
        command
            .arg("-C")
            .arg(format!("linker={}", linker.display()));
    }
    let status = command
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
    assert!(
        status.success(),
        "the Linux guest relay did not build; install its target with `rustup target add {target}`"
    );
}
