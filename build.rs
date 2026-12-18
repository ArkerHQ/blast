//! Builds static Linux guest helpers and a native output reader for tests.

use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    build("relay/main.rs", "blast-relay", true);
    build("relay/capture.rs", "blast-capture", true);
    build("relay/capture.rs", "host-capture", false);
}

fn build(source: &str, name: &str, guest: bool) {
    println!("cargo:rerun-if-changed={source}");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join(name);
    let os = env::var("CARGO_CFG_TARGET_OS").expect("target OS");
    if (os != "linux" && os != "macos" && os != "windows") || (os == "windows" && !guest) {
        fs::write(&out, []).expect("write an empty relay");
        return;
    }
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let target = if os != "linux" && guest {
        format!(
            "{}-unknown-linux-musl",
            env::var("CARGO_CFG_TARGET_ARCH").expect("target architecture")
        )
    } else {
        env::var("TARGET").expect("TARGET")
    };
    let mut command = Command::new(&rustc);
    if os != "linux" && guest {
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
        .join(format!("bin/rust-lld{}", env::consts::EXE_SUFFIX));
        command
            .arg("-C")
            .arg(format!("linker={}", linker.display()));
    }
    if guest {
        command.args(["-C", "target-feature=+crt-static"]);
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
            "--target",
            &target,
            source,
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
