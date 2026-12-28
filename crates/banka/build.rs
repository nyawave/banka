use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "x86_64-unknown-linux-musl";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let root = Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");

    println!("cargo::rerun-if-env-changed=BANKA_INIT");
    let init = match env::var_os("BANKA_INIT") {
        Some(p) => PathBuf::from(p),
        None => build_init(&root, &out.join("init")),
    };
    println!("cargo::rerun-if-changed={}", init.display());
    fs::copy(&init, out.join("banka-init")).expect("copy init");

    println!("cargo::rerun-if-env-changed=BANKA_EMBED_KERNEL");
    let kernel = match env::var_os("BANKA_EMBED_KERNEL").filter(|p| !p.is_empty()) {
        Some(p) => {
            let p = fs::canonicalize(root.join(p)).expect("BANKA_EMBED_KERNEL");
            println!("cargo::rerun-if-changed={}", p.display());
            format!("Some(include_bytes!({:?}))", p.to_str().expect("UTF-8 path"))
        }
        None => "None".into(),
    };
    let text = format!("/// zstd-compressed vmlinux\npub static KERNEL: Option<&[u8]> = {kernel};\n");
    fs::write(out.join("kernel.rs"), text).expect("write kernel.rs");
    let version = fs::read_to_string(root.join("kernel/VERSION")).expect("kernel/VERSION");
    println!("cargo::rerun-if-changed={}", root.join("kernel/VERSION").display());
    println!("cargo::rustc-env=BANKA_KERNEL_VERSION={}", version.trim());
}

fn build_init(root: &Path, target_dir: &Path) -> PathBuf {
    for dir in ["crates/banka-init", "crates/banka-proto"] {
        println!("cargo::rerun-if-changed={}", root.join(dir).display());
    }
    let mut cmd = Command::new(env::var_os("CARGO").unwrap());
    // Flags and wrappers meant for the host build do not apply to the guest's.
    for (key, _) in env::vars_os() {
        let k = key.to_string_lossy();
        if k.starts_with("CARGO_ENCODED") || k == "RUSTFLAGS" || k.starts_with("RUSTC") {
            cmd.env_remove(&key);
        }
    }
    let linker = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER";
    if cfg!(windows) && env::var_os(linker).is_none() {
        cmd.env(linker, "rust-lld");
    }
    let status = cmd
        .current_dir(root)
        .args(["build", "--package", "banka-init", "--profile", "init", "--target", TARGET])
        .arg("--target-dir")
        .arg(target_dir)
        .status()
        .expect("run cargo");
    assert!(
        status.success(),
        "cannot build banka-init; is the target installed? Try: rustup target add {TARGET}"
    );
    target_dir.join(TARGET).join("init/banka-init")
}
