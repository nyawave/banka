# Development

## Building

You need Rust and a C compiler, on Windows the build tools of Visual Studio. rustup installs the right
version of Rust from `rust-toolchain.toml`.

The guest kernel has to be built on Linux, with `flex bison libelf-dev bc`. If you are on Windows, copy
`dist/vmlinux` from a Linux machine, or take the artifact `vmlinux` from a CI run.

```sh
kernel/build.sh                                 # takes a few minutes, writes dist/vmlinux
cargo build --release                           # finds the kernel in dist/
target/release/banka doctor
```

`banka` then needs `dist/vmlinux` at run time. To get a single file that contains the kernel:

```sh
BANKA_EMBED_KERNEL=dist/vmlinux.zst cargo build --release
```

`kernel/build.sh` takes the directory for its result as an argument, and these variables:

| Variable | Effect |
|---|---|
| `BANKA_KERNEL_CACHE` | Where to unpack the sources |
| `FORMAT=bzImage` | Build that instead of `vmlinux` |
| `EXTRA_CONFIG`, `EXTRA_PATCH` | Files to add |

`banka-init`, the first process in the guest, is built and embedded automatically.

## Testing

| Command | What it tests | Needs |
|---|---|---|
| `cargo test --workspace` | everything that works without a virtual machine | |
| `cargo test -p banka-vmm --test vm` | boots guests and measures them | hypervisor, `dist/vmlinux` |
| `scripts/e2e.sh target/release/banka` | real sandboxes with real images | hypervisor, internet |
| `scripts/e2e.sh target/release/banka network` | one of these tests | hypervisor, internet |

The end-to-end tests use their own directory and do not touch your sandboxes. On Windows, run them in
Git Bash; they need Python with `pywinpty`.

The tests of `banka-vmm` are skipped without a hypervisor or kernel. These variables change that:

| Variable | Effect |
|---|---|
| `BANKA_REQUIRE_VM=1` | Fail instead of skipping |
| `BANKA_VM_BOOTS=50` | Boot each kind of guest 50 times, to find races |
| `BANKA_WHP_PLAIN=1` | On Windows, do without the interfaces of Hyper-V, as before Windows 11 |

CI runs all of this on Ubuntu 24.04 and Windows Server 2022 and 2025.

On a Linux machine without KVM, `scripts/nested-test.sh` runs a command in an emulated machine that has
it. This is about 50 times slower than hardware.

```sh
FORMAT=bzImage EXTRA_CONFIG=kernel/nested-test-host.config \
  EXTRA_PATCH=kernel/nested-test-host.patch kernel/build.sh /tmp/host
L1_KERNEL=/tmp/host/bzImage scripts/nested-test.sh SCRATCH_DIR COMMAND...
```

The command sees the files of your machine, but can write only to `/scratch`, which is `SCRATCH_DIR`. This
needs `qemu-system-x86_64` and `busybox-static`.

To see whether tests notice a mistake at all, break the code on purpose with
[cargo-mutants](https://mutants.rs), for example
`cargo mutants --workspace -f crates/banka-net/src/policy/mod.rs`.

## Benchmarks

```sh
cargo test --release -p banka-fs --test bench -- --ignored --nocapture
cargo test --profile dev-opt -p banka-net --test speed -- --ignored --nocapture
```

## Debugging

- `banka logs NAME` shows the supervisor's log, with `--kernel` that of the guest.
- `BANKA_LOG=debug` and `BANKA_VERBOSE_BOOT=1` make both more detailed from the next start on.
- `cargo run -p banka-vmm --example boot` starts a guest without the rest of banka. Arguments: `KERNEL
  INIT BASE.erofs DATA.ext4 SHARE_DIR CPUS MEMORY_MIB COMMAND [ARG...]`.
- `cargo run -p banka-image --example pull -- STORE_DIR IMAGE` downloads an image without starting anything.
- `cargo run -p banka-net --example tap -- --netns guest` connects the gateway to a network namespace
  (created with `ip netns add guest`), to test it with programs such as `iperf3`. Needs root.

## Releasing

1. Set `version` in `Cargo.toml` and run `cargo build`, which updates `Cargo.lock`. Commit both.
2. Wait until CI is green for this commit. To try the build itself, start the workflow *Release* by hand: it
   does everything except publishing.
3. `git tag v0.1.0 && git push origin v0.1.0`, with the version from step 1.

The workflow builds and tests banka on both systems, and publishes it with checksums, licences and the
sources of the kernel. Then edit the release to say what is new. The README needs no changes: its links
lead to the latest release.
