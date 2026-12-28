# Architecture

banka runs every agent in a virtual machine of its own. There is no daemon, no container runtime
and no root on the host: a sandbox is one ordinary process that belongs to the user.

```
 host                                                      guest (microVM)
┌───────────────────────────────────────────────┐        ┌──────────────────────────────┐
│ banka run ──ctl.sock──┐                       │        │ banka-init (PID 1)           │
│                       ▼                       │ vsock  │   ├─ sessions, terminals     │
│  supervisor, one process per sandbox          │◄──────►│   └─ dockerd (optional)      │
│   ├─ VMM: vCPUs, virtio devices               │        │                              │
│   ├─ file server: which files exist ──────────┼─virtio─┤ /home/me/project (virtio-fs) │
│   ├─ network gateway: which hosts exist ──────┼─virtio─┤ eth0                         │
│   │    └─ broker: swaps placeholders          │  -net  │                              │
│   └─ disks ───────────────────────────────────┼─virtio─┤ / (overlayfs)                │
│        ▲ access tokens                        │  -blk  │                              │
│  credential helper: files, refresh            │        └──────────────────────────────┘
└───────────────────────────────────────────────┘
```

| Crate | Job |
|---|---|
| `banka` | Command line, supervisor, templates, credentials |
| `banka-vmm` | Virtual machine monitor for KVM and the Windows Hypervisor Platform, with its virtio devices |
| `banka-fs` | virtio-fs server that enforces the visibility rules |
| `banka-net` | Userspace TCP/IP gateway, network policy, TLS interception |
| `banka-image` | Pulls OCI images, writes EROFS and ext4 without external tools |
| `banka-init` | PID 1 of the guest, a static binary embedded in `banka` |
| `banka-proto` | Messages between host and guest |
| `kernel/` | Configuration and build script of the guest kernel |

## Why Rust

Go would have been quicker to write, and its libraries for OCI images are better. What decided it:

- **The hot paths are unusual.** The file server and the network gateway work directly on guest
  memory and wake up for every request. A garbage collector and goroutine switches cost the most
  exactly there, and pointers into guest memory do not fit Go's memory model.
- **The guest is hostile by assumption.** Descriptors, FUSE requests and packets come from code we
  do not trust. Bounds checks, no data races in safe code and `unsafe` that is confined to a few
  audited modules are worth more here than development speed.
- **seccomp and Landlock are per thread.** The Go runtime starts threads whenever it likes; in
  Rust the walls go up before the first one exists.
- **PID 1 of the guest** is under 1 MB and starts in no time.
- The ecosystem for this kind of software (`kvm-ioctls`, `virtio-bindings`, `rustls`, `smoltcp`)
  is in Rust: Firecracker, Cloud Hypervisor and crosvm are written in it.

## Boot

The VMM loads an uncompressed kernel straight into memory and starts it in 64-bit mode: no
firmware, no boot loader, no PCI, no ACPI. Devices are announced on the kernel command line. The
kernel has everything built in and nothing it does not need.

The initramfs contains two files: `banka-init` and a JSON document that describes the sandbox.
Init mounts the disks, stacks them, mounts the shares, configures the network and then listens on
vsock. `banka` is done waiting when init answers.

## The virtual machine

Both hypervisors run the same kernel with the same devices. Most of `banka-vmm` does not know which
one it is; what differs is in `src/kvm` and `src/whp`:

| | Linux | Windows |
|---|---|---|
| Hypervisor | KVM | Hyper-V, through the Windows Hypervisor Platform (WHP) |
| Interrupt controllers | KVM's | Hyper-V's for the CPUs, our own IOAPIC for devices |
| Clock and timers | kvm-clock, TSC deadline timer | Hyper-V's reference TSC page and synthetic timers |
| A device's doorbell | eventfd | event, set by the hypervisor |
| Interrupts from devices | eventfd | a call into the hypervisor |
| Guest memory | huge pages on first touch | reserved, allocated in 2 MiB chunks on first touch |
| Freed guest memory | `MADV_DONTNEED` | decommitted, so that other programs can have it |

The goal in both cases is that a running guest never has to wait for our process to handle an exit:
these cost microseconds on KVM and ten times that on Windows, where a device register that is not a
doorbell means two switches between the hypervisor, the Windows kernel and us. Doorbells and timers
are the hypervisor's business, idle CPUs sleep there, and a small patch (`kernel/patches`) keeps the
guest from asking devices for an interrupt status that never changes.

Memory of a guest is not promised in advance: if Windows has none left when the guest needs it, even
after a second, the virtual machine ends with a message that says so. The largest guest can therefore
have more memory than the host has free, as on Linux.

WHP does not offer everything to everyone. Before Windows 11 and Server 2022 it cannot show the
interfaces of Hyper-V to a guest. There the guest uses the TSC and the APIC timer and asks for their
frequencies in the way that VMware has established. That works as well, but a guest with several
CPUs is somewhat slower.

## The root filesystem

```
 overlayfs   upper   data.ext4         this sandbox's changes, sparse
             lower   <agent>.ext4      e.g. Claude Code        ┐
             lower   <base>.ext4       tools, Node.js, Python  ├ shared, read-only
             lower   rootfs.erofs      OCI image               ┘
```

The agent's chats are on one more disk, which is not part of this stack but mounted in the
directories concerned. It stays when the sandbox goes. The host never reads it.

Layers are built once, by running a script in a temporary sandbox and keeping its disk. A new
sandbox adds an empty sparse disk on top, which takes milliseconds and next to no space. Deleted
data is handed back to the host through `discard`, unused memory through free page reporting.

## Files

The project is not copied: the guest mounts it with virtio-fs at the same absolute path as on the
host. For each name that the guest looks up, the server in the supervisor consults the rules. For
a hidden file the answer is that it does not exist. Root in the guest cannot change that, since
the decision is made outside of the virtual machine. See [visibility.md](visibility.md).

- Lookups go from descriptor to descriptor: no symlink is ever followed on the host. On Windows,
  where open files are in the way of other programs, the server keeps ids instead and opens
  directories by these.
- The rules are applied to the real location of a file, so renaming a directory does not help.
- `node_modules` and the like can live on the sandbox's own disk instead (`--private`).

## Network

The guest's network card is connected to a TCP/IP stack in the supervisor. It answers DNS queries,
decides about each connection and then opens an ordinary socket on the host. This needs no
privileges, no bridge and no firewall rules, and works with VPNs and proxies as any program does.

Connections pass through unread, with one exception: those to hosts for which the sandbox has
credentials are terminated and re-encrypted, using a certificate authority that exists only on
this machine and is trusted only in sandboxes. See [credentials.md](credentials.md).

## Processes and their limits

- **Supervisor.** Before it starts the virtual machine it gives up what it does not need. Landlock
  restricts it to the shares, its own disk and its logs, seccomp forbids new programs, mounts,
  `ptrace`, connections to other programs' Unix sockets and more. It can read the description of
  the sandbox, but not change it. A guest that breaks out of its virtual machine
  would find itself there. On Windows the supervisor can give up less, see
  [security.md](security.md#on-windows).
- **Credential helper.** Owns refresh tokens and files such as `~/.claude/.credentials.json`. It
  answers the supervisor with access tokens that expire within hours, and with a stored key when a
  request needs it. Each sandbox has a helper of its own, which knows what that one may use and
  refuses everything else.
- **Clients** (`banka run`, `banka exec`) only connect a terminal with a process in the guest and
  can come and go. The virtual machine stops when nobody has used it for ten minutes.
