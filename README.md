<div align="center">

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img src="docs/images/logo-light.svg" alt="Banka" width="270">
</picture>
</h1>

**Give coding agents a computer of their own, not yours.**

<a href="LICENSE"><img src="docs/images/badges/license.svg" alt="License: Apache-2.0" height="28"></a>
<a href="#requirements"><img src="docs/images/badges/linux.svg" alt="Linux with KVM" height="28"></a>
<a href="#requirements"><img src="docs/images/badges/windows.svg" alt="Windows with Hyper-V" height="28"></a>
<a href="docs/development.md"><img src="docs/images/badges/rust.svg" alt="Built with Rust" height="28"></a>
<a href="#status"><img src="docs/images/badges/status.svg" alt="Status: alpha" height="28"></a>

[Installation](#installation) ·
[Quick start](#quick-start) ·
[Usage](#usage) ·
[Documentation](#documentation) ·
[Comparison](#compared-to-docker-sandboxes)

<img src="docs/images/demo.svg" alt="banka files lists .env as hidden. In the sandbox, sudo cat .env fails with 'No such file or directory', and a request to 192.168.1.1 is blocked." width="760">

</div>

banka runs Claude Code, Codex and other agents in small virtual machines. The agent works on your
project with its permission prompts turned off. It can install packages, run Docker and break its own
system, but it cannot read your `.env`, take your tokens or look around on the rest of your disk.

The name is Russian: a *banka* (банка) is a jar.

## Why banka

- **Files you hide do not exist.** `.env`, private keys and similar files are hidden by default, even
  from root in the sandbox. You decide about the rest with patterns as in `.gitignore`.
  Only what was once committed to git [stays readable](docs/visibility.md#hidden-files-that-git-tracks).
- **A real virtual machine.** Each sandbox has its own Linux kernel. There is no Docker, no WSL, no
  background service and no root involved, only one program.
- **Your tokens stay with you.** The sandbox gets placeholders. banka puts the real ones into requests
  on their way out, and only for the service they belong to.
- **A network with limits.** The agent reaches package registries, git hosting, AI services and
  documentation, but not your local network or the rest of the internet, unless you allow it.
- **Quick and cheap.** An existing sandbox starts in 0.1 to 0.3 seconds, gives unused memory back and
  stops on its own.

## Installation

banka is a single file without dependencies. On **Linux**, make sure that `~/.local/bin` is in your `PATH`:

```sh
mkdir -p ~/.local/bin
curl -fL https://github.com/nyawave/banka/releases/latest/download/banka-x86_64-linux.tar.gz |
  tar -xz -C ~/.local/bin banka
```

On **Windows**, in PowerShell. Open a new terminal afterwards:

```powershell
$dir = "$env:LOCALAPPDATA\Programs\banka"
curl.exe -fLo "$env:TEMP\banka.zip" https://github.com/nyawave/banka/releases/latest/download/banka-x86_64-windows.zip
Expand-Archive "$env:TEMP\banka.zip" $dir -Force
$path = [Environment]::GetEnvironmentVariable("Path", "User")
if ($path -notlike "*$dir*") { [Environment]::SetEnvironmentVariable("Path", "$path;$dir", "User") }
```

To update, run `banka stop --all` and install again; sandboxes stay as they are. All versions with their
checksums are on the [releases page](https://github.com/nyawave/banka/releases). You can also
[build banka yourself](docs/development.md#building).

## Quick start

```sh
banka doctor          # is this machine ready?
cd ~/shop
banka run claude      # the first start installs the agent, which takes about a minute
```

If you are logged in to Claude Code or Codex on this machine, the sandbox uses that login. Otherwise,
run `banka login claude` once.

### Requirements

- **Linux** on x86-64 with KVM, kernel 5.19 or newer. Your user needs access to `/dev/kvm`: run
  `sudo usermod -aG kvm $USER` and log in again.
- **Windows** 11, or 10 from version 2004, on x86-64. Turn on the hypervisor once in PowerShell as an
  administrator, then restart:

  ```powershell
  Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform
  ```

macOS and ARM are not supported yet.

## Agents

| Agent | Command | Login |
|---|---|---|
| Claude Code | `banka run claude` | your subscription, or an API key |
| Codex | `banka run codex` | your ChatGPT account, or an API key |
| Antigravity CLI | `banka run antigravity` | Gemini API key, or log in inside the sandbox |
| Copilot CLI | `banka run copilot` | token, or log in inside the sandbox |
| opencode | `banka run opencode` | API keys, or log in inside the sandbox |
| None | `banka run shell` | |

Sandboxes come with Debian 13, git, gh, Node.js, Python, uv and a C compiler. You can use
[another image](docs/configuration.md#images) or [add your own agent](docs/configuration.md#your-own-agents).

## Usage

```sh
banka run claude -- --continue        # pass arguments to the agent
banka ls                              # list sandboxes
banka shell shop-claude               # open a shell in one
banka exec shop-claude -- npm test    # run a command
banka cp shop-claude:/tmp/report.html .
banka stop shop-claude
banka rm shop-claude                  # your project and the chats stay
```

A sandbox belongs to one project and one agent. Leave the agent, and the sandbox stops after ten
minutes. Run the same command again, and you are back in it, with everything that was installed. It
stays until you remove it.

### Files

```sh
banka files                                  # what would a sandbox see here?
banka run claude --hide 'infra/'             # hide more
banka run claude --only src/ --only docs/    # show nothing else
banka run claude --read-only migrations/
banka run claude . ../lib ~/data:/data:ro    # add other directories
```

List patterns in `.bankaignore` to hide files for everyone who works on the project.
[More about files](docs/visibility.md)

### Logins and keys

```sh
gh auth token | banka secret set github
banka run claude --secret github             # the agent can push and open pull requests
```

[More about credentials](docs/credentials.md)

### Network

```sh
banka run claude --allow api.example.com     # in addition to well-known services
banka run claude --network open              # the whole internet
banka run claude --network locked            # nothing but what you allow
banka run claude -p 3000                     # http://localhost:3000 leads into the sandbox
banka network shop-claude log --denied       # what was blocked?
```

[More about the network](docs/network.md)

## Compared to Docker Sandboxes

[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) (`sbx`) follow the same idea and use the same
hypervisors, KVM and the Windows Hypervisor Platform. The main differences, as of December 2026:

| | banka | Docker Sandboxes |
|---|---|---|
| Hide single files | yes, `.env` by default | [not documented, the agent can read `.env`](https://docs.docker.com/sandboxes/workspaces/) |
| Git hooks | read-only | [writable with a direct mount](https://docs.docker.com/sandboxes/security/isolation/) |
| Work on a clone of the project | no | [yes](https://docs.docker.com/sandboxes/security/isolation/) |
| Network by default | well-known services only | [blocked unless allowed](https://docs.docker.com/sandboxes/security/defaults/) |
| Docker in the sandbox | with `--docker` | [always](https://docs.docker.com/ai/sandboxes/agents/) |
| Account | none | [Docker account](https://docs.docker.com/ai/sandboxes/install/) |
| macOS | no | [14 or later, Apple silicon](https://docs.docker.com/ai/sandboxes/install/) |
| Linux on ARM | no | [yes](https://docs.docker.com/ai/sandboxes/install/) |
| Dashboard, MCP gateway, cloud, policies for organisations | no | [yes](https://docs.docker.com/ai/sandboxes/) |

## Status

banka is young. Before version 1.0, commands and files can change from one version to the next; the
[release notes](https://github.com/nyawave/banka/releases) tell what to look out for.

Automated tests boot real sandboxes on Linux and on Windows Server. They cover files, the network,
credentials, Docker, and the installation of Claude Code and Codex. Other agents and desktop versions of
Windows depend on [reports](https://github.com/nyawave/banka/issues) from people who use them.

## Documentation

- [Files](docs/visibility.md): what the agent sees, and how to change it
- [Credentials](docs/credentials.md): logins and API keys
- [Network](docs/network.md): rules, ports and proxies
- [Configuration](docs/configuration.md): settings, images, your own agents, chats, where data is stored
- [Security](docs/security.md): what banka protects against, and what not
- [Architecture](docs/architecture.md): how it works
- [Development](docs/development.md): building and testing
- [Contributing](CONTRIBUTING.md): reporting bugs and changing the code

To report a vulnerability, see [Security](docs/security.md#reporting-problems).

## License

[Apache-2.0](LICENSE). The guest kernel is Linux, licensed under GPL-2.0. Its configuration, patches
and build script are in [`kernel/`](kernel), and its sources are part of each release.
