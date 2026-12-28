# Configuration

## `~/.config/banka/config.toml`

Defaults for new sandboxes. Everything is optional. On Windows the directory is `%APPDATA%\banka`.

```toml
cpus = 8                    # default: all, up to 16
memory = "8G"               # default: half of this machine's, up to 16G
disk = "64G"
idle_timeout = 600          # seconds without a session until a sandbox stops; 0: never
image = "node:22"           # another OCI image; default: Debian with common tools
docker = false              # Docker in every sandbox

network = "balanced"        # or open, locked
allow = ["host:5432"]
deny = ["*.example.com"]

hide = ["*.sqlite", "!.env.test"]
read_only = ["migrations/"]
private = ["node_modules"]
no_default_hide = false
unprotected_git = false
keep_chats = true           # when a sandbox is removed

secrets = ["github"]

[env]
EDITOR = "vim"
```

## `banka.toml` in a project

For everybody who works on the project. It can restrict sandboxes further and prepare them, but
not give them access to anything on the host: there, only your own settings count.

```toml
image = "node:22"
cpus = 4
memory = "4G"
docker = true
private = ["node_modules"]

# Runs once in every new sandbox, as the user `agent`, in the project directory.
setup = """
npm ci
sudo apt-get update && sudo apt-get install -y postgresql-client
"""

hide = ["infra/"]           # like .bankaignore
read_only = ["migrations/"]

# Only applied if it is stricter than your own setting. `allow` cannot add what that forbids.
network = "locked"
allow = ["registry.npmjs.org", "api.example.com"]

[env]
NODE_ENV = "development"
```

## Git

Commits in a sandbox carry your name: `user.name` and `user.email` that apply to the project on the
host end up in the `~/.gitconfig` of a new sandbox. `core.autocrlf` and `core.eol` come along for
the project, so that files with the line ends of Windows do not look modified. Nothing else of
your git configuration does.

## What agents are told

Each agent gets [a short description](../crates/banka/agents/notes.md) of its sandbox: that it may
install software, that some files are hidden or read-only on purpose, and what to do if the network or a
missing login is in the way. It is in the file that the agent reads at every start:

| Agent | File in the sandbox |
|---|---|
| Claude Code | `/etc/claude-code/CLAUDE.md` |
| Codex | `~/.codex/AGENTS.md` |
| Copilot CLI | `~/.copilot/copilot-instructions.md` |
| Antigravity CLI | `~/.gemini/AGENTS.md` |
| opencode | `~/.config/opencode/AGENTS.md` |

Instructions in the project, such as `CLAUDE.md` or `AGENTS.md`, work as usual. Your personal ones,
together with settings, skills and MCP servers of the agent on your machine, do not get into sandboxes.

## Your own agents

A file `~/.config/banka/agents/aider.toml` makes `banka run aider` work. A file with the name of a
built-in agent replaces it; [those](../crates/banka/agents) are good examples.

```toml
description = "Aider"
command = ["aider"]
unattended = ["--yes-always"]             # left out with --safe
setup = "uv tool install aider-chat"      # runs as the user `agent` when the template is built
secrets = ["openai", "anthropic"]         # used if they are stored
notes = "~/.aider.notes.md"               # gets a description of the sandbox
chats = ["~/.aider"]                      # directories that outlive the sandbox

[env]
AIDER_CHECK_UPDATE = "false"

[unattended_env]                          # left out with --safe
AIDER_YES_ALWAYS = "true"

[[files]]
path = "~/.aider.conf.yml"
action = "create"                         # or replace, append, merge_json
content = "analytics-disable: true\n"
```

## Images

A sandbox starts from an image, to which banka adds the agent. The default is Debian 13
(`debian:trixie`, from Amazon's public mirror of Docker's official images) with common tools. banka
downloads and builds this on your machine; it does not publish images of its own.

Any other Linux image for x86-64 works, too:

```sh
banka run claude --image node:22
banka run claude --image ghcr.io/me/dev:1
```

To use it every time, set `image` in one of the files above.

- banka's own set of tools is only part of the default image. In others it installs bash, curl, git,
  tar and CA certificates if they are missing, and sudo if possible. Copilot CLI needs an image
  with Node.js, Antigravity CLI one with glibc, which Alpine does not have.
- `ENV` counts. `USER`, `ENTRYPOINT` and `CMD` do not: agents always run as an ordinary user, with
  `sudo`.
- Images must be public. banka cannot log in to registries yet. A registry on this machine works, as in
  `localhost:5000/dev:1`.
- A tag is looked up once. `banka template update claude --all --image ghcr.io/me/dev:1` gets the
  current version, for new sandboxes.

For a few packages, `setup` in `banka.toml` is enough. It runs again in every new sandbox.

## Templates

The first sandbox of an agent installs it, all later ones start from the result.

```sh
banka template update claude          # latest version, for new sandboxes
banka template update claude --all    # with a fresh base system
banka template ls
banka template prune --all            # free disk space
```

Existing sandboxes keep their version. To renew one, remove it and run the agent again, or update
the agent inside of it. [Chats](#chats) survive that.

## Chats

What agents remember of your conversations is on a disk of its own, which `banka rm` leaves alone.
The next sandbox with the same name, agent and project gets it back, so that
`banka run claude -- --continue` goes on where you left off. No other sandbox sees it, nor does
the agent on the host.

```sh
banka chats                          # what there is, and how big
banka chats rm shop-claude           # delete the chats of a sandbox that is gone
banka rm --chats shop-claude         # delete a sandbox together with them
```

| Agent | What is kept |
|---|---|
| Claude Code | `~/.claude/projects` (chats and memory), `file-history`, `plans` |
| Codex | `~/.codex/sessions`, `archived_sessions` |
| Copilot CLI | `~/.copilot/session-state` |
| Antigravity CLI | `~/.gemini/antigravity-cli/conversations`, `~/.gemini/antigravity-cli/brain` |
| opencode | `~/.local/share/opencode`; this includes logins made in the sandbox |

- Chats quote what the agent has read. If you hide a file later, it may still be in there.
- An agent that was tricked by something it read can remember that, too. Delete the chats to start
  with a clean slate.
- Agents may tidy up by themselves: Claude Code deletes old chats, see its setting
  `cleanupPeriodDays`.
- `banka run --rm` keeps nothing. `keep_chats = false` in the configuration does the same for all
  new sandboxes. Sandboxes made by a version of banka without this feature keep their chats inside.

## Where data is stored

| | Linux | Windows |
|---|---|---|
| Configuration, your own agents | `~/.config/banka` | `%APPDATA%\banka` |
| Everything else | `~/.local/share/banka` | `%LOCALAPPDATA%\banka` |

The second one contains:

| Directory | Contents |
|---|---|
| `sandboxes/` | Per sandbox: its disk with everything installed in it, its settings and logs |
| `chats/` | One disk per sandbox with its [chats](#chats) |
| `images/`, `templates/` | Downloaded images and installed agents, shared by all sandboxes |
| `credentials/` | API keys, and logins made with `banka login` |
| `ca/` | The certificate authority that sandboxes trust |

Your project stays where it is and is never copied.

## Environment variables

| Variable | Meaning |
|---|---|
| `BANKA_HOME` | Keep everything (data, configuration, sockets) in this directory |
| `BANKA_KERNEL` | Guest kernel to use, an uncompressed `vmlinux` |
| `BANKA_LOG` | Log level, e.g. `debug`; for sandboxes started afterwards too |
| `BANKA_VERBOSE_BOOT` | Write the whole kernel log to `banka logs --kernel` |
