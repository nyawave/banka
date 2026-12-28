# Security

## What a sandbox is meant to prevent

An agent runs commands that nobody has read before, on the basis of texts that somebody else may
have written. banka assumes that at some point it will do something harmful, be it by mistake or
because of an injected prompt, and that it has complete control of its virtual machine then.

It must not be able to

- read or change files outside of the shared directories, or hidden ones inside,
- take tokens and keys along,
- reach other machines in your network, or services on your machine,
- persist on the host through git's configuration or hooks.

## How

1. **A virtual machine.** The guest has its own kernel. The only ways out are a handful of virtual
   devices, implemented in Rust, that treat everything from the guest as hostile.
2. **A restricted supervisor.** The process behind the devices gives up access to all files that
   are not part of the sandbox (Landlock) and the ability to start programs (seccomp) before the
   guest starts. Giving up files needs Linux 5.19 or newer; `banka doctor` tells if it works. The
   process runs as you, never as root. [Windows](#on-windows) allows less of that.
3. **Credentials elsewhere.** See [credentials.md](credentials.md). Refresh tokens and stored keys
   are held by yet another process.
4. **Distrust of the project.** `.bankaignore` and `banka.toml` cannot reveal files or open the
   network. They can choose the image, the setup script, environment variables and, within limits,
   the size of the sandbox. Images are downloaded by banka itself, not through the sandbox's network
   rules.
5. **Careful copies.** `banka cp` unpacks where no sandbox has access and does not follow links that
   a sandbox may have left in your project.

## On Windows

The virtual machine, the rules for files, the network and the handling of credentials are the same
as on Linux. The second wall, which only matters to a guest that has found a hole in the first
one, is lower: Windows has nothing with which a program could give up its access to files. The
supervisor locks itself in as far as possible. It cannot start programs or load new code, has no
access to the desktop and the clipboard, and gives up the privileges of an administrator. But it
could still open the files that you can open.

Do not run banka as an administrator; nothing in it needs that.

## What it does not prevent

- **Damage to the project itself.** The agent may change and delete the files it works on. Commit
  often. Hidden and read-only files are safe.
- **Code that you run later.** The agent can edit `package.json`, build scripts or editor
  settings, and you may execute them outside. Review changes first. The same goes for a rebase or
  merge that was begun in the sandbox: abort it there instead of continuing it outside.
- **Old versions of hidden files.** What was ever committed can be read from the repository, even if
  the file itself is hidden.
- **Disclosure of what the agent sees.** By default it can only reach well-known services, but
  some of these accept data from anybody. Use `--network locked` for confidential code.
- **Misuse of logins while it runs.** It can use your Claude account and the secrets you gave it,
  for their own services, as long as the sandbox runs.
- **Other programs on the host.** Logins and keys are stored unencrypted in files that only you can
  read. A program that runs as you can read them, too.
- **Escape sequences.** Terminal output of the agent reaches your terminal unfiltered, as with ssh.
- **Side channels.** Sandboxes share CPUs with the host. The guest kernel runs without mitigations
  against attacks among its own processes; those of the host stay in place.
- **Denial of service.** CPU, memory and disk of a sandbox are limited, but it may use them.

## Reporting problems

Please report vulnerabilities privately through GitHub: *Security* → *Report a vulnerability*.
