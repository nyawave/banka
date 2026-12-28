# Which files the agent sees

A sandbox gets the project directory, minus what is hidden. To the agent a hidden file does not
exist: it is missing from listings, opening it fails with "No such file or directory", and a file
with that name cannot be created. The host decides this for each access, so neither root in the
sandbox nor a clever path gets around it.

`banka files` shows the result for a directory or a sandbox:

```console
$ banka files
~/shop: 1284 files visible
  hidden     .env
  hidden     infra/prod/
  read-only  .git/config
  read-only  .git/hooks/
```

## Where rules come from

All patterns have the syntax of `.gitignore`. Those that hide or protect ignore the case of ASCII
letters, since `.ENV` and `.env` are the same file on some systems. Those that reveal do not.

| Source | Can hide | Can reveal | For |
|---|---|---|---|
| Built-in list | yes | | `.env`, `.env.*`, `.ssh/`, `.aws/`, `.netrc`, private keys and other typical secrets |
| `~/.config/banka/config.toml` | yes | yes | all of your projects |
| `--hide`, `--show`, `--only` | yes | yes | one sandbox |
| `.bankaignore`, `banka.toml` | yes | no | everybody who works on the project |

Of the first three, the last pattern that matches decides. Files in the project can only add to
that: a repository you cloned must not be able to expose your secrets.

```sh
banka run claude --hide 'infra/' --hide '*.sqlite'   # hide more
banka run claude --show .env.test                    # reveal something
banka run claude --only src/ --only Cargo.toml       # nothing but these
banka run claude --read-only 'migrations/'           # read, but not change
banka files shop-claude --hide 'notes/'              # change a running sandbox
```

`--only` patterns without wildcard at the start refer to the project's top directory. With
`--only`, git works in the sandbox only if you list `.git` too.

Changes take effect within seconds, without a restart. That includes edits of `.bankaignore` on
the host. The sandbox itself cannot change this file.

## Files that would run on the host

Git executes what `.git/config` and the hooks say, the next time *you* use it. Even a plain
`git status` does. Therefore they are read-only in the sandbox, in all repositories within the
project, including submodules and worktrees. If its `core.hooksPath` names a directory of the project,
such as `.husky`, that is read-only as well, and so are files of the project that git's configuration
includes, for example with `include.path = ../.gitconfig`. Scripts that it calls in other ways, as
filters or `core.fsmonitor`, are not found; protect them with `--read-only`.

New repositories cannot be created within the project, because git on the host would also look into
those in subdirectories. This has side effects:

- Files called `HEAD` cannot be created or changed outside of `.git`. Together with a few others,
  they would make git take any directory for a repository.
- `git push -u` cannot save the upstream branch.
- Run `git init` outside.
- `git clone` works only outside of the project, for example in `/tmp`, or in a directory that
  belongs to the sandbox. Some build tools clone, too. Make their directories private, for instance
  with `--private build` for CMake or `--private .terraform` for Terraform.

`--unprotected-git` turns all of this off. Bare repositories are protected if they are the project
itself or directly in it, as is common with worktrees, but not further down. Git ignores all of
them after `git config --global safe.bareRepository explicit`, which is a good idea anyway.

Other files have the same property and are not protected, because agents have to edit them: build
scripts, `package.json`, editor tasks, `.claude/settings.json`. Review changes before you run them
outside, or make them read-only with `--read-only`.

## Hidden files that git tracks

**Hiding a file does not hide its history.** Everything that was ever committed is in `.git`, and the
sandbox can read it there, for example with `git show HEAD:infra/prod/key`. That is also true for an
`.env` that was committed once and removed later. Replace such secrets, or start the sandbox with
`--hide .git`.

If a hidden file is part of the repository, git in the sandbox takes it for deleted. banka warns
about it, and agents are told not to commit such deletions, but it is better to either show the
file or stop tracking it.

## Directories the sandbox should have for itself

`--private node_modules` puts a directory on the sandbox's own disk. The host's version stays as it
is, and installing packages is faster. Relative to the project, as often as needed.

## More directories

```sh
banka run claude . ../shared-lib ~/datasets:/data:ro
```

The first directory is the project. The others appear at the same path as on the host unless you give
another one, as with `/data` here. `:ro` makes a directory read-only. Directories can only be added
when a sandbox is created.

The rules for hiding apply to each directory, and `.bankaignore` is read from each. `--only` applies
to the project alone. No directory may contain another, since a file hidden in one would show up in
the other.

A single file can be shared, too. Most editors do not change a file but replace it by a new one,
which the sandbox may not read before its next start: its process on the host has access to
nothing but what was shared.

## Using files on both sides at once

Changes made on one side appear on the other, but two things do not cross the border:

- **Locks.** `flock` and `fcntl` locks taken in the sandbox are unknown on the host, and the other
  way round. Programs that rely on them can damage their data when they run on both sides at the
  same time, SQLite databases above all. Cargo does not notice either that somebody else is
  writing to `target/`. Keep such files on the sandbox's disk with `--private target`, or use them
  on one side at a time. Lock files that work by their existence, as in git, are fine.
- **Notifications.** `inotify` reports only changes made on the same side. If a development server
  in the sandbox has to react to edits on the host, switch it to polling, for example with
  `CHOKIDAR_USEPOLLING=1`.

Each file that the sandbox has in its cache takes one file descriptor on the host. If programs in
the sandbox fail with "Too many open files in system", raise the hard limit (`ulimit -Hn`). Most
systems allow 524288, which is plenty.

## On Windows

`C:\Users\me\shop` is `/c/Users/me/shop` in the sandbox. Only directories on local NTFS and ReFS
drives can be shared.

- **Names.** Upper and lower case do not matter, as usual on Windows, and rules treat all letters
  that way. `file:stream` is an ordinary file name in the sandbox. Characters that Windows forbids
  in names are stored the way WSL does it, so both understand each other's files. The names of
  devices, such as `nul`, cannot be created.
- **Short names.** Those such as `GIT~1` do not work in the sandbox. It can notice, though, that
  one is taken: creating a file `ENV~1` fails if this is the short name of a hidden `.env`.
- **Patterns.** Write `infra/prod`, not `infra\prod`. In a pattern, a backslash takes away the
  special meaning of the character after it, as in `\[id\]`, and is an error elsewhere.
- **Links.** Nothing in the sandbox follows a link on the host: a junction or symlink appears as a
  symlink, and leads to what the sandbox has at that path. Symlinks from the sandbox work for
  Windows programs too if the developer mode is on and they point to something that exists in the
  same share. Others are stored as WSL's, which Windows programs cannot follow.
- **Permissions.** Modes are stored as WSL does it and Windows programs ignore them, except that a
  file which nobody may write gets the read-only attribute. Files without a mode have 755.
- **Several names.** If a file has several names in the share and one of them is hidden or read-only,
  the sandbox cannot write to it by the others either.
- **OneDrive.** Files that are only in the cloud are fetched when the sandbox reads them.
- **Files in use.** Programs on the host can move, replace and delete everything that the sandbox
  reads. The other way round, changing a file fails with "Device or resource busy" if a program
  on the host does not let go of it within half a second. A file that the host deletes or replaces
  is gone for the sandbox too, even if a program there has it open for reading.
- **Programs in the project.** `cmd.exe` looks for programs in the current directory first, so a
  `git.bat` that the sandbox left there would run instead of git. Use PowerShell, or set the
  environment variable `NoDefaultCurrentDirectoryInExePath` to 1.
- **Looking at the project.** Explorer reads shortcuts, `desktop.ini` and similar files in a folder
  that it shows. These can name an icon on another computer, which Explorer then may contact, and
  Windows may try to log in there. An editor or a terminal does not do that.
- **Speed.** Microsoft Defender examines every new file, which can take far longer than to write it.
  Putting projects on a Dev Drive or using `--private node_modules` helps.
