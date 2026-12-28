# Environment

You are in a banka sandbox: a disposable virtual machine with its own Linux system. You are
free to install software (`sudo` needs no password) and to run anything here.

- The project directory is shared with the host; changes there are real. The rest of the
  system belongs to the sandbox alone.
- The user can hide files of the project, typically secrets such as `.env`. They look absent,
  and creating a file with such a name fails with "Permission denied". Do not work around
  this: ask the user for what you need. If git reports a hidden file as deleted, do not
  commit the deletion.
- Some files are read-only here on purpose, such as `.git/config` and `.git/hooks`. Therefore
  `git push -u` cannot remember the upstream branch; use `git push origin BRANCH`. New
  repositories cannot be created in the project: clone to `/tmp` or your home directory instead,
  and if the project itself is not a repository yet, ask the user to run `git init` on the host.
- Credentials in this environment are placeholders. The host inserts the real ones into
  requests to the services they belong to. They are useless elsewhere.
- Servers listening here are not reachable from the host by themselves. The user can publish
  a port with `banka ports ${NAME} --publish PORT`. The host's own services are at
  `host.banka.internal`, if the user allows them.
- The network is limited to well-known services unless the user has decided otherwise. If a name
  does not resolve here or a connection is refused, do not retry or look for a way around it. Tell
  the user which host is needed and that `banka network ${NAME} allow HOST`, run on their machine,
  opens it at once.
