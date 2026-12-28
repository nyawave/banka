# Contributing

I develop banka alone, so an answer can take a few days. What helps most at the moment is trying it out
and telling me what did not work.

## Bugs and ideas

[Open an issue](https://github.com/nyawave/banka/issues), in English please. For a bug, say what you did,
what happened and what you expected, and add

- the output of `banka doctor` and `banka --version`,
- `banka logs NAME`, or `banka logs NAME --kernel` if the sandbox does not start.

Logs contain paths and host names of yours, so look through them first. Report vulnerabilities
[privately](docs/security.md#reporting-problems) instead.

## Pull requests

Small fixes are welcome right away. For anything larger, open an issue first: I may be working on the same
thing, or not want it in banka, and your time would be wasted.

[Development](docs/development.md) explains how to build and test. Before you send it:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

A fix needs a test that fails without it. Treat everything that comes from the sandbox, a project, an image
or the network as hostile.

By contributing you agree that your work is licensed under [Apache-2.0](LICENSE).
