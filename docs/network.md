# Network

All traffic of a sandbox goes through a gateway on the host that decides about each connection.

## Presets

| Preset | Allows |
|---|---|
| `balanced` (default) | well-known services for developers, on the ports for HTTP and HTTPS, and git over SSH |
| `open` | the public internet |
| `locked` | only what you allow explicitly |

`balanced` covers AI providers, git hosting, the package registries of all common languages, container
registries, Linux distributions, databases and tools, and documentation.
[This is the list](../crates/banka-net/src/policy/preset.rs). If something is missing that many
people need, please open an issue.

Your own servers and the APIs that your project talks to are not on it. When you leave the agent,
banka shows what was blocked and how to allow it:

```sh
banka network shop-claude allow api.example.com   # this sandbox, at once
banka run claude --network open                   # no list for this sandbox
```

For all new sandboxes, set `allow = ["api.example.com"]` or `network = "open"` in the
[configuration](configuration.md). The hosts of [secrets](credentials.md#api-keys-and-other-secrets)
that you give to a sandbox are allowed automatically
with `balanced`, but not with `locked`.

In every preset these stay blocked until you allow them by address: private networks
(`192.168.0.0/16`, `10.0.0.0/8`, ...), loopback, link-local addresses and with them the metadata
services of cloud providers. The same goes for the addresses of this machine and the networks it is
directly connected to, even if they are public, and for public names that point to any of these.

## Rules

```sh
banka run claude --network locked --allow api.example.com --allow '*.example.org:443'
banka network shop-claude deny tracking.example.com
banka network shop-claude allow 192.168.1.20:5432
banka network shop-claude preset open
banka network shop-claude remove tracking.example.com
```

A destination is a host name, `*.domain` (without the domain itself), an address, a network such
as `10.1.0.0/16`, or `host`, optionally followed by `:PORT` or `:FROM-TO`. Deny rules win over
allow rules, and both over the preset. Changes apply to new connections at once.

`banka network NAME log` shows what a sandbox contacted, `--denied` what it could not reach.

## Services on this machine

Services on the host's loopback interface are available as `host.banka.internal`, once allowed:

```sh
banka run claude --allow host:5432
```

## Servers in the sandbox

```sh
banka run claude -p 3000            # http://localhost:3000 on the host
banka ports shop-claude -p 8080:80  # later, with another port
banka ports shop-claude -u 80
```

Published ports listen on 127.0.0.1 unless you name another address. On Windows the firewall may
ask before other machines can reach such an address.

## Behind a proxy

`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` of the shell that starts the sandbox are
honoured on the host. Programs in the sandbox do not need to know.

On Windows the proxy settings of the system apply if the shell sets none, including exceptions and
configuration scripts (PAC). A script is asked only once per sandbox, when it starts, for the proxy
of an ordinary public site. Private addresses and names without a dot are then reached directly;
if yours makes more distinctions, set the variables.
Proxies that want a Windows login (NTLM, Kerberos) are not supported.

The proxy resolves names itself, so banka can only refuse internal addresses that this machine sees
as well. If its name servers work in general but do not answer for a name, the name is refused.

## Names

Names are resolved on the host: on Linux by the servers in `/etc/resolv.conf`, on Windows by the
system itself, so that the rules a VPN brings for its own domains apply. The hosts file counts on
both. Queries for record types that Windows does not know, such as CAA on Windows 10, fail.

## Limits

- `balanced` makes it harder to send your code away, but not impossible. Some of its services accept
  data for anybody who has an account there, and a harmful prompt can bring one along: git hosting, AI
  providers, and `storage.googleapis.com`, where browsers for tests and Flutter come from and which
  takes uploads without a login. Use `locked` for code that must not leave, or deny single hosts.
- With `open`, a deny rule for a name does not stop a program from connecting to the address
  behind it. Use `balanced` or `locked` if it matters.
- The gateway trusts the name in the TLS handshake. Behind large content networks a program can
  use an allowed name to reach another site of the same provider ("domain fronting").
- No IPv6 inside of the sandbox. IPv6-only sites work, because the host resolves names.
- UDP works, with the exception of QUIC (HTTP/3), so that browsers use TCP, which can be
  controlled. No ICMP except for pinging the gateway.
