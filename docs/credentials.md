# Logins and keys

The sandbox gets placeholders. The real credentials stay on the host and are inserted into
requests on their way out, only for the service they belong to. A program in the sandbox can use
your login while it runs there. It cannot take it along.

## Claude Code and Codex

If you are logged in on this machine, sandboxes use that login. Otherwise:

```sh
banka login claude
banka login codex
```

This opens the agent's own login in a temporary sandbox and keeps the result for all others.
Logging in inside of another sandbox works too, but only that sandbox uses the result, from then on
and until it is removed: a program in there could have logged in with an account of its choice.

**Why Claude Code knows about your subscription.** It decides between "Claude Max" and "API usage
billing" by what is in its credentials file: the scopes, `subscriptionType` and `rateLimitTier`.
Tools that only pass a token, or set `ANTHROPIC_API_KEY`, make it look like pay-per-use, with
different limits and models. banka writes the complete file, just with other tokens, sets none of
these variables, and answers the token endpoint itself.

**Refreshing.** Refresh tokens work once. Several sandboxes and the agent on the host would log
each other out if each did it alone. Here only the host refreshes, under a lock that Claude Code
honours too, and writes the result back to where it came from. If a service rejects a token that
should still be valid, banka gets a new one, but no more than once in ten minutes per sandbox.

**Logging out** in a sandbox does not revoke anything. A sandbox cannot turn your login into a
permanent API key either.

## API keys and other secrets

```sh
banka secret set openai                       # asks for the value
gh auth token | banka secret set github       # or reads it from a pipe
banka secret set jira --env JIRA_TOKEN --host example.atlassian.net
banka run claude --secret github
```

In the sandbox `$GH_TOKEN` contains something like `gho_banka5f2c…`. In requests to
`api.github.com` or `github.com` it is replaced by the real token. Sent anywhere else, it stays a
meaningless string.

Only headers for credentials are touched, since servers repeat others in their responses:
`Authorization`, including `Basic` as git uses it, `X-Api-Key`, `Api-Key`, `X-Goog-Api-Key`,
`Private-Token`, `Job-Token` and `X-Auth-Token`. If a service has one of its own, name it with
`--header`:

```sh
banka secret set shop --env SHOP_TOKEN --host shop.example.com --header X-Shop-Access-Token
```

Known names, which need no `--env` and `--host`: `anthropic`, `copilot`, `deepseek`, `gemini`,
`github`, `gitlab`, `groq`, `huggingface`, `mistral`, `npm`, `openai`, `openrouter`, `xai`.

Secrets have to be requested with `--secret`, or for all sandboxes in the configuration:

```toml
secrets = ["github"]
```

The exception are keys that an agent cannot work without, such as `gemini` for the Antigravity CLI: they
are used if they exist and there is no login.

## Limits

- Values are stored in `~/.local/share/banka/credentials`, on Windows in
  `%LOCALAPPDATA%\banka\credentials`. Only you can read them, but they are not encrypted. Claude Code
  stores its own login in the same way on Linux and Windows.
- A key in a request body or a URL is not replaced, only in the headers above. Should a server repeat
  it in the headers of its response, the sandbox gets to see the placeholder. Response bodies are
  not searched: do not allow hosts that send back what they receive.
- Programs that bring their own list of certificate authorities and ignore the system's
  (some Java programs) cannot talk to the hosts of your secrets. Other hosts are not affected.
- What an agent does *with* your login is up to the agent. If it may push to GitHub, it may push
  anything the token allows. Use tokens with few permissions.
