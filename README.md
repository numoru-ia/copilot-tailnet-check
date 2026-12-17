# copilot-tailnet-check

Tells you **what GitHub Copilot cloud agent sessions can reach in your Tailscale network** before you
add the `COPILOT_TAILSCALE_AUTH_KEY` secret, and checks how that auth key was created. It reads files
you export. No network calls, no API key, never the auth key secret.

Companion to the Numoru article
[«Copilot en la nube ya entra a tu red de Tailscale: qué le abres»](https://numoru.com/en/contributions/copilot-nube-tailscale-que-le-abres).

## Why

On 2026-12-15 GitHub made it possible to
[connect Copilot cloud sessions to your Tailscale private network](https://blog.github.com/changelog/2026-12-15-new-ways-to-build-and-test-with-copilot-in-the-cloud/):
you add a `COPILOT_TAILSCALE_AUTH_KEY` Agents secret to a repository (or to the organization, for selected
repositories) and GitHub says to "use Tailscale grants to control exactly which network resources your
agent sessions can access". The changelog does not say what kind of key to create. Tailscale's docs fill in
what is at stake:

- A new tailnet starts with an **allow-all** policy, and a policy file without `acls` is treated the same way
  ([sample policies](https://tailscale.com/kb/1192/acl-samples)).
- An **untagged** auth key "authenticates a device as the user who generated the key"; with a tagged key the
  device "assumes the identity of the auth key's tags" ([auth keys](https://tailscale.com/kb/1085/auth-keys)).
- Auth keys expire after at most **90 days**; ephemeral devices are removed 30–60 minutes after their last
  activity ([ephemeral nodes](https://tailscale.com/kb/1111/ephemeral-nodes)).
- Policy `tests` make Tailscale **reject** a policy edit whose assertions fail
  ([policy syntax](https://tailscale.com/kb/1337/policy-syntax)).

## What it reads

| Input | How to get it |
|---|---|
| `-policy file` | Your tailnet policy file (HuJSON or JSON): copy it from the admin console's Access controls page, or save `GET /api/v2/tailnet/-/acl`. |
| `-tag tag:name` | The tag your auth key applies (default `tag:copilot-agent`). |
| `-key key.json` | Optional. The key **metadata** from `GET /api/v2/tailnet/-/keys/{keyId}` (id, dates, `capabilities.devices.create`). The API never returns the secret there; do not paste the secret anywhere. |

## Checks

| Code | Level | Meaning |
|---|---|---|
| `allow-all` | FAIL | No `acls` and no `grants`: every device reaches everything. |
| `every-device` | FAIL | A rule that covers the tag has `dst` `*`. |
| `untagged-key` | FAIL | The key has no tags: sandboxes join as the person who created the key. |
| `tag-mismatch` / `key-expired` | FAIL | The key applies another tag, or already expired. |
| `all-ports` | WARN | A destination is open on every port. |
| `broad-source` | WARN | The tag gets a destination through `*` or `autogroup:tagged`, not by name. |
| `internet` / `ssh` | WARN | The tag can use exit nodes, or open Tailscale SSH sessions. |
| `no-test` / `no-deny-test` | WARN | No `tests` entry with `deny` for the tag. |
| `not-ephemeral` / `extra-tags` / `key-expiring` / `tag-owners` | WARN | Hygiene. |

`*` in `src` is treated as including the tag (the reference defines it as all sources in the tailnet).
`-json` prints JSON; `-ci` exits 2 on any FAIL; `-today` makes runs reproducible.

## Usage

```sh
go install github.com/numoru-ia/copilot-tailnet-check/cmd/copilot-tailnet-check@latest

copilot-tailnet-check -policy policy.hujson -tag tag:copilot-agent
copilot-tailnet-check -ci -policy policy.hujson -key key.json
```

A scoped policy looks like `examples/scoped-policy.hujson`: the agent tag reaches the registry on
`tcp:443` and staging on `tcp:443,tcp:5432`, and a `tests` entry denies production.

## Demo

```sh
go build -o bin/ ./cmd/...
./examples/demo.sh
```

Everything under `examples/` is fictitious; the key files are metadata, not secrets.

## What it does not do

- It does not evaluate IP/CIDR sources, hosts aliases, `via`, posture or `app` capabilities: it reports
  rules whose `src` names the tag, `*` or `autogroup:tagged`. Tailscale's own `tests` remain the authority.
- It does not call Tailscale or GitHub, and it cannot see what the agent does once connected.

## License

Apache 2.0. See `LICENSE` and `NOTICE`. Not affiliated with GitHub or Tailscale.
