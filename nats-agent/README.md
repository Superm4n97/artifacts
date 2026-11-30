# nats-agent

Small CLI that connects to the platform NATS servers with a datacenter agent Secret
(`NATS_URLS`, `NATS_TENANT`, `NATS_TOKEN`, `NATS_SENTINEL`, `AGENT_KIND`, `AGENT_UUID`,
`ca.cert`/`ca.crt`) mounted as files.

The stock `nats` CLI cannot do this: it sends only one of creds, user/password or token,
while the auth callout needs the sentinel JWT (signed by an inbox key), the tenant and
inbox public key as user/password, and the token, all in one CONNECT.

## Install

```sh
VERSION=v0.0.1
curl -fsSL -o nats-agent \
  "https://github.com/Superm4n97/artifacts/releases/download/${VERSION}/nats-agent-linux-amd64"
chmod +x nats-agent
```

Assets: `nats-agent-{linux,darwin}-{amd64,arm64}` and `SHA256SUMS`.

## Use

```sh
nats-agent whoami --secret-dir /etc/nats-agent

nats-agent publish --secret-dir /etc/nats-agent \
  --backupSessionName bs-1 --backupSessionNamespace demo \
  --backupConfigurationName bc-1 --phase Succeeded --message 'backup done'
```

All five event flags are required. It sends this JSON as a request on
`<code>.backup.events` and waits up to `--timeout` (default 5s) for the platform's answer:

```json
{
  "backupSessionName": "bs-1",
  "backupSessionNamespace": "demo",
  "backupConfigurationName": "bc-1",
  "message": "backup done",
  "phase": "Succeeded",
  "kind": "backup",
  "uuid": "<AGENT_UUID>",
  "time": "2026-11-25T13:00:00Z"
}
```

`<code>` comes from the server's `$SYS.REQ.USER.INFO` answer, or is computed from
`AGENT_UUID` when the server grants none: the lower-case, unpadded base32 of the first 16
bytes of `SHA-256("service_account:<AGENT_UUID>")`, 26 characters. The server refuses a
subject without the code.

Headers:

| Header | Value |
|---|---|
| `schema-name` | `--schema-name`: `backup.session` (default), `backup.restore` or `backup.snapshot` |
| `schema-version` | `v1` |
| `Nats-Msg-Id` | `--msg-id`, or a new UUIDv7. The platform stores an event with a given ID once. |

What happens with the answer:

| Answer | Meaning | What `publish` does |
|---|---|---|
| No error headers | Saved | Exit 0 |
| `400`, `422` or any other `Nats-Service-Error-Code` | The message is wrong | Exit 1, no retry |
| `429` | Sending too fast | Retry |
| `503`, timeout, no responders | The platform can't save it now | Retry |
| Permissions violation | Subject outside the grant | Exit 1, no retry |

Retries reuse the same `Nats-Msg-Id` and body. The wait starts at `--retry-wait`
(default 2s) and doubles each time, up to 30s, for at most `--max-attempts` (default 5)
attempts. When re-running the command for the same event (e.g. a restarted Job), pass the
same `--msg-id` so the platform stores it once.

## Test

```sh
go test -race ./...
```

`cmd` tests run the cobra commands against an in-process TLS nats-server.

`e2e` tests build the `nats-agent` binary and run it against an in-process TLS
nats-server in operator mode with an auth callout. The callout checks what the platform
checks (the sentinel bearer JWT, the tenant as user, the inbox public key as password
with the signed nonce, and the token) and grants `<code>.<kind>.events` and
`$SYS.REQ.USER.INFO`. They cover whoami, a successful publish, the server's code taking
precedence, a platform refusal (422), publishing outside the grant, no responders,
rejected credentials, an untrusted CA, a missing Secret key, retries on 503 and 429
with the same `Nats-Msg-Id`, and `--msg-id` / `--schema-name` reaching the headers.

```sh
go test ./e2e/
```

## Release

Push a tag `vX.Y.Z`; `.github/workflows/nats-agent-release.yml` builds the
binaries and attaches them to a GitHub release.

```sh
git tag v0.0.1 && git push origin v0.0.1
```

`examples/job.yaml` runs it as a Kubernetes Job on the `nats` image.
