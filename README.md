# arcana

Zero-inbound webhook relay from Cloudflare Workers to private LAN APIs.

`arcana-edge` authenticates HTTP requests on Cloudflare Workers and enqueues each one as a signed
envelope. `arcana-agent` runs inside the LAN, pulls the envelopes over outbound HTTPS and delivers
them to private HTTP APIs. The LAN never opens an inbound port.

> **Status:** `arcana-agent` refuses to start. The Cloudflare facts it depends on are not verified
> yet, and unverified facts are never assumed. See [docs/gates.md](docs/gates.md).

## What callers get

`POST /v1/routes/{route_id}` returns `202` and a `delivery_id` once the message is queued. Callers
never see the LAN response. Delivery is neither ordered nor exactly-once, so every target must
deduplicate on `X-Arcana-Delivery-Id` or on the forwarded idempotency key.

Payloads are authenticated but not encrypted inside the queue. Anyone who can read the queue can
read them.

## Layout

| Path                  | Purpose                                                                                 |
| :-------------------- | :-------------------------------------------------------------------------------------- |
| `crates/arcana-core`  | Envelope, MAC, DLQ record, header rules, edge configuration and retry math, without I/O |
| `crates/arcana-edge`  | Cloudflare Worker ingress                                                               |
| `crates/arcana-agent` | LAN daemon; `src/queue.rs` holds every Queue HTTP API assumption                        |
| `fixtures`            | Synthetic signed envelopes and sanitized example configurations                         |

## Configuration

Use [`fixtures/edge.ci.toml`](fixtures/edge.ci.toml) and
[`fixtures/agent.ci.toml`](fixtures/agent.ci.toml) as templates. Both files reference credentials by
binding or environment variable name and never contain them. Keep real configurations in a private
repository.

The edge fixture sets unrealistically small limits for tests. Remove `max_body_bytes`,
`max_forwarded_headers` and `max_forwarded_header_bytes` from your copy to get the defaults.

```sh
arcana-agent validate --edge-config /path/to/edge.toml
arcana-agent validate --config /path/to/agent.toml
```

`validate` resolves the credentials that `agent.toml` references, so run it in the agent's
environment.

## Build and run

The edge configuration is compiled into the Worker, so its absolute path is required at build time.

```sh
cargo install worker-build --version '^0.10' --locked
cd crates/arcana-edge
ARCANA_EDGE_CONFIG=/path/to/edge.toml wrangler deploy
```

Replace the example queue name in `crates/arcana-edge/wrangler.toml`, set every referenced secret
with `wrangler secret put`, and put rate limiting in front of each public hostname before enabling
it.

```sh
cargo build --release -p arcana-agent
arcana-agent run --config /path/to/agent.toml
```

The agent writes one JSON event per line to standard output. On `SIGTERM` or `SIGINT` it drains for
up to `drain_timeout_secs` and exits `0`; a second signal exits `1` immediately. The supervisor's
stop timeout must be longer than `drain_timeout_secs`, and it should restart the process after a
crash.

If Cloudflare rejects the queue token while a message is being acknowledged, the agent stops pulling
and stays idle until it is restarted. Alert on `health_changed` events and on `queue_api_error`
events whose `failure_reason` is `queue_auth_failed`.

## Development

```sh
export ARCANA_EDGE_CONFIG="$PWD/fixtures/edge.ci.toml"
cargo test --workspace
.github/edge-smoke.sh
```

The smoke test runs the built Worker in the local Workers runtime and needs `worker-build` and Node.
