# construct-loadgen

A load generator for a stand you own (vault task 380). It goes through Caddy as a client does:
- registers test accounts with the real RPCs (PoW challenge, `RegisterDevice`);
- keeps a `MessageStream` open for each account;
- sends sealed messages at fixed rates.

For every rate step it reports:
- the offered and accepted rate;
- refusals by gRPC code;
- messages the server accepted that no stream received;
- send RPC latency;
- delivery latency, from the send to the frame on the recipient's stream.

It is its own Cargo workspace, because it needs tonic's TLS and the services must not get that
feature through unification. **Never point it at production.** It creates accounts, and the
stand runs with its per-IP and new-account limits raised.

## A local stand

`scripts/relay-smoke.sh` brings up `ops/docker-compose.relay.yml` from the operator templates,
checks it, and with `RELAY_SMOKE_KEEP=1` leaves it running. `stand/limits.compose.yml` raises
the limits a single generator address would hit: sealed sends per IP, hourly limits of new
accounts, and the PoW difficulty.

```sh
TMPDIR="$HOME/.cache/relay-smoke" RELAY_SMOKE_KEEP=1 \
  RELAY_SMOKE_COMPOSE_EXTRA=tools/construct-loadgen/stand/limits.compose.yml \
  scripts/relay-smoke.sh ghcr.io/konstruct-msg/construct-server 0.20.0
# prints the CA path and the command that removes the stand
```

## A run

```sh
cargo build --release --manifest-path tools/construct-loadgen/Cargo.toml
ulimit -n 10240
tools/construct-loadgen/target/release/construct-loadgen \
  --ca <printed CA path> --users 1000 --register-concurrency 16 \
  --rates 60,200,500,1000,2000 --step-secs 20 --drain-secs 5 --out run.json
```

| Option | Default | Meaning |
|---|---|---|
| `--target` | `https://127.0.0.1:443` | where to connect |
| `--authority` | `relay.localhost` | TLS name and `:authority` Caddy routes on |
| `--ca` | native roots | PEM of the stand's CA |
| `--users` | 50 | accounts, one device and one open stream each |
| `--channels` | 4 | connections for registration and sends |
| `--streams-per-channel` | 100 | HTTP/2 servers cap streams per connection (Caddy: 250) |
| `--rates` | `1,10` | offered messages per second, one step each |
| `--step-secs`, `--drain-secs` | 30, 10 | step length; wait for late deliveries before summarising |
| `--payload` | 1024 | bytes of `encrypted_payload`, with the 22-byte header |
| `--max-in-flight` | 2000 | past it, the generator itself is the limit: `generator_saturated` counts the sends it skipped |

## What it does not measure yet

Identified sends (22 % of production sends), groups, media, calls, several devices per account,
Privacy Pass redemption (the stand runs in `warn` mode), push, and reconnect storms. On a Mac,
the server image runs under amd64 emulation, so local numbers bound the generator, not the
server. A capacity figure needs an amd64 VPS of the production class, with the generator on
another machine.
