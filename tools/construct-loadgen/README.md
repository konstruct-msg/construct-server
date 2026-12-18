# construct-loadgen

A load generator for a stand you own (vault task 380). It goes through Caddy as a client does:
- registers test accounts with the real RPCs (PoW challenge, `RegisterDevice`);
- links extra devices through the device-link RPCs when requested;
- keeps a `MessageStream` open for each device;
- sends sealed or identified messages at fixed rates.

For every rate step it reports:
- the offered and accepted rate;
- refusals by gRPC status or application error code;
- accepted sends missing from the intended stream, duplicate frames, and frames on the wrong stream;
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
| `--users` | 50 | accounts |
| `--devices-per-account` | 1 | devices registered or linked per account (1–4), one open stream each |
| `--send` | `sealed` | `sealed` for SendSealedMessage, `identified` for authenticated SendMessage |
| `--channels` | 4 | connections for registration and sends |
| `--streams-per-channel` | 100 | HTTP/2 servers cap streams per connection (Caddy: 250) |
| `--rates` | `1,10` | offered messages per second, one step each |
| `--step-secs`, `--drain-secs` | 30, 10 | step length; wait for late deliveries before summarising |
| `--payload` | 1024 | bytes of `encrypted_payload`, with the 22-byte header |
| `--max-in-flight` | 2000 | past it, the generator itself is the limit: `generator_saturated` counts the sends it skipped |

With multiple devices the generator addresses one device per message. It checks that the
frame arrives on that stream and counts any sibling delivery separately. One useful check with
3000 streams is `--users 1500 --devices-per-account 2 --send identified`. The generator does not
exercise client-side fan-out of one logical message or the modern QR proof.

## Storm mode: cheap requests under a registration storm

`--mode storm` answers whether the most expensive request a stranger can make delays everyone
else's cheap ones. That request is `RegisterDevice`: one Argon2id over 32 MiB on the server,
at any PoW difficulty. The question matters most in one process per node (vault 384). A run has
three phases:

1. `--baseline-secs`: probes only.
2. `--storm-secs`: probes, and `--register-concurrency` workers registering back to back.
3. `--after-secs`: probes only, to see the node recover.

The probes run on their own connection, `--probe-rate` times a second each:
- `GetPowChallenge`, served by identity, the process the storm loads;
- a sealed send, served by messaging.

`--max-probe-p99-increase-ms N` fails the run when the storm raises a probe's p99 over the same
run's baseline by more than N. The limit is an increase, not an absolute value, so the
generator's network RTT cancels out.

The client solves the same Argon2 the server checks, so a one-core generator cannot load a
two-core node. Split the run over two machines, started together with `--start-at <unix time>`:
- the storm comes from a machine with cores (`--register-concurrency 32`);
- the probes come from a quiet machine with a clean path (`--register-concurrency 0`).

```sh
T=$(( $(date +%s) + 50 ))
# probing machine
construct-loadgen --mode storm --target https://<stand>:443 --authority <stand> \
  --channels 1 --register-concurrency 0 --start-at $T --max-probe-p99-increase-ms 50
# storming machine
construct-loadgen --mode storm --target https://<stand>:443 --authority <stand> \
  --channels 4 --register-concurrency 32 --start-at $T
```

| Option | Default | Meaning |
|---|---|---|
| `--mode` | `steps` | `storm` for this mode |
| `--baseline-secs`, `--storm-secs`, `--after-secs` | 30, 60, 20 | phase lengths |
| `--probe-rate` | 10 | probes per second, of each kind |
| `--start-at` | now | unix time the baseline begins, to align two generators |
| `--max-probe-p99-increase-ms` | none | the gate; exit status 1 past it |

Result on the 2-vCPU stand, before `construct-node` (2026-12-05, two runs; the probing machine
has a ~90 ms RTT):
- identity at 160 % CPU of 200 %, 22 registrations per second;
- the storm raised `GetPowChallenge` p99 by 34 and 25 ms, and the sealed send's p99 by 11 and
  −6 ms.

## What it does not measure yet

Groups, media, calls, Privacy Pass redemption (the stand runs in `warn` mode), push, and reconnect
storms. On a Mac,
the server image runs under amd64 emulation, so local numbers bound the generator, not the
server. A capacity figure needs an amd64 VPS of the production class, with the generator on
another machine.
