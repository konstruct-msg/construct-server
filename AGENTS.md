# AGENTS.md — construct-server

Rust microservices behind Caddy: identity, messaging (Redis mailbox, sealed sender, APNs), key,
group, media, signaling. The server relays and stores ciphertext; it decides nothing about
sessions and must learn as little as possible. If a rule here and your plan disagree, the rule
wins until a `decisions/` note says otherwise.

Start at `~/Code/construct-docs/NOW.md`: what is in progress, what is next, what waits for the owner.
Update your lines there when you finish.

| Area | Read first |
|---|---|
| Why these rules exist; checklist before any new protocol feature | `~/Code/construct-docs/decisions/rules-from-the-first-year.md` |
| Crates, services, handbook | `DOCUMENTATION.md` · `ops/docker-compose.prod.yml` |
| Mailbox / delivery | `decisions/minimal-server-delivery.md` · `decisions/redis-direct-delivery-not-kafka.md` · `architecture/scaling.md` |
| Sealed sender + Privacy Pass | `decisions/sealed-sender-anti-abuse-economics.md` · `deployment/stealth-token-keys-runbook.md` · `backend/TOKEN_SPEND_UNIT_RECIPIENT_BINDING_SPEC.md` |
| What a client may influence | `decisions/server-influence-minimization.md` |
| Secrets | `decisions/secrets-are-sliced-not-shared.md` |
| Tokens | `decisions/paseto-v4-public-migration.md` |
| One meaning, two carriers; wire format authority | `decisions/one-meaning-two-carriers.md` · `decisions/wire-format-one-authority.md` |
| Everything else | `~/Code/construct-docs` (vault; its own `AGENTS.md` is authoritative) — paths relative to the vault |

## The Zen of Konstruct

```
Someone has solved it before. Read them first.
The core decides; the app executes.
A message names the state it means. Time is not an address.
Reproduce, then fix.
One meaning, one carrier.
Bytes stay bytes.
Measure, then build.
The effect is the proof, not the exit code.
A test that cannot fail is worse than no test.
Boring before new.
Temporary is permanent, unless something checks it.
What nothing reads is not sent.
Silence is the worst failure: a message that never appears raises no error.
```

Canonical source: `~/Code/construct-docs/decisions/rules-from-the-first-year.md`. Change it there first.

## Rules

1. **Prior art first.** A new delivery, mailbox, group or key mechanism starts with a note: how Signal / MLS (RFC 9420) / Matrix solve it, and why we deviate. Group key management is MLS, not ours. Read them, do not recall them: the note links the code or spec it read (Session too when the question is metadata). For a delivery, crypto or privacy mechanism it answers what theirs does, who may call it and what a refused caller sees, and what happens to a party without the credential; it lists what in ours is our own, why, and what would let us remove it; and it gives the share of real traffic each new condition or exception affects. `~/Code/construct-docs/scripts/check_prior_art.py` refuses a decision note without the link.
2. **The server relays; the core decides.** Ratchet, session and lifecycle logic belongs to `construct-core`. The server routes opaque ciphertext and holds the account → device directory; it never interprets session state.
3. **Time is not an address.** A server behaviour that needs a timer, cooldown or window to tell current from stale is missing a cursor, epoch or id. Retention TTLs are retention, not protocol.
4. **Reproduce before fixing.** A delivery loss is fixed when a test or stand that was red turns green. The offline mailbox is not covered by plain `cargo test` (see Build).
5. **One meaning, one carrier.** Account UUID and 32-hex device id are different types; outer envelope fields and `SealedInner` are different layers; a new `content_type` adds its row in `construct-protos/conformance` in the same change.
6. **Bytes stay bytes.** Envelope payloads are `Vec<u8>`; no new base64 or JSON for binary. The legacy base64/string dual-read stays only for old clients.
7. **Measure, then build.** Stream knobs, rate limits, PoW tiers and cutover gates are changed on a measured series, not a guess.
8. **The effect is the proof.** Verify a deploy by the version it reports (`construct_build_info` in Prometheus), a backup by restoring it, a delete by querying after it, an alert by its series.
9. **A test must be able to fail.** Put the decision in a pure function and mutation-check the test: one mutation at a time, an unapplied mutation is fatal, restore by shasum — by rewriting the file, never `mv` of a backup: the backup's older mtime makes cargo keep the mutated build, and the next run tests the mutant (384). A green suite that skips `#[ignore]` tests says nothing about delivery.
10. **Depth before breadth.** No new service or surface while 1:1 delivery is not boring on the stand and with testers.
11. **A temporary exception has an end date and a check.** Flags (`MSG_MAILBOX_USER_WRITE`, `MSG_STEALTH_TOKEN_POLICY`) and legacy paths are listed with the metric that says when they can go.
12. **Branch and PR, always;** see Git.

**Three questions before a delivery or crypto change lands**, answered in the commit message (the answers, not "this is safe"): (1) what does the server or any relay learn that it did not before; (2) what can a party — server, sender, sibling device — withhold or substitute that it could not before; (3) which trust boundary moves, and which way. An honest "something" on 1 or 2 makes it a `decisions/` note, not a merge.

**A producer with no consumer is a defect.** A send, signal or RPC lands with its reader in the same change, or is removed.

## Invariants of this repo

### Mailbox (Redis)

Send: `XADD delivery:offline:{user}:{device}` for each device (and `delivery:offline:{user}` only with `MSG_MAILBOX_USER_WRITE=1`) → `PUBLISH inbox:wakeup:{user}`. Stream: subscribe to `inbox:wakeup:{user}`, then dual-read device + user streams (device-less legacy tokens read the user stream only); dedupe by `message_id`, prefer device.

- `since_cursor` is a read offset only. Never `XTRIM` from a client-asserted cursor (silent loss with paging, cancel and multi-device).
- Retention: `MAXLEN ~` on XADD plus an hourly age sweep (`construct_queue::MAILBOX_MAX_AGE_DAYS`, 7 d = construct-core `QUEUE_TTL_SECS`; the landing's privacy policy states it). Account deletion deletes the mailboxes (`MessageQueue::delete_mailbox`).
- A `new_message` push goes to the devices the envelope was written to that hold no live `MessageStream`, never to the whole account (`core::wake_push`). Live = subscribed to `inbox:live:{user}:{device}`, counted by `PUBSUB NUMSUB` in the fan-out pipeline; no key, no TTL, no clean-up. A live device gets `inbox:wakeup` only (else reconnect storms). A token row naming no active device follows the account's `inbox:wakeup` count. `decisions/presence-is-a-subscription.md`.
- A user-stream entry whose `recipient_device` names another device is skipped at the merge and counted in `construct_msg_mailbox_sibling_entries_skipped_total`. The opaque mailbox cursor carries independent device/user prefixes, including examined sibling skips; never take a maximum across sources. Every MessageStream frame carries only its own completed prefix, not the final page cursor (`decisions/mailbox-cursor-names-each-source.md`). Legacy numeric cursors remain readable; rollback must retain the full source-cursor fix (decoder, prefix tracking and per-frame encoder), not merely accept the new token.
- `MSG_MAILBOX_USER_WRITE` is off by default: the device streams are the mailbox. Every addressed device must take its copy, otherwise the send is `MailboxUnavailable` and the phone repeats it; an account with no active device is a hard error, never a silent `Ok`. Rollback = `1`. The user stream is still read. That read, the flag and the write go together, once the flag has been off for 7 days (`MAILBOX_MAX_AGE_DAYS`) and `construct_msg_mailbox_user_only_entries_total` stayed flat (not `mailbox_read_total{mode=…}`).
- A write Redis did not confirm (`construct_queue::MailboxUnavailable`) is answered `CANCELLED`, not `UNAVAILABLE`: both queue the message on the phone, but `UNAVAILABLE` also counts against a healthy route (`dispatch_status`, vault todo 390). It may have landed, so a retry may write a second copy; the recipient's core drops it.
- A command that finds Redis gone fails at once: a reconnect is one attempt, and the 1 s `keep_alive` ping brings the connection back (`construct_redis::connect`). Retries inside a request add up over a send's commands past the 21 s an iPhone waits, and `CANCELLED` reaches nobody.
- The recipient's account and active devices are read only through `ctx.routes` (`messaging-service/src/routes.rs`), one query per lookup. `MSG_ROUTE_CACHE_ACCOUNTS` (default 0, off; turn on when `RouteLookupsHigh` fires) remembers them in the process. Migration 081 announces every change of `devices` membership or `users.route_id` by trigger; a column a lookup starts to depend on goes into those `WHEN` clauses in the same change. Announcements not heard = nothing remembered. A named device missing from memory is read from Postgres. `decisions/membership-changes-are-announced-by-postgres.md`.
- Serialization: `rmp_serde::encode::to_vec_named` / `rmp_serde::from_slice`. No Kafka as the offline queue without a new ADR.
- The server keeps no history of sends: a repeated send is a second mailbox entry under the same id, charged and pushed like any other, and the recipient's core drops it (it remembers ids for 30 days, the mailbox holds 7). Never bring back a per-send key without a measured share of repeats that pays for it (`decisions/the-recipient-recognises-a-repeat.md`). The merge folds copies of one delivery within a page by `delivery_scope` (sender account + recipient account + recipient device or none + message id): the device copy wins over the user one, the first over later ones. Nothing routes by server instance. Other namespaces (`rate:*`, `pow:*`, `spent:*`, `pp:unit:*`, `sealed:*`, `invalidated_token:*`) are in the code that owns them.
- `MessageStream` drains pages while `has_more`, including empty sibling-only pages; rechecks revocation between pages and respects channel closure/backpressure. Reads never delete mailbox entries.

### Auth and edge

- PASETO v4.public only; a token without the `v4.public.` prefix is rejected. Issuer from `AUTH_TOKEN_ISSUER` (fallback `JWT_ISSUER`). Framing is `nonce(32) || message || sig(64)` — client slicing offsets are not a bug. TTL `ACCESS_TOKEN_TTL_HOURS` (24 h).
- Logout needs `access_token` in the body (empty → `INVALID_ARGUMENT`) and writes `invalidated_token:{jti}`; `RevokeAll` walks the `user_tokens:{user}` index, not all keys.
- A signature does not say the device is alive. Every service but messaging builds through `revocation::guarded_grpc_server`: a verified token whose `devices` row is gone or inactive, or whose `invalidated_token:{jti}` is set where the service has Redis, gets `UNAUTHENTICATED` before any handler (a store outage: `UNAVAILABLE`). Never `construct-device-refusal` from there: the wipe signal stays in identity's refresh and authenticate. Identity's `RPCS_THAT_DO_NOT_READ_THE_BEARER` must equal the handlers that read none. Messaging stays on the `revoked_device:` marker so that Postgres cannot stop delivery; every path taking a device out of service writes it. Long streams ask again per frame. `decisions/a-token-is-worth-what-its-device-is-worth.md`.
- A ban names one device in `device_flags` and covers the account, devices added later and a removed banned device included; `construct_db::device_standing` is the one reader. On the guarded services a banned account gets `FAILED_PRECONDITION` with `construct-account-refusal: 1` for every RPC that reaches other people, never an auth code (the client would renew a good token) and never the wipe signal. `shared/src/construct_server/suspension.rs` lists what stays open; an RPC not listed is refused, and its test fails until a new one is put on a side. A sealed send in an existing chat names no account, so no server check stops it. `decisions/a-ban-closes-every-door-that-knows-the-account.md`.
- Identity `GetSenderCertificate`, `ApproveJoinRequest`, `IssueTokens` use the common
  token/header consistency check. Certificates bind an active device of the token's account;
  invite signers must be active devices of the signed account. Link/join tokens use Redis
  `GETDEL`, never separate GET and DEL (a mutex covers one process only).
  A waiting join request is not replaced: the same bytes again, or `ALREADY_EXISTS`.
  `ApproveJoinRequest` returns no tokens; the joined device has its own key to sign in with.
- A device joins an account only through `let_in`: the device whose code or whose approval lets it
  in must be an active device of that account at that moment. A link token names its device.
- An account's key (`account_key.rs`, migration 083): the first one is taken once
  (`PublishAccountKey`), the next one by the phrase with the devices that stay
  (`ReplaceAccountKey`), which takes the rest off, the primary one too. Every signature is checked
  before it is stored; clients check them again. What changes the key or takes devices off in bulk
  holds the account's row first (`construct_db::lock_account`).
  `decisions/the-account-key-is-made-passed-and-replaced.md`.
- Recovery setup and claims require the 1984-byte hybrid key and both signatures;
  no Ed25519-only setup, challenge verifier or calendar gate. Stored
  `recovery_public_key` stays 32 bytes and names the account address. A legacy row
  with no ML-DSA half remains recoverable by a valid hybrid claim of the same phrase,
  which adds that half without changing the address or fingerprint.
  The claim takes the account in one transaction (`recovery::take_account`): cooldown first,
  Redis before the commit, markers last. Nothing is refused after the old devices are gone.
- messaging gRPC uses `extract_authed_user_id()`: Bearer required, verify + blocklist, fail-closed on Redis error: the caller is not let in and gets `CANCELLED`, never `UNAUTHENTICATED`, which is for a token known to be worth nothing (`AuthRefusal`). `MessageStream` is refused the same way: opened without an identity it heartbeats and delivers nothing. `x-user-id` / `x-device-id` must match claims; headers alone are never trusted. Caddy injects no `x-user-id`; gateway `:9443` has no token auth. Each service validates with `construct-auth::AuthManager`.
- `ops/Caddyfile`: no `flush_interval` anywhere, streams included: Caddy forwards every response of unknown length at once by itself, and the setting only makes refusals (headers alone) lose their grpc-status, 2% of them (`scripts/check-caddy-streams.py`, `scripts/test-rpc-routes.py`). `read_body_idle 24h` in every Caddyfile and a pinned Caddy image: since 2.11.6 Caddy cuts a stream whose client is silent for a minute (`scripts/check-caddy-streams.py`). Caddyfile is a single-file bind mount: `up -d --force-recreate caddy` after edits.

### Sealed sender and Privacy Pass

- `TOKEN_ISSUER_KEY` is 32-byte hex (not `SERVER_SIGNING_KEY`, base64). Unset → fail-quiet; malformed → boot fails.
- `MSG_STEALTH_TOKEN_POLICY` = `off` | `warn` | `enforce`; enforce → `FAILED_PRECONDITION` `privacy_pass:{label}`. Never downgrade to an identified send.
- Multi-chunk unit: `SealedInner.token_spend_id` + recipient binding (`pp:unit:…`), empty = per-envelope, cap 256.
- An empty token wallet may degrade anti-abuse, never delivery or anonymity; no server path reveals the sender on token failure.
- `MessageStream` refuses sealed send frames with `FAILED_PRECONDITION` before dispatch. Send sealed via unauthenticated `SendSealedMessage`; never retry it as an identified stream send.
- Sealed path keeps `encrypted_payload` empty (no Redis dual copy). Outer envelope fields (`message_id`, `timestamp`, `conversation_id`, `edits_message_id`) are transport-only; E2E meaning lives in `MessageContent` / `SealedInner`.

### Services, APNs, Sentinel

- Ports: identity 50051, messaging 50053 (+ HTTP 8083, `/federation/v1/*`), media 50056 (also `StickerService`: public packs, no TTL, published by `sticker-publish`, never via the request path), `veil-service` 50056 (separate deploy), key 50057, group 50058, signaling 50060. Rest: `ops/docker-compose.prod.yml`.
- A third-party image names one exact build, the same in every compose file and in CI; Postgres, Redis and construct-transport carry a digest (`scripts/check-image-pins.py`). A new transport reaches production by changing that line, and a changed line recreates the container.
- Auth/user/notification/sentinel are not separate deployables. Production delivery lives only in `messaging-service/src/core.rs`; a test drives it, never a copy of it (the old `shared/tests/test_utils.rs` dispatcher is gone).
- APNs: delete a token only on `BadDeviceToken` / `Unregistered`; 403 is provider auth — never delete. Registration accepts ≤512 chars. Prod + sandbox by `device_tokens.push_environment`.
- Sentinel is in-process in messaging, fail-open on Redis/internal errors; its ids are 32-char hex device ids, not user UUIDs. Reports flag, they never ban: a ban is the operator's (`BanDevice`), and `UnbanDevice` lifts it for the whole account.
- Identity: `route_id` = `SHA-256(type || key)` hex; `dispatch_sealed_sender` resolves route_id → UUID before delivery; everything after is UUID-based (migration 064, `construct-types` / `construct-db`).
- Group ownership transfers lock the group row and recheck the current owner and target FULL admin inside the transaction. A stale signed request gets `PERMISSION_DENIED`.
- Private channel invites must name the requested channel; a false SQL usage increment denies the subscription. Sender-key reads exclude rotated rows; rotation is scoped to channel and device. The unused sender-key writer is removed.
- Channel admission locks the channel row and commits invite usage, membership and counter together; an existing subscriber keeps its timestamp without another use. Unsubscribe commits deletion and counter together under the same lock.
- Media cleanup retains metadata on object/partial deletion errors and reports failure for retry; a missing file counts as already removed. Sticker tables have no TTL. `DeleteMedia` is retired (`UNIMPLEMENTED`); there is no issued client deletion capability or owner column.

### Config

- Federation signatures: escape `%` → `%25`, `:` → `%3A` in each of the seven signed
  fields before joining with `:`; never fall back to raw concatenation. Destination
  comes from local `INSTANCE_DOMAIN`. Empty signed `from`/`to` are sealed-only.
  Replay claim `fed:v2:msg:<SHA-256(length-framed origin, message_id)>` is taken after
  signature verification and sealed base64 decoding; dispatch failure releases it,
  Redis error fails closed. See `crates/construct-federation/README.md`.

- `AppContext` holds only the pool, queue, auth manager and config; `to_app_context()` runs per auth RPC and only clones handles. Known debt: signaling's in-memory `user_channels` is empty after restart (clients reconnect).
- `INSTANCE_DOMAIN` is required on every Rust service (mismatch breaks federation).
- Never re-declare an `app.env` secret as bare `${VAR}` under compose `environment:` (unset shell var blanks it). Rotate with `up -d --force-recreate`, not `restart`.
- A binary starts logging before it loads `Config`, with `construct_config::log_filter()` (loads `.env`, then `RUST_LOG`, default `info`): the loader's warnings, including a secret replaced by its known development value outside production, are lost otherwise. Each such binary has `tests/config_warnings_reach_the_log.rs` (`construct_config::boot_check`).
- `secret_hygiene` fails boot on malformed secrets; run `scripts/preflight-secrets.sh` before deploy. Binaries load `Config::from_env_for(SecretNeeds::*)`. No Vault-on-box, no `app.env` encrypted with a key beside it.
- `FEDERATION_ENABLED=true` requires a valid `SERVER_SIGNING_KEY`; missing key fails boot.
  Identity and messaging use `construct_config::load_token_issuer_key`: unset/blank is
  disabled, malformed is an error. Required log salt cannot be only whitespace. CSRF configuration is retired;
  native gRPC services have no CSRF consumer. Config contract tests run in isolated subprocesses with cleared env and
  an empty `.env`; do not add process-global env mutations to that matrix.
- tonic 0.14.x has no `http2_keepalive_while_idle`; the app HeartbeatAck is the keepalive.

## Code shape

Found by an architecture lint on 2026-11-26 (vault `todo/epic-server-architecture-lint-2026-11-26.md`, tasks 353–360). The third-party lint that watched these rules was removed on 2026-12-24; nothing checks them until our own does, so a reviewer does (vault `decisions/architecture-lint-gate.md`).

- **No module cycles inside a crate.** A check that two paths both need (unary and stream send, two services) goes into a leaf module both import, never into one of the two (`grpc` ↔ `stream`, 353).
- **One config value, one field.** No alias copies of a sub-config field (`instance_domain` beside `federation.instance_domain`, 354). A field with no reader is removed, not kept "for later".
- **A library crate takes its slice, not `&Config`.** Only a binary's `main` and `AppContext` hold the whole `Config`; a crate under `crates/` gets a small struct of exactly what it reads, so it never sees secrets it does not use. Existing exception: `AuthManager::new`.
- **A secret is used through a handle, not read off the config at each call site** (log salt → `LoggingConfig::redactor`, whose `Debug` hides it, 359).
- **`main.rs` is wiring.** Each gRPC service impl lives in its own module (identity, 356); a new query goes into its domain module in `construct-db`, not `lib.rs` (357). Tests sit beside the code they test.
- **A test that reads source text names every file it reads and asserts it found something.** Moving code must turn it red, never leave it vacuously green: identity's bearer-list test finds every file with an RPC impl on disk and fails on one it does not name (356).
- **A crate needs a second consumer or a deploy boundary.** Code with one consumer lives in that consumer (`construct-notification-service`, `construct-sentinel-service`, 358).
- **No `unsafe`.** `[workspace.lints.rust] unsafe_code = "forbid"`, inherited by every member (`[lints] workspace = true`). The one exception is `crates/construct-measure` (counting allocator and CPU clock for the `allocation-profile` tests), which is only ever a dev-dependency. `crates/construct-measure/tests/workspace_lints.rs` checks both against `cargo metadata`. Code that needs `unsafe` or C on the input path goes into a separate process without keys (`decisions/one-node-one-process.md`).
- **Size is a signal, not a rule.** Past ~2000 lines, split along the sections the file already has; never split to satisfy a counter.

## Build, lint, test

```bash
cargo build                     # or: cargo build -p messaging-service
cargo fmt && cargo clippy       # .githooks/pre-push checks both, plus observability, Redis-timeout, front-coordinates guards
cargo test
docker exec construct-redis-local redis-cli ping   # or: docker compose up -d redis
cargo test -p construct-queue --lib -- --ignored mailbox   # the offline mailbox; run before touching delivery or the flag
cargo test -p construct-db --test contracts -- --ignored  # SQL contracts, fresh migrated schema per test
cargo test -p group-service tests::db_contracts -- --ignored # real RPC consumers of SQL invariants
```

`cargo test` skips the `#[ignore]` Redis/Postgres tests — that is how the 2026-08-18 loss shipped; CI now runs them with `-- --ignored` against its own services. A test that needs a service is either `#[ignore = "requires …"]` or skips only outside CI (`CI` set → a missing service fails it); never `FLUSHDB` a shared Redis — name keys per test. Run everything locally with `cargo test --workspace --all-targets -- --ignored --test-threads=1` after `docker compose up -d redis postgres`. There is no pre-commit hook; the pre-push hook does not reformat.

## Git

- **Never commit or push to `main`.** Topic branch (`feat|fix|chore|docs/<topic>`) from up-to-date `main`, `git push -u origin HEAD`, `gh pr create`. No exceptions for docs-only work (`.grok/rules/no-direct-main.md`). The owner merges.
- Check `git branch --show-current` and `git status` before every commit; other sessions share the tree. Never `checkout -- .`, `restore .`, `reset --hard` or `stash`; name files. Never rewrite pushed history.
- Docs: vault `AGENTS.md` is authoritative. A decision that constrains future work goes into `decisions/`; progress, reasons and measurements go into the task note, `todo/NNN`.
