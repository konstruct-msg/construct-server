# Running a relay

A relay is one Construct server on one machine: accounts, devices, prekeys and the offline
mailbox, behind Caddy with a Let's Encrypt certificate. Files: `docker-compose.relay.yml`,
`relay.env.example`, `secrets.relay.example.env`, `Caddyfile.relay`.

What a relay does not have: groups and channels, calls, media and stickers, VEIL, and iOS
push notifications (an APNs key belongs to the app's publisher). Federation with other
servers is off by default: delivery between two independent servers has not been
demonstrated yet.

## What you need

- A Linux machine with Docker and Docker Compose v2.
- A domain whose A record points at it, and ports 80 and 443 open (Let's Encrypt).
- `git`, `openssl`.

## 1. Get the code

```bash
git clone https://github.com/konstruct-msg/construct-server.git
cd construct-server
```

## 2. Build the image

The image on ghcr.io is not public yet, so build it from this checkout. The compiler version is
the one in `rust-toolchain.toml`. A release build of the workspace takes a while; it needs
about 4 GB of memory.

```bash
docker build -f ops/Dockerfile \
  --build-arg RUST_VERSION=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml) \
  -t construct-server:$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1) .
```

## 3. Compose variables

```bash
cp ops/relay.env.example .env
```

In `.env` set `INSTANCE_DOMAIN`, `IMAGE_TAG` (the tag you built, e.g. `0.20.0`),
`CONSTRUCT_IMAGE=construct-server`, and two passwords: `openssl rand -hex 16` each for
`POSTGRES_PASSWORD` and `REDIS_PASSWORD`.

## 4. Secrets

```bash
sudo mkdir -p /opt/construct/secrets && sudo chown "$USER" /opt/construct/secrets
cp ops/secrets.relay.example.env /opt/construct/secrets/app.env
chmod 600 /opt/construct/secrets/app.env
openssl genpkey -algorithm ed25519 -out /opt/construct/secrets/paseto_private_key.pem
openssl pkey -in /opt/construct/secrets/paseto_private_key.pem -pubout \
  -out /opt/construct/secrets/paseto_public_key.pem
```

In `app.env` replace every `CHANGE_ME`: the two passwords from `.env` inside the URLs, four
values from `openssl rand -hex 32`, one from `openssl rand -base64 32`, and an Ed25519 pair
for sender certificates. The file gives the command for each.

Back up `app.env` and both `.pem` files together. Three of the secrets can never be rotated:
lose them and the relay loses username lookup, contact edges and pending contact requests.

## 5. Start

```bash
docker compose -f ops/docker-compose.relay.yml --env-file .env up -d
docker compose -f ops/docker-compose.relay.yml --env-file .env ps
```

Every service runs with `ENVIRONMENT=production`: a secret left empty stops that service at
boot with a message that names it (`docker compose … logs identity`), instead of running on a
development value.

## 6. Check

```bash
curl -s https://YOUR_DOMAIN/health
curl -s https://YOUR_DOMAIN/.well-known/construct-server
```

## Upgrade

```bash
git pull
# build the new tag as in step 2, set IMAGE_TAG in .env
docker compose -f ops/docker-compose.relay.yml --env-file .env up -d
```

A relay set up before 2026-12-05 runs Redis with `allkeys-lru`: when its memory fills, it silently
drops undelivered messages and revoked tokens. `up -d` above recreates Redis with `noeviction`
and keeps its data (Redis saves a snapshot on stop). Check:
`docker exec construct-relay-redis redis-cli -a "$REDIS_PASSWORD" config get maxmemory-policy`
should print `noeviction`.

After editing `app.env`, recreate the services (`up -d --force-recreate`); `restart` does not
re-read it.
