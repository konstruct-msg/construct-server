#!/usr/bin/env bash
# Relay template check (vault task 377). Fills ops/relay.env.example and
# ops/secrets.relay.example.env the way ops/RELAY.md tells an operator to, with nothing the
# templates do not ask for, starts ops/docker-compose.relay.yml, and requires through Caddy:
#
#   - every Rust service up, its container environment ENVIRONMENT=production: a required
#     secret the template forgot refuses boot instead of running on a development value;
#   - /health and /.well-known/construct-server, the latter with the bundle key clients
#     verify sender certificates against;
#   - identity answering GetPowChallenge, i.e. its database path works;
#   - every Rust service allowed 65536 open files (one Redis connection per open stream);
#   - no log line saying sealed sender, bundle signing or a secret is degraded.
#
# Until 2026-12-04 the relay files had never been run: the template booted outside production
# on known development secrets, without sealed sender, on a 0.15.0 image.
#
# Usage: scripts/relay-smoke.sh <image repository> <tag>
#   e.g. scripts/relay-smoke.sh ghcr.io/konstruct-msg/construct-server 0.20.0
# Needs docker compose v2, openssl, curl, grpcurl, jq; ports 80 and 443 free. The secrets are
# bind-mounted from $TMPDIR: on a Mac whose Docker VM shares only $HOME (colima), run with
# TMPDIR set to a directory under $HOME, or the mount arrives empty and the services refuse boot.
#
# For a load stand (tools/construct-loadgen): RELAY_SMOKE_COMPOSE_EXTRA names one more compose
# file merged over the relay's, and RELAY_SMOKE_KEEP=1 leaves the checked stack running and
# prints how to reach and remove it.
set -euo pipefail

IMAGE=${1:?image repository, e.g. ghcr.io/konstruct-msg/construct-server}
TAG=${2:?image tag}
DOMAIN=relay.localhost # Caddy serves *.localhost from its own CA: no ACME

cd "$(git rev-parse --show-toplevel)"
work=$(mktemp -d "${TMPDIR:-/tmp}/relay-smoke.XXXXXX")
secrets=$work/secrets
mkdir -p "$secrets"
compose=(docker compose -p construct-relay-smoke -f ops/docker-compose.relay.yml)
[ -z "${RELAY_SMOKE_COMPOSE_EXTRA:-}" ] || compose+=(-f "$RELAY_SMOKE_COMPOSE_EXTRA")
compose+=(--env-file "$work/.env")
fail() {
    echo "relay-smoke: $*" >&2
    "${compose[@]}" ps -a >&2 || true
    "${compose[@]}" logs --no-color --tail 40 >&2 || true
    exit 1
}
kept=0
cleanup() {
    [ "$kept" = 1 ] && return
    "${compose[@]}" down -v >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

# ── .env: the four values RELAY.md step 3 names, plus where this run keeps its secrets ──
pg=$(openssl rand -hex 16)
rd=$(openssl rand -hex 16)
sed -e "s|^INSTANCE_DOMAIN=.*|INSTANCE_DOMAIN=$DOMAIN|" \
    -e "s|^IMAGE_TAG=.*|IMAGE_TAG=$TAG|" \
    -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$pg|" \
    -e "s|^REDIS_PASSWORD=.*|REDIS_PASSWORD=$rd|" \
    ops/relay.env.example >"$work/.env"
printf 'CONSTRUCT_IMAGE=%s\nCONSTRUCT_SECRETS_DIR=%s\n' "$IMAGE" "$secrets" >>"$work/.env"
if grep -v '^\s*#' "$work/.env" | grep -q CHANGE_ME; then
    fail ".env still has a CHANGE_ME this check does not know how to fill"
fi

# ── app.env: each CHANGE_ME made the way the template's own comment says ──
openssl genpkey -algorithm ed25519 -out "$secrets/paseto_private_key.pem" 2>/dev/null
openssl pkey -in "$secrets/paseto_private_key.pem" -pubout -out "$secrets/paseto_public_key.pem"
openssl genpkey -algorithm ed25519 -out "$work/bundle.pem" 2>/dev/null
bundle_key=$(openssl pkey -in "$work/bundle.pem" -outform DER | tail -c 32 | base64)
bundle_pub=$(openssl pkey -in "$work/bundle.pem" -pubout -outform DER | tail -c 32 | base64)
value_for() {
    case $1 in
    USERNAME_HMAC_SECRET | CONTACT_HMAC_SECRET | REQUEST_ENVELOPE_KEY | LOG_HASH_SALT) openssl rand -hex 32 ;;
    SERVER_SIGNING_KEY) openssl rand -base64 32 ;;
    BUNDLE_SIGNING_KEY) echo "$bundle_key" ;;
    BUNDLE_SIGNING_PUBLIC_KEY) echo "$bundle_pub" ;;
    *) return 1 ;;
    esac
}
while IFS= read -r line; do
    if [[ $line =~ ^([A-Z0-9_]+)=CHANGE_ME$ ]]; then
        key=${BASH_REMATCH[1]}
        value=$(value_for "$key") || fail "the template asks for $key; add how an operator makes it to RELAY.md and here"
        line="$key=$value"
    elif [[ $line == DATABASE_URL=* ]]; then
        line=${line/:CHANGE_ME@/:$pg@}
    elif [[ $line == REDIS_URL=* ]]; then
        line=${line/:CHANGE_ME@/:$rd@}
    fi
    printf '%s\n' "$line"
done <ops/secrets.relay.example.env >"$secrets/app.env"
chmod 600 "$secrets/app.env"
if grep -v '^\s*#' "$secrets/app.env" | grep -q CHANGE_ME; then
    fail "app.env still has a CHANGE_ME"
fi

# ── Start and wait ──
"${compose[@]}" up -d --quiet-pull
https() { curl -sk --max-time 5 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN$1"; }
for _ in $(seq 1 60); do
    https /health >/dev/null 2>&1 && break
    sleep 2
done
https /health >/dev/null || fail "/health did not answer through Caddy"

pow=""
for _ in $(seq 1 30); do
    pow=$(grpcurl -insecure -authority "$DOMAIN" -connect-timeout 3 \
        -import-path shared/proto -proto services/auth_service.proto \
        -d '{}' 127.0.0.1:443 shared.proto.services.v1.AuthService/GetPowChallenge 2>/dev/null) && break
    sleep 2
done
[ -n "$pow" ] || fail "identity did not answer GetPowChallenge through Caddy"
echo "$pow" | jq -e '.challenge | length > 0' >/dev/null || fail "GetPowChallenge returned no challenge: $pow"

# ── What the services became ──
for service in identity messaging key gateway; do
    state=$("${compose[@]}" ps -a --format '{{.State}}' "$service")
    [ "$state" = running ] || fail "$service is $state"
    # Read off the container, not the logs: outside production a forgotten secret falls back
    # to a known value, and the binaries log that warning before their logging starts.
    docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$("${compose[@]}" ps -q "$service")" |
        grep -qx 'ENVIRONMENT=production' || fail "$service does not run with ENVIRONMENT=production"
    # The limit the process sees, not the compose key: at Docker's default of 1024 messaging
    # runs out of descriptors below 1000 open streams (vault task 380).
    nofile=$("${compose[@]}" exec -T "$service" sh -c "awk '/^Max open files/ {print \$4}' /proc/1/limits")
    [ "${nofile:-0}" -ge 65536 ] || fail "$service may open ${nofile:-?} files; the template sets 65536"
done

published=$(https /.well-known/construct-server | jq -r '.bundle_verification_key // empty')
[ "$published" = "$bundle_pub" ] ||
    fail "/.well-known publishes bundle key '${published}', the template's pair is '${bundle_pub}'"

logs=$("${compose[@]}" logs --no-color identity messaging key gateway)
degraded=$(grep -iE 'insecure default|sealed sender disabled|bundle signing disabled' <<<"$logs" || true)
[ -z "$degraded" ] || fail "a service runs degraded:
$degraded"

echo "relay-smoke: ok — $IMAGE:$TAG from the relay templates, production mode, sealed sender keys published"

if [ "${RELAY_SMOKE_KEEP:-}" = 1 ]; then
    kept=1
    "${compose[@]}" cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/caddy-root.crt" >/dev/null
    echo "relay-smoke: kept running. CA: $work/caddy-root.crt, authority $DOMAIN, target https://127.0.0.1:443"
    echo "relay-smoke: remove with: ${compose[*]} down -v && rm -rf $work"
fi
