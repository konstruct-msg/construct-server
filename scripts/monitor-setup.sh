#!/usr/bin/env bash
#
# Set up the monitor host (ops/docker-compose.monitor.yml). Run on that host, in this repository,
# after filling in ops/monitor/.env. What it is for: ops/monitor/README.md.
#
#   scripts/monitor-setup.sh          create the topic, the accounts and the tokens; start it
#   scripts/monitor-setup.sh test     send a message to the phone
#
# Safe to run again: what exists is kept. The phone's password is printed once, when it is made.
# The tokens the main server needs are left in ops/monitor/for-main-server/ (gitignored).

set -euo pipefail
cd "$(dirname "$0")/.."

ENV=ops/monitor/.env
OUT=ops/monitor/for-main-server
umask 077

die() { echo "✗ $*" >&2; exit 1; }
[[ -f "$ENV" ]] || die "$ENV is missing — copy ops/monitor/.env.example and fill it in"

value() { sed -n "s/^$1=//p" "$ENV" | tail -1; }
random() { openssl rand -hex "$1"; }
# Keep what is there; otherwise write it down before anything uses it.
ensure() { [[ -n "$(value "$1")" ]] || printf '%s=%s\n' "$1" "$2" >> "$ENV"; }

for name in MONITOR_HOST MAIN_HOST SITE_HOST; do
  [[ -n "$(value $name)" ]] || die "$name is empty in $ENV"
done
MONITOR_HOST="$(value MONITOR_HOST)"

# Compose reads the whole file before it starts anything, so a token that does not exist yet must
# not be the reason ntfy cannot start and create it.
compose() {
  NTFY_GATUS_TOKEN="$(value NTFY_GATUS_TOKEN)"
  NTFY_GATUS_TOKEN="${NTFY_GATUS_TOKEN:-not-created-yet}" \
    docker compose --env-file "$ENV" -f ops/docker-compose.monitor.yml "$@"
}
ntfy() { compose exec -T ntfy ntfy "$@"; }

if [[ "${1:-}" == "test" ]]; then
  compose exec -T ntfy ntfy publish --quiet --token "$(value NTFY_GATUS_TOKEN)" \
    --title "Test" "http://localhost/$(value NTFY_TOPIC)" "The monitor can reach this phone."
  echo "Sent. If the phone is silent, see \"The phone is silent\" in ops/monitor/README.md."
  exit 0
fi
[[ $# -eq 0 ]] || die "unknown argument: $1"

ensure NTFY_TOPIC "alerts-$(random 12)"
ensure HEARTBEAT_TOKEN "$(random 24)"
TOPIC="$(value NTFY_TOPIC)"

compose up -d ntfy
for _ in $(seq 1 30); do ntfy user list >/dev/null 2>&1 && break; sleep 1; done
users="$(ntfy user list 2>&1)" || die "ntfy did not start: $users"

phone_password=""
if ! grep -q '^user phone ' <<< "$users"; then
  phone_password="$(random 12)"
  compose exec -T -e NTFY_PASSWORD="$phone_password" ntfy ntfy user add phone >/dev/null 2>&1
fi
for name in gatus alertmanager; do
  grep -q "^user $name " <<< "$users" && continue
  compose exec -T -e NTFY_PASSWORD="$(random 24)" ntfy ntfy user add "$name" >/dev/null 2>&1
done
# The phone reads; the two senders can only write. A sender's token taken from the main server
# reads nothing.
ntfy access phone "$TOPIC" read-only >/dev/null 2>&1
ntfy access gatus "$TOPIC" write-only >/dev/null 2>&1
ntfy access alertmanager "$TOPIC" write-only >/dev/null 2>&1

token() {
  local made
  made="$(ntfy token add --label setup "$1" 2>&1 | grep -oE 'tk_[a-z0-9]+' | head -1)"
  [[ -n "$made" ]] || die "ntfy made no token for $1"
  printf '%s' "$made"
}
[[ -n "$(value NTFY_GATUS_TOKEN)" ]] || ensure NTFY_GATUS_TOKEN "$(token gatus)"

mkdir -p "$OUT"
[[ -s "$OUT/ntfy_token" ]] || token alertmanager > "$OUT/ntfy_token"
printf 'https://%s/%s?template=konstruct' "$MONITOR_HOST" "$TOPIC" > "$OUT/ntfy_url"
printf 'https://%s/api/v1/endpoints/heartbeat_alerting/external?success=true' "$MONITOR_HOST" > "$OUT/heartbeat_url"
printf '%s' "$(value HEARTBEAT_TOKEN)" > "$OUT/heartbeat_token"

compose up -d

echo
echo "In the ntfy app: Settings → Default server https://$MONITOR_HOST, Users → add:"
echo "  user      phone"
if [[ -n "$phone_password" ]]; then
  echo "  password  $phone_password      (shown once)"
else
  echo "  password  made earlier; a new one: docker compose … exec ntfy ntfy user change-pass phone"
fi
echo "  topic     $TOPIC"
echo
echo "For the main server: the four files in $OUT/"
echo "Then: scripts/monitor-setup.sh test"
