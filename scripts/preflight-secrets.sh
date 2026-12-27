#!/usr/bin/env bash
# =============================================================================
# Construct Server — Secret preflight check
# =============================================================================
#
# Validate a secrets env file BEFORE deploy, so a misconfigured value fails here
# (loud, on your terminal) instead of in a service that starts "successfully" and
# then silently corrupts or drops traffic.
#
# Mirrors the runtime check in `construct-config::secret_hygiene` — keep the two in
# sync. See construct-docs decisions/key-rotation-and-secret-hygiene.md,
# decisions/secrets-are-sliced-not-shared.md, and
# deployment/stealth-token-keys-runbook.md §6.
#
# Also dry-runs scripts/split-secrets.sh against ops/secrets-allowlist.ini so a
# slice that would leak PASETO_PRIVATE_KEY (etc.) fails here, not at recreate.
# Compose still reads app.env until the cutover PR; this check does not write
# slices/ onto the server.
#
# Usage:
#   ./scripts/preflight-secrets.sh [path/to/app.env]   # default: /opt/construct/secrets/app.env
#
# Exit codes: 0 = ok (warnings allowed), 1 = at least one hard error.
set -uo pipefail

FILE="${1:-/opt/construct/secrets/app.env}"
ERRORS=0
WARNINGS=0

red()  { printf '\033[31m%s\033[0m\n' "$*"; }
grn()  { printf '\033[32m%s\033[0m\n' "$*"; }
ylw()  { printf '\033[33m%s\033[0m\n' "$*"; }

err()  { red  "  ✗ $*"; ERRORS=$((ERRORS + 1)); }
warn() { ylw  "  ! $*"; WARNINGS=$((WARNINGS + 1)); }

if [[ ! -f "$FILE" ]]; then
  red "Secrets file not found: $FILE"
  exit 1
fi

echo "Preflight: $FILE"

# --- helpers ----------------------------------------------------------------

# Read a KEY=value line's raw value (everything after the first '='), no shell eval
# (never source an untrusted secrets file). Returns empty if key absent.
raw_value() {
  local key="$1"
  # last matching assignment wins; strip the "KEY=" prefix only
  grep -E "^[[:space:]]*${key}=" "$FILE" | tail -n1 | sed -E "s/^[[:space:]]*${key}=//"
}

present() { [[ -n "$(raw_value "$1")" ]]; }

check_no_quotes() {
  local key="$1" v; v="$(raw_value "$key")"
  [[ -z "$v" ]] && return 0
  if [[ "$v" =~ ^\".*\"$ || "$v" =~ ^\'.*\'$ ]]; then
    err "$key has surrounding quotes — env_file passes them literally. Write ${key}=value, not ${key}=\"value\"."
  fi
}

check_base64_len() {
  local key="$1" want="$2" v n
  v="$(raw_value "$key")"; [[ -z "$v" ]] && return 0
  # strip a trailing CR (CRLF files) and whitespace
  v="$(printf '%s' "$v" | tr -d '\r' | xargs 2>/dev/null || printf '%s' "$v")"
  if ! n=$(printf '%s' "$v" | base64 -d 2>/dev/null | wc -c | tr -d ' '); then
    err "$key is not valid base64."; return 0
  fi
  if [[ "$n" != "$want" ]]; then
    err "$key must decode to exactly $want bytes (got $n). If you used 'openssl rand -hex $want', that is the wrong encoding — use 'openssl rand -base64 $want'."
  fi
}

check_hex_len() {
  local key="$1" bytes="$2" v want; v="$(raw_value "$key")"
  [[ -z "$v" ]] && return 0
  v="$(printf '%s' "$v" | tr -d '\r' | xargs 2>/dev/null || printf '%s' "$v")"
  want=$((bytes * 2))
  if [[ ! "$v" =~ ^[0-9a-fA-F]{$want}$ ]]; then
    err "$key must be exactly $want hex chars ($bytes bytes) — generate with 'openssl rand -hex $bytes'."
  fi
}

# --- 1. no key assigned twice -----------------------------------------------
# `raw_value` above says "last matching assignment wins", which is dotenv's rule and
# also the whole problem: a key assigned twice loses one value in silence. On
# 2026-09-09 TOKEN_ISSUER_KEY was in this file twice. Nothing anywhere reported it —
# `secret_hygiene.rs` validates `env::var`, which is the already-collapsed result, so
# it cannot see a duplicate by construction.
#
# It happened to be harmless: the surviving value was the one whose commitment the
# client pins. Had the other line been last, `serverPubkey != pinnedK` would have made
# every client reject every issued batch, wallets would have stayed empty behind a
# full-hour back-off, and no server-side error would have been raised at all —
# TOKEN_ISSUER_KEY_VERSION defaults to 1, so the client's rollout-safety escape (skip
# verification for an unpinned version) would not have fired either.
#
# So the check is here, at the level of the file, which is the only level where the
# fact still exists.
echo "[1/5] duplicate-key check"
dup_keys="$(grep -E '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=' "$FILE" \
            | sed -E 's/^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=.*/\1/' \
            | sort | uniq -d)"
if [[ -n "$dup_keys" ]]; then
  while IFS= read -r k; do
    [[ -z "$k" ]] && continue
    n="$(grep -cE "^[[:space:]]*${k}=" "$FILE")"
    err "$k is assigned $n times — dotenv keeps the LAST one and drops the rest silently. Delete the ones that are not live (check with: docker compose exec <service> printenv $k)."
  done <<< "$dup_keys"
fi

# --- 2. no surrounding quotes on any secret ---------------------------------
echo "[2/5] quote check"
for k in SERVER_SIGNING_KEY TOKEN_ISSUER_KEY BUNDLE_SIGNING_KEY BUNDLE_SIGNING_PUBLIC_KEY \
         APNS_DEVICE_TOKEN_ENCRYPTION_KEY USERNAME_HMAC_SECRET CONTACT_HMAC_SECRET \
         MEDIA_HMAC_SECRET LOG_HASH_SALT TURN_SECRET ADMIN_TOKEN; do
  check_no_quotes "$k"
done

# --- 3. format / length for keyed secrets (only if present) -----------------
echo "[3/5] format/length check"
check_base64_len SERVER_SIGNING_KEY 32
check_base64_len BUNDLE_SIGNING_KEY 32
check_base64_len BUNDLE_SIGNING_PUBLIC_KEY 32
check_hex_len    TOKEN_ISSUER_KEY 32
check_hex_len    APNS_DEVICE_TOKEN_ENCRYPTION_KEY 32
check_hex_len    ADMIN_TOKEN 32

# --- 4. presence + known-bad values -----------------------------------------
echo "[4/5] presence + known-insecure checks"
present SERVER_SIGNING_KEY || warn "SERVER_SIGNING_KEY absent — federation + token-encryption (sealed sender) disabled."
present TOKEN_ISSUER_KEY   || warn "TOKEN_ISSUER_KEY absent — Privacy Pass issuance + redemption disabled."
present ADMIN_TOKEN        || warn "ADMIN_TOKEN absent — reports can be neither listed nor answered by hand (ban, unban, clear a flag)."
present BUNDLE_SIGNING_KEY || warn "BUNDLE_SIGNING_KEY absent — sender certs fall back to the federation signer."

# Privacy HMAC/envelope secrets: required for production boots (runtime fails without
# ALLOW_INSECURE_SECRETS). Preflight hard-errors on missing or known insecure values.
for k in USERNAME_HMAC_SECRET CONTACT_HMAC_SECRET REQUEST_ENVELOPE_KEY; do
  if ! present "$k"; then
    err "$k absent — required in production (openssl rand -hex 32). Runtime will fail-boot unless ALLOW_INSECURE_SECRETS=true."
  else
    check_hex_len "$k" 32
  fi
done

turn="$(raw_value TURN_SECRET)"
if [[ -z "$turn" || "$turn" == "changeme" ]]; then
  err "TURN_SECRET absent or set to 'changeme' — required for signaling (openssl rand -hex 32)."
fi

# --- 5. per-service slices (dry-run; compose still reads app.env) ------------
# Does not write slices/ next to app.env. Catches an allowlist that would leak
# PASETO_PRIVATE_KEY into media, or identity/messaging TOKEN_ISSUER_KEY drift,
# before anyone points compose at the slices.
echo "[5/5] secret-slice check"
SPLIT="$(dirname "$0")/split-secrets.sh"
if [[ ! -x "$SPLIT" && -f "$SPLIT" ]]; then
  chmod +x "$SPLIT"
fi
if [[ -x "$SPLIT" ]]; then
  if ! "$SPLIT" --check-only "$FILE"; then
    err "split-secrets --check-only failed — slices would leak a private key or the allowlist is inconsistent. See ops/secrets-allowlist.ini."
  fi
else
  warn "scripts/split-secrets.sh missing or not executable — skipping slice check."
fi

# --- alerting path -----------------------------------------------------------
# Alert rules existed for months and never evaluated, because prometheus.yml had
# no rule_files and there was no Alertmanager. Now that both exist, the next way
# to end up with silent alerting is a receiver nobody finished wiring — so the
# half-configured state is an error rather than a surprise at 03:00.
AM_DIR="$(dirname "$0")/../ops/alertmanager"

if [[ -f "$AM_DIR/alertmanager.yml" ]]; then
  # Present is not readable, and readable is what matters: on 2026-09-10 the token was there and
  # every notification failed with "permission denied", because the file was root-owned 0600 and
  # the container runs as nobody. Alertmanager opens these files when it SENDS, not when it loads
  # its config, so nothing complains until the first real alert.
  am_uid="${ALERTMANAGER_UID:-}"
  if [[ -z "$am_uid" ]] && command -v docker >/dev/null 2>&1; then
    am_uid="$(docker inspect -f '{{.Config.User}}' construct-alertmanager 2>/dev/null | cut -d: -f1)"
  fi
  # 65534 is `nobody` in the busybox base prom/alertmanager ships; the image sets USER nobody.
  # Override with ALERTMANAGER_UID if that ever changes.
  [[ "$am_uid" =~ ^[0-9]+$ ]] || am_uid=65534

  # "uid gid mode", mode zero-padded to three digits. GNU stat on the server, BSD stat on a Mac.
  owner_and_mode() {
    local uid gid mode
    read -r uid gid mode <<< "$(stat -c '%u %g %a' "$1" 2>/dev/null || stat -f '%u %g %Lp' "$1" 2>/dev/null || true)"
    [[ -n "${mode:-}" ]] || return 1
    while [[ "${#mode}" -lt 3 ]]; do mode="0$mode"; done
    echo "$uid $gid ${mode: -3}"
  }

  am_unreadable=""
  for name in ntfy_url ntfy_token heartbeat_url heartbeat_token; do
    if [[ ! -s "$AM_DIR/$name" ]]; then
      err "ops/alertmanager/$name is missing or empty — alerts will fire and reach nobody. The monitor host makes it: ops/monitor/README.md."
      continue
    fi
    if ! stat_line="$(owner_and_mode "$AM_DIR/$name")"; then
      warn "could not stat ops/alertmanager/$name — skipping the readability check."
      continue
    fi
    read -r f_uid f_gid f_mode <<< "$stat_line"
    [[ "$f_uid" == "$am_uid" && $(( ${f_mode:0:1} & 4 )) -ne 0 ]] && continue
    [[ "$f_gid" == "$am_uid" && $(( ${f_mode:1:1} & 4 )) -ne 0 ]] && continue
    [[ $(( ${f_mode:2:1} & 4 )) -ne 0 ]] && continue
    am_unreadable+=" ops/alertmanager/$name"
  done
  if [[ -n "$am_unreadable" ]]; then
    err "not readable by uid $am_uid:$am_unreadable — Alertmanager will fail every notification with 'permission denied'. Fix: sudo chown $am_uid:$am_uid$am_unreadable && sudo chmod 400$am_unreadable"
  fi
  # The mount is a directory; an unsearchable one fails the open just as flatly.
  if stat_line="$(owner_and_mode "$AM_DIR")"; then
    read -r d_uid d_gid d_mode <<< "$stat_line"
    if [[ "$d_uid" != "$am_uid" && "$d_gid" != "$am_uid" && $(( ${d_mode:2:1} & 1 )) -eq 0 ]]; then
      err "ops/alertmanager/ is not searchable by uid $am_uid (owner=$d_uid group=$d_gid mode=$d_mode) — its files cannot be opened whatever their own mode says. Fix: sudo chmod o+x ops/alertmanager"
    fi
  fi
fi

# --- consistency reminders (cannot verify across hosts from one file) --------
echo
echo "Reminders (not checkable from a single file):"
echo "  • TOKEN_ISSUER_KEY must be identical on identity-service and messaging-service."
echo "  • SERVER_SIGNING_KEY must match across gateway/identity/messaging (+ any federation peer's pin)."
echo "  • After changing this file: 'docker compose … up -d --force-recreate' (restart won't re-read env_file)."

echo
if [[ "$ERRORS" -gt 0 ]]; then
  red "PREFLIGHT FAILED: $ERRORS error(s), $WARNINGS warning(s)."
  exit 1
fi
grn "Preflight OK: 0 errors, $WARNINGS warning(s)."
