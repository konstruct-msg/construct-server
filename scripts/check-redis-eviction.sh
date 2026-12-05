#!/bin/sh
#
# Every Redis this repository ships runs with `--maxmemory-policy noeviction`, under a
# container memory limit of twice its `maxmemory`.
#
# Why a check: one Redis holds the offline mailboxes (`delivery:offline:*`), revoked tokens
# (`invalidated_token:*`), spent Privacy Pass tokens (`spent:*`, `pp:unit:*`) and the
# delivery dedup keys. Under `allkeys-lru` a full Redis silently evicts any of them: a
# message never arrives and nothing reports it, a revoked token is accepted again, a spent
# token can be spent twice. Production ran `noeviction` from the start; the relay and data
# templates shipped `allkeys-lru` until 2026-12-05, when the load stand lost 41 298 keys to
# it (vault 385). Under `noeviction` a full Redis refuses writes, and the sender sees it.
#
# The 2x limit is the fence explained in ops/docker-compose.prod.yml: allocator
# fragmentation and the copy-on-write of a persistence fork sit outside `maxmemory`.
#
# Run:  scripts/check-redis-eviction.sh   (CI "Test harness contracts", .githooks/pre-push)
# Self-test:  scripts/check-redis-eviction.sh path/to/compose.yml ...

cd "$(git rev-parse --show-toplevel)" || exit 1

# Every compose file that runs redis-server, named so that moving one turns this red.
if [ $# -gt 0 ]; then
    FILES="$*"
else
    FILES='ops/docker-compose.prod.yml ops/docker-compose.relay.yml ops/docker-compose.data.yml'
    unnamed=$(grep -rl --include='*.yml' --include='*.yaml' 'redis-server' ops tools 2>/dev/null \
                | grep -vxF -e ops/docker-compose.prod.yml -e ops/docker-compose.relay.yml \
                            -e ops/docker-compose.data.yml)
    if [ -n "$unnamed" ]; then
        printf '[redis-eviction] redis-server in a compose file this check does not name:\n%s\n' "$unnamed"
        exit 1
    fi
fi

fail=0
for f in $FILES; do
    if [ ! -f "$f" ]; then
        printf '[redis-eviction] %s: file not found\n' "$f"; fail=1; continue
    fi
    # The redis service block: from a line `  redis:` to the next two-space service key.
    out=$(awk '
        /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { inredis = ($1 == "redis:") }
        inredis && /memory:[[:space:]]*[0-9]+[mg][[:space:]]*$/ {
            v = $2; n = v + 0; if (v ~ /g$/) n *= 1024; limit = n
        }
        inredis && /redis-server/ {
            found = 1
            policy = ""; maxmem = ""
            for (i = 1; i <= NF; i++) {
                if ($i == "--maxmemory-policy") policy = $(i + 1)
                if ($i == "--maxmemory") maxmem = $(i + 1)
            }
        }
        END {
            if (!found) { print "no redis-server command in its redis service"; exit }
            if (policy != "noeviction") print "maxmemory-policy is \"" policy "\", want noeviction"
            m = maxmem + 0; if (maxmem ~ /gb$/) m *= 1024
            if (maxmem !~ /^[0-9]+(mb|gb)$/) print "maxmemory \"" maxmem "\" is not N mb|gb"
            else if (limit == "") print "no container memory limit, want 2x maxmemory " m "m"
            else if (limit != 2 * m) print "container memory limit " limit "m is not 2x maxmemory " m "m"
        }' "$f")
    if [ -n "$out" ]; then
        printf '%s\n' "$out" | sed "s|^|[redis-eviction] $f: |"; fail=1
    fi
done

[ $fail -eq 0 ] && echo "[redis-eviction] ok: $FILES"
exit $fail
