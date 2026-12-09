#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
lab=$(docker run --rm -d --label com.construct.390-probe=disposable \
    -p '127.0.0.1::6379' redis:7-alpine redis-server \
    --appendonly yes --appendfsync everysec --maxmemory 64mb --maxmemory-policy noeviction)
trap 'docker stop "$lab" >/dev/null 2>&1 || true' EXIT
for i in {1..20}; do
    if docker exec "$lab" redis-cli ping 2>/dev/null | grep -q '^PONG$'; then break; fi
    sleep 1
done
docker exec "$lab" redis-server --version
python3 -u check_mailbox_commit.py --container "$lab"
LAB_CONTAINER="$lab" python3 - <<'PY'
import os,re,subprocess,tempfile
from pathlib import Path
original=Path('mailbox_commit.lua').read_text()
acl_match=re.search(r"if not redis\.acl_check_cmd\('SETEX'.*?\nend\n",original, re.S)
assert acl_match
mutants=[
 ('ignore committed receipt', "or redis.call('EXISTS', KEYS[1]) == 1 then", "or false then", 'lost reply: retry appended despite commit'),
 ('ignore partial journal', 'local landed = recorded[hash] == true', 'local landed = false', 'partial retry appended an already written copy'),
 ('ack any legacy attempt', 'local accepted = (legacy and user) or (not legacy and devices > 0)', 'local accepted = legacy or devices > 0', 'assert s.run(r) == [b"retry", 0]'),
 ('extend the partial receipt indefinitely', "redis.call('EXPIRE', KEYS[3], ttl, 'NX')", "redis.call('EXPIRE', KEYS[3], ttl)", 'partial journal retention grew on retry'),
 ('defer ACL check until an append already landed', acl_match[0], '', 'ACL failure left an unmarked append'),
 ('fall back to legacy script OOM semantics', '#!lua\n', '', 'expected Redis error OOM'),
]
for name,old,new,expected in mutants:
    assert original.count(old)==1,name
    with tempfile.TemporaryDirectory() as work:
        f=Path(work)/'mutant.lua'; f.write_text(original.replace(old,new,1))
        p=subprocess.run(['python3','-u','check_mailbox_commit.py','--container',os.environ['LAB_CONTAINER'],'--script',str(f)],capture_output=True,text=True,timeout=22)
        if p.returncode==0 or expected not in p.stderr:
            print(p.stdout,p.stderr); raise SystemExit(f'{name}: test did not fail as expected')
    print(name,': mutation rejected')
assert Path('mailbox_commit.lua').read_text()==original
PY
