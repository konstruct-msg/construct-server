#!/usr/bin/env python3
"""Local Redis 7 fault matrix for mailbox_commit.lua (not production code)."""

import argparse
import concurrent.futures
import hashlib
import json
import socket
import subprocess
import time
import uuid
from pathlib import Path


class RedisError(Exception):
    pass


def resp(*args):
    parts = [a if isinstance(a, bytes) else str(a).encode() for a in args]
    return f"*{len(parts)}\r\n".encode() + b"".join(
        f"${len(p)}\r\n".encode() + p + b"\r\n" for p in parts
    )


def read_reply(buf):
    line = buf.readline()
    if not line.endswith(b"\r\n"):
        raise EOFError("Redis closed before a response")
    kind, v = line[:1], line[1:-2]
    if kind == b"+":
        return v
    if kind == b"-":
        raise RedisError(v.decode(errors="replace"))
    n = int(v)
    if kind == b":":
        return n
    if n == -1:
        return None
    if kind == b"*":
        return [read_reply(buf) for _ in range(n)]
    if kind == b"$":
        data = buf.read(n)
        assert len(data) == n and buf.read(2) == b"\r\n"
        return data
    raise ValueError(f"unexpected RESP type {kind!r}")


class Redis:
    def __init__(self, port):
        self.address = ("127.0.0.1", port)

    def connect(self):
        return socket.create_connection(self.address, timeout=3)

    def call(self, *args, auth=None):
        with self.connect() as sock, sock.makefile("rb") as buf:
            if auth:
                sock.sendall(resp("AUTH", *auth))
                assert read_reply(buf) == b"OK"
            sock.sendall(resp(*args))
            return read_reply(buf)

    def without_reply(self, *args):
        with self.connect() as sock:
            sock.sendall(resp(*args))
            sock.shutdown(socket.SHUT_WR)
            # Never read the response. A separate observer proves Redis did the write.


class Send:
    def __init__(self, script, sealed, legacy=True, devices=1):
        self.sealed = sealed
        self.legacy = legacy
        self.script = script
        self.id = uuid.uuid4().hex
        root = f"lab:{self.id}"
        self.commit = root + (":seen" if sealed else ":dedup")
        self.fast = root + ":exact" if sealed else self.commit
        self.partial = root + ":progress"
        self.user = root + ":user"
        self.devices = [root + f":device:{i}" for i in range(devices)]
        self.wakeup = root + ":wakeup"
        self.ttl = 86400 if sealed else 604800

    def args(self):
        streams = ([self.user] if self.legacy else []) + self.devices
        keys = [self.commit, self.fast, self.partial, *streams]
        opaque = [
            hashlib.sha256(resp(self.commit, stream)).hexdigest() for stream in streams
        ]
        return (
            "EVAL", self.script, len(keys), *keys, self.ttl, 300 if self.sealed else 0,
            int(self.legacy), 10000, self.id, b"\x00\xffopaque-ciphertext", self.wakeup, *opaque,
        )

    def run(self, r):
        return r.call(*self.args())


def expect_error(action, expected):
    try:
        action()
    except RedisError as err:
        acceptable = (expected,) if isinstance(expected, str) else expected
        assert any(text in str(err) for text in acceptable), err
    else:
        raise AssertionError(f"expected Redis error {expected}")


def wait_for(test):
    until = time.monotonic() + 5
    while time.monotonic() < until:
        try:
            if test():
                return
        except OSError:
            pass
        time.sleep(0.02)
    raise AssertionError("state did not converge")


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--container", required=True)
    args.add_argument("--script", type=Path, default=Path(__file__).with_name("mailbox_commit.lua"))
    opts = args.parse_args()
    script = opts.script.read_bytes()
    (container,) = json.loads(subprocess.check_output(["docker", "inspect", opts.container]))
    assert container["Config"]["Labels"].get("com.construct.390-probe") == "disposable"
    assert container["Config"]["Image"] == "redis:7-alpine"
    cid = container["Id"]

    def redis_endpoint():
        (config,) = json.loads(subprocess.check_output(["docker", "inspect", cid]))
        (binding,) = config["NetworkSettings"]["Ports"]["6379/tcp"]
        assert binding["HostIp"] == "127.0.0.1"
        return Redis(int(binding["HostPort"]))

    r = redis_endpoint()
    assert r.call("PING") == b"PONG"
    durability = []
    for sealed in (False, True):
        label = "sealed" if sealed else "identified"
        s = Send(script, sealed)
        r.without_reply(*s.args())
        wait_for(lambda: r.call("XLEN", s.user) == 1)
        assert r.call("EXISTS", s.commit, s.fast) == 2
        assert 0 < r.call("TTL", s.commit) <= s.ttl
        if sealed:
            assert 0 < r.call("TTL", s.fast) <= 300
        assert s.run(r) == [b"replay", 0], "lost reply: retry appended despite commit"
        assert [r.call("XLEN", k) for k in [s.user, *s.devices]] == [1, 1]
        durability.append(s)
        print(label, "lost response after successful XADD: one entry in each mailbox")

        s = Send(script, sealed, devices=0)
        r.call("SET", s.user, "wrong-type")
        assert s.run(r) == [b"retry", 0]
        assert r.call("EXISTS", s.commit, s.fast, s.partial) == 0, "ack state despite no XADD"
        r.call("DEL", s.user)
        assert s.run(r) == [b"accepted", 1]
        assert s.run(r) == [b"replay", 0]
        assert r.call("XLEN", s.user) == 1
        print(label, "first XADD failed: retry appends exactly once")

        s = Send(script, sealed, devices=2)
        landed, failed = s.devices
        r.call("SET", s.user, "wrong-type")
        r.call("SET", failed, "wrong-type")
        assert s.run(r) == [b"retry", 1]
        assert r.call("EXISTS", s.commit, s.fast) == 0
        assert r.call("SCARD", s.partial) == 1
        assert s.run(r) == [b"retry", 0], "partial retry appended an already written copy"
        # Simulate ageing of the first landed copy without sleeping.
        assert r.call("EXPIRE", s.partial, 120) == 1
        assert r.call("DEL", failed) == 1
        assert s.run(r) == [b"retry", 1]
        assert r.call("SCARD", s.partial) == 2
        assert 0 < r.call("TTL", s.partial) <= 120, "partial journal retention grew on retry"
        assert r.call("DEL", s.user) == 1
        assert s.run(r) == [b"accepted", 1]
        assert [r.call("XLEN", k) for k in [s.user, landed, failed]] == [1, 1, 1]
        assert r.call("EXISTS", s.partial) == 0
        print(label, "partial fan-out: no false ack; retry filled only absent copies")

        s = Send(script, sealed, legacy=False, devices=2)
        r.call("SET", s.devices[0], "wrong-type")
        with r.connect() as watch:
            watch.sendall(resp("SUBSCRIBE", s.wakeup))
            stream = watch.makefile("rb")
            assert read_reply(stream) == [b"subscribe", s.wakeup.encode(), 1]
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: s.run(r), range(8)))
            assert results.count([b"accepted", 1]) == 1
            assert results.count([b"replay", 0]) == 7
            assert read_reply(stream) == [b"message", s.wakeup.encode(), b"1"]
            assert r.call("XLEN", s.devices[1]) == 1
            assert r.call("EXISTS", s.user, s.partial) == 0
            watch.settimeout(0.15)
            try:
                read_reply(stream)
            except TimeoutError:
                pass
            else:
                raise AssertionError("replay published a second wakeup")
            stream.close()
        print(label, "legacy off: 8 concurrent retries, one accepted copy and wakeup")

        s = Send(script, sealed)
        r.call("SET", s.partial, "wrong-type")
        expect_error(lambda: s.run(r), "WRONGTYPE")
        assert r.call("EXISTS", s.user, *s.devices, s.commit) == 0
        print(label, "invalid journal type is rejected before XADD")

    acl_user = "probe-" + uuid.uuid4().hex
    auth = (acl_user, uuid.uuid4().hex)
    assert r.call("ACL", "SETUSER", acl_user, "on", ">" + auth[1], "~lab:*", "&lab:*",
                  "+@all", "-setex") == b"OK"
    try:
        s = Send(script, True)
        expect_error(lambda: r.call(*s.args(), auth=auth), ("NOPERM", "ACL failure"))
        assert r.call("EXISTS", s.user, *s.devices, s.commit, s.fast) == 0, "ACL failure left an unmarked append"
        assert r.call("ACL", "SETUSER", acl_user, "+setex", "-publish") == b"OK"
        assert r.call(*s.args(), auth=auth) == [b"accepted", 2]
        assert r.call(*s.args(), auth=auth) == [b"replay", 0]
        assert [r.call("XLEN", k) for k in [s.user, *s.devices]] == [1, 1]
        print("ACL: missing commit permission refuses before XADD; a failed wakeup does not undo delivery")
    finally:
        assert r.call("ACL", "DELUSER", acl_user) == 1

    config = r.call("CONFIG", "GET", "maxmemory", "maxmemory-policy")
    pairs = dict(zip(config[::2], config[1::2]))
    assert pairs[b"maxmemory-policy"] == b"noeviction"
    s = Send(script, False)
    assert r.call("CONFIG", "SET", "maxmemory", 1) == b"OK"
    try:
        expect_error(lambda: s.run(r), "OOM")
        assert r.call("EXISTS", s.user, *s.devices, s.commit, s.partial) == 0
    finally:
        assert r.call("CONFIG", "SET", "maxmemory", pairs[b"maxmemory"]) == b"OK"
    print("noeviction: OOM before append leaves no mailbox entry or marker")

    subprocess.run(["docker", "restart", cid], check=True, timeout=20,
                   stdout=subprocess.DEVNULL)
    r = redis_endpoint()
    wait_for(lambda: r.call("PING") == b"PONG")
    for s in durability:
        assert s.run(r) == [b"replay", 0]
        assert [r.call("XLEN", k) for k in [s.user, *s.devices]] == [1, 1]
    print("AOF: both committed markers and both mailbox copies survive container restart")


if __name__ == "__main__":
    main()
