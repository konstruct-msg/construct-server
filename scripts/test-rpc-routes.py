#!/usr/bin/env python3
"""Exercise both Caddy ingress paths against loopback gRPC responders.

Requires caddy, openssl, protoc and Python with grpcio and protobuf.
The default responders echo the destination and method, and refuse when asked to: every refusal
must arrive with its status. Use --handlers to test
the Rust binaries with generated clients against disposable local databases.
Use --silent (about 70 s) to hold a MessageStream whose client says nothing: Caddy
2.11.6 began to end such a request after a minute (vault task 390).
"""

import argparse
import json
import os
import socket
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import grpc
from google.protobuf.descriptor_pb2 import FileDescriptorSet

ROOT = Path(__file__).resolve().parents[1]
RELAY = {
    "identity:50051": "Auth Device DeviceLink User Invite ServerTrust",
    "messaging:50053": "Messaging Notification Sentinel",
    "key:50057": "Key",
}
PROD = {
    **RELAY,
    "media:50056": "Media Sticker",
    "group:50058": "MLS Channel",
    "signaling:50060": "Signaling",
    "veil:50056": "Veil",
}
INTERNAL = {
    "SendBlindNotification",
    "SendVoipIncomingCall",
    "SendKeyRotationWake",
    "GetProtectionStats",
    "AdminListReportedDevices",
    "AdminBanDevice",
    "AdminUnbanDevice",
    "AdminClearFlag",
}
STREAM = "/shared.proto.services.v1.MessagingService/MessageStream"
HOLD = 68  # seconds: past the one-minute default
REFUSALS = 500  # per service and port; `flush_interval -1` lost 1–2% of them
OPTIONS = (("grpc.enable_http_proxy", 0),)


def methods(tmp):
    proto = ROOT / "shared/proto"
    descriptor = tmp / "services.pb"
    subprocess.run(
        [
            "protoc",
            "-I",
            proto,
            f"--descriptor_set_out={descriptor}",
            *sorted(proto.glob("services/*.proto")),
        ],
        check=True,
    )
    owners = {name + "Service": addr for addr, names in PROD.items() for name in names.split()}
    result = {}
    for file in FileDescriptorSet.FromString(descriptor.read_bytes()).file:
        for service in file.service:
            owner = owners.pop(service.name)
            for method in service.method:
                path = f"/{file.package}.{service.name}/{method.name}"
                result[path] = (owner, method)
    if owners or not result:
        raise ValueError(f"Missing service descriptors: {owners}")
    return result


class Responder(grpc.GenericRpcHandler):
    def __init__(self, owner, routes):
        self.owner = owner
        self.routes = routes

    def service(self, details):
        path = details.method
        _, method = self.routes[path]

        def echo(request, context):
            if request == b"refuse":
                context.abort(grpc.StatusCode.UNAUTHENTICATED, "refused")
            if method.client_streaming and list(request) != [b""]:
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "expected one request")
            reply = (self.owner + path).encode()
            # messaging's internal_only relies on this header to reject edge calls,
            # including the INTERNAL ones the relay routes by wildcard.
            if "x-forwarded-for" in dict(context.invocation_metadata()):
                reply = b"edge " + reply
            return iter([reply]) if method.server_streaming else reply

        return getattr(grpc, kind(method) + "_rpc_method_handler")(echo)


def kind(method):
    return "_".join(
        "stream" if flag else "unary" for flag in (method.client_streaming, method.server_streaming)
    )


def call(channel, path, method):
    rpc = getattr(channel, kind(method))(path)
    response = rpc(iter([b""]) if method.client_streaming else b"", timeout=3)
    if method.server_streaming:
        # Consume trailers and enforce exactly one response.
        (response,) = list(response)
    return response


def loopback():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


@contextmanager
def profile(tmp, name, targets, body_idle=True):
    def redirect(obj):
        if "dial" in obj:
            obj["dial"] = targets[obj["dial"]]
        return obj

    env = dict(
        os.environ,
        INSTANCE_DOMAIN="relay.localhost",
        XDG_CONFIG_HOME=str(tmp),
        XDG_DATA_HOME=str(tmp),
    )
    raw = subprocess.check_output(
        ["caddy", "adapt", "--adapter", "caddyfile", "--config", ROOT / "ops" / name], env=env
    )
    servers = json.loads(raw, object_hook=redirect)["apps"]["http"]["servers"]
    ingress = {s["listen"][0]: s for s in servers.values() if s["listen"] in ([":443"], [":8080"])}
    host = ingress[":443"]["routes"][0]["match"][0]["host"][0]
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    command = "openssl req -x509 -newkey rsa:2048 -nodes -days 1".split()
    command += ["-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}"]
    subprocess.run(command + ["-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
    for server in ingress.values():
        server["listen"] = [loopback()]
        server["automatic_https"] = {"disable": True}
        if not body_idle:
            del server["read_idle_timeout"]
    tls = {"certificates": {"load_files": [{"certificate": str(cert), "key": str(key)}]}}
    config = tmp / "caddy.json"
    config.write_text(
        json.dumps(
            {
                "admin": {"disabled": True},
                "logging": {"logs": {"default": {"level": "ERROR"}}},
                "apps": {"http": {"servers": ingress}, "tls": tls},
            }
        )
    )
    with ExitStack() as stack:
        proc = stack.enter_context(subprocess.Popen(["caddy", "run", "--config", config], env=env))
        stack.callback(proc.terminate)
        channels = {
            ":443": grpc.secure_channel(
                ingress[":443"]["listen"][0],
                grpc.ssl_channel_credentials(cert.read_bytes()),
                OPTIONS + (("grpc.ssl_target_name_override", host),),
            ),
            ":8080": grpc.insecure_channel(ingress[":8080"]["listen"][0], OPTIONS),
        }
        for channel in channels.values():
            stack.enter_context(channel)
        for port, channel in channels.items():
            try:
                grpc.channel_ready_future(channel).result(timeout=5)
            except grpc.FutureTimeoutError:
                raise RuntimeError(f"{name} {port} did not accept HTTP/2") from None
        yield channels


def route_status(name, owner, method):
    internal = owner == "messaging:50053" and method.name in INTERNAL
    if name == "Caddyfile.relay":
        if owner not in RELAY:
            return "HTTP 404"
        if internal:
            return "PERMISSION_DENIED"  # messaging checks X-Forwarded-For
    elif internal:
        return "HTTP 404"
    return None


def check_routes(name, port, channel, routes, direct, clients):
    blocked = 0
    for path, (owner, method) in routes.items():
        edge = route_status(name, owner, method)
        if edge == "HTTP 404":
            blocked += 1
        if clients:
            clients.check(channel, path, edge or direct[path], f"{name} {port}")
            continue
        try:
            actual = call(channel, path, method)
        except grpc.RpcError as error:
            if (
                edge == "HTTP 404"
                and error.code() == grpc.StatusCode.UNIMPLEMENTED
                and "404" in error.details()
            ):
                continue
            raise RuntimeError(f"{name} {port} {path}: {error}") from error
        expected = "HTTP 404" if edge == "HTTP 404" else b"edge " + direct[path]
        if actual != expected:
            raise AssertionError(f"{name} {port} {path}: expected {expected}, got {actual}")
    print(f"{name} {port}: {len(routes) - blocked} forwarded, {blocked} rejected", flush=True)


def check_refusals(name, port, channel, routes):
    """A refusal is headers alone, and its status must survive the proxy every time."""
    unary = {
        owner: path
        for path, (owner, method) in routes.items()
        if kind(method) == "unary_unary" and route_status(name, owner, method) is None
    }

    def refusal(path):
        try:
            channel.unary_unary(path)(b"refuse", timeout=5)
        except grpc.RpcError as error:
            return error.code().name
        return "OK"

    with ThreadPoolExecutor(16) as pool:
        for path in unary.values():
            got = Counter(pool.map(refusal, [path] * REFUSALS))
            if got != {"UNAUTHENTICATED": REFUSALS}:
                raise AssertionError(f"{name} {port} {path}: {REFUSALS} refusals came as {dict(got)}")
    print(f"{name} {port}: {len(unary)} x {REFUSALS} refusals kept their status", flush=True)


class Silent(grpc.GenericRpcHandler):
    """Answers MessageStream at once, and again after HOLD without a word from the client."""

    def service(self, details):
        def hold(_request, context):
            yield b"open"
            done = threading.Event()
            context.add_callback(done.set)
            if not done.wait(HOLD):
                yield b"still open"

        return grpc.stream_stream_rpc_method_handler(hold) if details.method == STREAM else None


def held(channel):
    """None when the silent stream outlives HOLD, else what ended it."""
    quiet = threading.Event()

    def requests():
        yield b""
        quiet.wait()

    start = time.monotonic()
    replies = []
    try:
        for reply in channel.stream_stream(STREAM)(requests(), timeout=HOLD + 15):
            replies.append(reply)
            if len(replies) == 1 and time.monotonic() - start > 5:
                return "first reply was held back"
    except grpc.RpcError as error:
        return f"{error.code().name} after {time.monotonic() - start:.0f} s, {len(replies)} replies"
    finally:
        quiet.set()
    return None if replies == [b"open", b"still open"] else f"replies {replies}"


def check_silent(tmp):
    """Each ingress keeps a silent stream. The control, ops/Caddyfile without `read_body_idle`,
    must lose it: otherwise the run has not shown that the setting does anything."""
    server = grpc.server(ThreadPoolExecutor(8), handlers=[Silent()])
    targets = {owner: loopback() for owner in PROD} | {
        "gateway:3000": loopback(),
        "messaging:8083": loopback(),
        "messaging:50053": f"127.0.0.1:{server.add_insecure_port('127.0.0.1:0')}",
    }
    server.start()

    def run(case):
        name, body_idle = case
        directory = tmp / f"{name}-{body_idle}"
        directory.mkdir()
        with (
            profile(directory, name, targets, body_idle) as channels,
            ThreadPoolExecutor(2) as pool,
        ):
            return dict(zip(channels, pool.map(held, channels.values())))

    cases = [("Caddyfile", True), ("Caddyfile.relay", True), ("Caddyfile", False)]
    try:
        with ThreadPoolExecutor(3) as pool:
            results = list(zip(cases, pool.map(run, cases)))
    finally:
        server.stop(0)
    wrong = []
    for (name, body_idle), ports in results:
        for port, ended in ports.items():
            label = f"{name} {port}{'' if body_idle else ' without read_body_idle'}"
            print(f"{label}: {ended or f'silent for {HOLD} s, still open'}", flush=True)
            if (ended is None) != body_idle:
                wrong.append(label)
    if wrong:
        raise AssertionError(f"unexpected: {', '.join(wrong)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--handlers", action="store_true", help="start real services (see rpc_handlers.py)"
    )
    parser.add_argument(
        "--silent", action="store_true", help="hold a stream whose client says nothing"
    )
    args = parser.parse_args()
    if args.silent:
        with TemporaryDirectory() as directory:
            check_silent(Path(directory))
        return
    with TemporaryDirectory() as directory, ThreadPoolExecutor(4) as pool, ExitStack() as stack:
        tmp = Path(directory)
        routes = methods(tmp)
        # HTTP-only destinations must never receive an RPC.
        targets = {"gateway:3000": loopback(), "messaging:8083": loopback()}
        direct = {}
        clients = None
        if args.handlers:
            import rpc_handlers

            rpc_handlers.start(stack, tmp, ROOT, targets, PROD, loopback)
            clients = rpc_handlers.Clients(ROOT / "shared/proto")
        else:
            for owner in PROD:
                server = grpc.server(pool, handlers=[Responder(owner, routes)])
                targets[owner] = f"127.0.0.1:{server.add_insecure_port('127.0.0.1:0')}"
                server.start()
                stack.callback(server.stop, 0)
        local = {o: stack.enter_context(grpc.insecure_channel(targets[o], OPTIONS)) for o in PROD}
        for path, (owner, method) in routes.items():
            if clients:
                direct[path] = clients.expected(path)
                clients.check(local[owner], path, direct[path], "direct")
            else:
                direct[path] = call(local[owner], path, method)
        print(f"direct: {len(direct)} RPCs checked", flush=True)
        for name in ("Caddyfile", "Caddyfile.relay"):
            with profile(tmp, name, targets) as channels:
                for port, channel in channels.items():
                    check_routes(name, port, channel, routes, direct, clients)
                    if not clients:
                        check_refusals(name, port, channel, routes)


if __name__ == "__main__":
    main()
