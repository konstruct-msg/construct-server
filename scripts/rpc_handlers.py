"""Real gRPC mode for test-rpc-routes.py --handlers.

Run after cargo build --bins with grpcio-tools installed. Supply RPC_TEST_DATABASE_URL
and RPC_TEST_REDIS_URL for disposable local stores. Identity runs migrations on boot.
Use an isolated runner, as some binaries listen on all interfaces.
"""

import base64
import os
import secrets
import subprocess
import sys
from urllib.parse import urlparse

import grpc
from google.protobuf.message_factory import GetMessageClass

# No credentials, default protobuf request, except for an explicit stream heartbeat.
# Validation can precede authentication. These are first responses, not access policies.
CASES = {
    "OK": """Auth/GetPowChallenge Auth/VerifyToken Messaging/MessageStream
             ServerTrust/GetServerTrust Sticker/ListStickerPacks""",
    "INVALID_ARGUMENT": """
        Auth/RegisterDevice Auth/AuthenticateDevice Auth/Logout Auth/RecoverAccount
        Auth/GetRecoveryBundle DeviceLink/ConfirmDeviceLink DeviceLink/SubmitJoinRequest
        DeviceLink/CheckJoinRequestStatus Channel/GetChannel Channel/GetSubscriberCount
        Channel/ListAdmins Key/GetPreKeyBundle Key/GetPreKeyBundles Key/GetIdentityKey
        Key/GetAccountKey Key/VerifySafetyNumber Media/UploadMedia Media/DownloadMedia Media/GetMediaMetadata
        Messaging/SendMessage Messaging/SendSealedMessage MLS/ResolveInviteLink MLS/GetKeyPackageCount
        Notification/SendBlindNotification Notification/SendVoipIncomingCall
        Notification/SendKeyRotationWake Sticker/GetStickerPackManifest Sticker/GetStickerPackBlobs
        Sticker/GetStickerBlob User/CheckUsernameAvailability""",
    "UNIMPLEMENTED": """Device/VerifyDevice Media/DeleteMedia Messaging/AddReaction
                        Messaging/RemoveReaction User/UpdateProfilePicture""",
    "NOT_FOUND": "Channel/ResolveInviteLink",
    "PERMISSION_DENIED": """Sentinel/GetProtectionStats Sentinel/AdminBanDevice
                            Sentinel/AdminUnbanDevice Sentinel/AdminClearFlag
                            Sentinel/AdminListReportedDevices""",
}
STATUS = {name: code for code, names in CASES.items() for name in names.split()}


def key(path):
    return path.rsplit(".", 1)[1].replace("Service/", "/")


class Clients:
    def __init__(self, directory):
        self.methods = {}
        sys.path.insert(0, str(directory))
        for file in sorted((directory / "services").glob("*.proto")):
            proto, stubs = grpc.protos_and_services(f"services/{file.name}")
            for service in proto.DESCRIPTOR.services_by_name.values():
                for method in service.methods:
                    self.methods[f"/{service.full_name}/{method.name}"] = (
                        getattr(stubs, service.name + "Stub"),
                        method,
                    )
        names = {key(path) for path in self.methods}
        if STATUS.keys() - names:
            raise ValueError(f"Stale RPC cases: {STATUS.keys() - names}")

    @staticmethod
    def expected(path):
        return STATUS.get(key(path), "UNAUTHENTICATED")

    def check(self, channel, path, wanted, where):
        stub, descriptor = self.methods[path]
        request = GetMessageClass(descriptor.input_type)()
        if descriptor.name == "MessageStream":
            request.heartbeat.timestamp = 123
        rpc = getattr(stub(channel), descriptor.name)
        try:
            result = rpc(iter([request]) if descriptor.client_streaming else request, timeout=5)
            if descriptor.server_streaming:
                result = list(result)
            actual = "OK"
            if descriptor.name == "MessageStream" and not any(
                frame.heartbeat_ack.timestamp == 123 for frame in result
            ):
                actual = "missing heartbeat echo"
            if descriptor.name == "VerifyToken" and result.valid:
                actual = "empty token accepted"
            if descriptor.name == "GetPowChallenge" and not result.challenge:
                actual = "empty challenge"
        except grpc.RpcError as error:
            actual = error.code().name
            if actual == "UNIMPLEMENTED" and "404" in error.details():
                actual = "HTTP 404"
            elif actual == "UNIMPLEMENTED" and not error.details():
                actual = "unregistered RPC"
        if actual != wanted:
            raise AssertionError(f"{where} {path}: expected {wanted}, got {actual}")


def start(stack, tmp, root, targets, owners, loopback):
    private = subprocess.check_output(["openssl", "genpkey", "-algorithm", "ed25519"])
    public = subprocess.check_output(["openssl", "pkey", "-pubout"], input=private)
    env = dict(
        PATH=os.environ["PATH"],
        HOME=str(tmp),
        INSTANCE_DOMAIN="smoke.test",
        RUST_LOG="error",
        LOG_HASH_SALT=secrets.token_hex(32),
        BUNDLE_SIGNING_KEY=base64.b64encode(os.urandom(32)).decode(),
        TOKEN_ISSUER_KEY=secrets.token_hex(32),
        ADMIN_TOKEN=secrets.token_hex(32),
        MEDIA_UPLOAD_TOKEN_SECRET=secrets.token_hex(32),
        MEDIA_STORAGE_DIR=str(tmp / "media"),
        APNS_DEVICE_TOKEN_ENCRYPTION_KEY=secrets.token_hex(32),
        VEIL_ISSUER_SEED=secrets.token_hex(32),
        PASETO_PUBLIC_KEY=public.decode(),
    )
    for key in ["DATABASE_URL", "REDIS_URL"]:
        env[key] = os.environ["RPC_TEST_" + key]
        if urlparse(env[key]).hostname != "127.0.0.1":
            raise ValueError(f"Expected a disposable loopback {key}")
    for owner in owners:
        name = owner.split(":")[0]
        address = targets[owner] = loopback()
        opts = dict(env, PORT="0", METRICS_PORT="0", SERVICE_NAME=name)
        opts[name.upper() + "_GRPC_BIND_ADDRESS"] = address
        if name == "identity":
            opts["PASETO_PRIVATE_KEY"] = private.decode()
        if name == "key":
            opts.update(KEY_SERVICE_GRPC_ADDR=address, KEY_SERVICE_HTTP_ADDR="127.0.0.1:0")
        if name == "media":
            opts["MEDIA_BIND_ADDRESS"] = "127.0.0.1:0"
        if name in ("group", "signaling"):
            opts["PORT"] = address.split(":")[1]
        binary = root / "target/debug" / (name + "-service")
        proc = stack.enter_context(subprocess.Popen([binary], cwd=tmp, env=opts))
        stack.callback(proc.terminate)
        with grpc.insecure_channel(address, (("grpc.enable_http_proxy", 0),)) as channel:
            try:
                grpc.channel_ready_future(channel).result(timeout=15)
            except grpc.FutureTimeoutError:
                raise RuntimeError(f"{name} did not start (exit {proc.poll()})") from None
