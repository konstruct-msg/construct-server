//! What a banned account may still ask for.
//!
//! It goes on receiving and looking after itself: its devices, its keys, its data, its way out.
//! What reaches another person is refused. Matrix draws the same line for a suspended account
//! (MSC3823). A sealed send names no account and is not refused anywhere: the client closes it.
//! Why: construct-docs `decisions/a-ban-closes-every-door-that-knows-the-account.md`.
//!
//! An RPC missing from the list is refused, and a test here asks of every new one which it is.
//! Messaging mounts its services without this check: Sentinel answers for its sends.

/// Open to a banned account, as `Service/Method`.
const OPEN: &[&str] = &[
    // Its session, its devices, its recovery.
    "AuthService/ApproveJoinRequest",
    "AuthService/AuthenticateDevice",
    "AuthService/GetPowChallenge",
    "AuthService/GetRecoveryBundle",
    "AuthService/GetRecoveryStatus",
    "AuthService/Logout",
    "AuthService/RecoverAccount",
    "AuthService/RefreshToken",
    "AuthService/RegisterDevice",
    "AuthService/SetRecoveryKey",
    "AuthService/StoreRecoveryBundle",
    "AuthService/VerifyToken",
    "DeviceLinkService/CheckJoinRequestStatus",
    "DeviceLinkService/ConfirmDeviceLink",
    "DeviceLinkService/SubmitJoinRequest",
    "DeviceService/GetDeviceInfo",
    "DeviceService/GetDeviceLinkResult",
    "DeviceService/InitiateDeviceLink",
    "DeviceService/ListDevices",
    "DeviceService/PublishAccountKey",
    "DeviceService/PublishDeviceCertificate",
    "DeviceService/ReplaceAccountKey",
    "DeviceService/RevokeDevice",
    "DeviceService/SetDeviceMetadata",
    "DeviceService/UnregisterPushToken",
    "DeviceService/UpdatePushToken",
    "DeviceService/VerifyDevice",
    "ServerTrustService/GetServerTrust",
    // Its account: whom it blocks, who may find it, its data, its end.
    "UserService/BlockUser",
    "UserService/CheckUsernameAvailability",
    "UserService/DeleteAccount",
    "UserService/ExportUserData",
    "UserService/GetBlockedUsers",
    "UserService/GetContactRequests",
    "UserService/GetUserCapabilities",
    "UserService/GetUserProfile",
    "UserService/SetDiscoverable",
    "UserService/SetGroupInvitePolicy",
    "UserService/UnblockUser",
    "InviteService/RevokeInvite",
    // Keys others write to it with, and the check of a contact it has.
    "KeyService/GetAccountKey",
    "KeyService/GetIdentityKey",
    "KeyService/GetPreKeyCount",
    "KeyService/GetSignedPreKeyAge",
    "KeyService/RotateSignedPreKey",
    "KeyService/UploadPreKeys",
    "KeyService/VerifySafetyNumber",
    // Groups and channels: reading and leaving. `MessageStream` carries sends as well, so a group
    // is read with `FetchGroupMessages`.
    "MLSService/DeclineGroupInvite",
    "MLSService/FetchCommits",
    "MLSService/FetchGroupMessages",
    "MLSService/GetGroupState",
    "MLSService/GetKeyPackageCount",
    "MLSService/GetPendingInvites",
    "MLSService/LeaveGroup",
    "MLSService/ListTopics",
    "MLSService/PublishKeyPackage",
    "MLSService/RevokeInviteLink",
    "ChannelService/DeleteChannel",
    "ChannelService/DeletePost",
    "ChannelService/GetChannel",
    "ChannelService/GetCommentGroup",
    "ChannelService/GetPost",
    "ChannelService/GetSubscriberCount",
    "ChannelService/ListAdmins",
    "ChannelService/ListPosts",
    "ChannelService/ListSubscriptions",
    "ChannelService/RevokeInviteLink",
    "ChannelService/UnsubscribeChannel",
    // Files sent to it, and its own to take back.
    "MediaService/DeleteMedia",
    "MediaService/DownloadMedia",
    "MediaService/GetMediaMetadata",
    "StickerService/GetStickerBlob",
    "StickerService/GetStickerPackBlobs",
    "StickerService/GetStickerPackManifest",
    "StickerService/ListStickerPacks",
    // The way to the server at all, where the network blocks it.
    "VeilService/IssueBootstrapVoucher",
    "VeilService/IssueVeilCapability",
];

/// Whether a banned account may call `path`, the request's `/package.Service/Method`.
pub(crate) fn is_open(path: &str) -> bool {
    path.trim_start_matches('/')
        .rsplit_once('.')
        .is_some_and(|(_, method)| OPEN.contains(&method))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Refused: each of these reaches another person, or is what reaching one takes.
    const CLOSED: &[&str] = &[
        "AuthService/GetSenderCertificate",
        "AuthService/IssueTokens",
        "UserService/FindUser",
        "UserService/RespondToContactRequest",
        "UserService/SendContactRequest",
        "UserService/UpdateProfilePicture",
        "UserService/UpdateUserProfile",
        "InviteService/AcceptInvite",
        "KeyService/GetPreKeyBundle",
        "KeyService/GetPreKeyBundles",
        "MLSService/AcceptGroupInvite",
        "MLSService/ArchiveTopic",
        "MLSService/ConsumeKeyPackage",
        "MLSService/CreateGroup",
        "MLSService/CreateInviteLink",
        "MLSService/CreateTopic",
        "MLSService/DelegateAdmin",
        "MLSService/DissolveGroup",
        "MLSService/InviteToGroup",
        "MLSService/MessageStream",
        "MLSService/RemoveMember",
        "MLSService/ResolveInviteLink",
        "MLSService/SendGroupMessage",
        "MLSService/SubmitCommit",
        "MLSService/TransferOwnership",
        "ChannelService/AddAdmin",
        "ChannelService/CreateChannel",
        "ChannelService/CreateInviteLink",
        "ChannelService/PublishPost",
        "ChannelService/RemoveAdmin",
        "ChannelService/ResolveInviteLink",
        "ChannelService/SetChannelVisibility",
        "ChannelService/SubscribeChannel",
        "ChannelService/UpdateChannel",
        "MediaService/GenerateUploadToken",
        "MediaService/UploadMedia",
        "SignalingService/GetTurnCredentials",
        "SignalingService/InitiateCall",
        "SignalingService/Signal",
    ];

    /// Mounted by messaging, which does not build on the guarded server.
    const NOT_GUARDED: [&str; 3] = ["MessagingService", "NotificationService", "SentinelService"];

    /// Every RPC of the guarded services, as `(path, Service/Method)`.
    fn guarded_rpcs() -> Vec<(String, String)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("proto/services");
        let mut rpcs = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let source = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            let (mut package, mut service) = ("", "");
            for line in source.lines() {
                let mut words = line.split_whitespace();
                match (words.next(), words.next()) {
                    (Some("package"), Some(name)) => package = name.trim_end_matches(';'),
                    (Some("service"), Some(name)) => service = name.trim_end_matches('{'),
                    (Some("rpc"), Some(name)) if !NOT_GUARDED.contains(&service) => {
                        let method = format!("{service}/{}", name.split('(').next().unwrap());
                        rpcs.push((format!("/{package}.{method}"), method));
                    }
                    _ => {}
                }
            }
        }
        rpcs
    }

    /// A new RPC has to choose. Mutations: drop a line of either list, or move one across.
    #[test]
    fn every_rpc_is_either_open_or_closed_to_a_banned_account() {
        let rpcs = guarded_rpcs();
        assert!(rpcs.len() > 90, "the protos were not read: {}", rpcs.len());
        for (path, method) in &rpcs {
            let (open, closed) = (is_open(path), CLOSED.contains(&method.as_str()));
            assert!(open || closed, "{method}: may a banned account call it?");
            assert!(!(open && closed), "{method} is on both lists");
        }

        let known: BTreeSet<&str> = rpcs.iter().map(|(_, method)| method.as_str()).collect();
        let listed = OPEN.iter().chain(CLOSED);
        let gone: Vec<_> = listed.filter(|method| !known.contains(*method)).collect();
        assert!(gone.is_empty(), "listed and not in the protos: {gone:?}");
    }

    #[test]
    fn a_path_that_names_no_listed_method_is_closed() {
        for path in [
            "",
            "/",
            "/shared.proto.services.v1.UserService/Unheard",
            "/shared.proto.services.v1.OtherService/DeleteAccount",
            "UserService",
        ] {
            assert!(!is_open(path), "{path:?}");
        }
    }
}
