-- Migration 082: a device joins a group by the commit that adds it (vault 463,
-- decisions/a-group-invite-travels-in-the-chat.md).
--
-- The invite and the answer travel in the 1:1 chat; SubmitCommit writes commit, member and Welcome
-- together. No client ever called the RPCs behind the objects dropped here.

-- One Welcome covers every device a commit adds, so it lives, and expires, with the commit.
ALTER TABLE group_commits ADD COLUMN mls_welcome BYTEA;

-- The epoch a device entered at: which commit's Welcome is its own, and the first it may read.
-- 0 for the creator.
ALTER TABLE group_members ADD COLUMN joined_epoch BIGINT NOT NULL DEFAULT 0;

-- An invite is good for one Add. Random ids chosen by the inviter; nothing says whose they were.
-- Kept as long as the group: forgetting one would let a consent be used again.
CREATE TABLE group_used_invites (
    group_id  UUID NOT NULL REFERENCES mls_groups(group_id) ON DELETE CASCADE,
    invite_id UUID NOT NULL,
    PRIMARY KEY (group_id, invite_id)
);

-- The cleanup functions, without the two dropped tables. Everything a group owns has
-- ON DELETE CASCADE, so deleting the group is enough.
CREATE OR REPLACE FUNCTION cleanup_dissolved_groups()
RETURNS INTEGER AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM mls_groups
    WHERE dissolved_at < NOW() - INTERVAL '24 hours';

    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION cleanup_mls_expired()
RETURNS TABLE (
    operation TEXT,
    deleted_count INTEGER
) AS $$
BEGIN
    RETURN QUERY SELECT 'group_messages'::TEXT, cleanup_expired_group_messages();
    RETURN QUERY SELECT 'group_commits'::TEXT, cleanup_expired_group_commits();
    RETURN QUERY SELECT 'key_packages'::TEXT, cleanup_expired_key_packages();
    RETURN QUERY SELECT 'dissolved_groups'::TEXT, cleanup_dissolved_groups();
END;
$$ LANGUAGE plpgsql;

DROP FUNCTION cleanup_expired_group_invites();
DROP TABLE group_invites;
DROP TABLE group_invite_links;
ALTER TABLE users DROP COLUMN allow_group_invite;
