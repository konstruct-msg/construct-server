-- The key of an account, and the signatures that tie it to the account's devices.
--
-- One hybrid key (Ed25519 ‖ ML-DSA-65) is on every device of an account. It signs each device, each
-- device signs it back, and the recovery phrase signs it when a person has the words at hand. A
-- contact keeps the key and takes a new device it signed without a question; a device of the
-- account gives copies of messages only to the devices it signed. It takes the place of the
-- certificates of migration 074, which go when every supported app signs with the account key.
--
-- Written by DeviceService.PublishAccountKey (the first key, and signatures for the one there is)
-- and ReplaceAccountKey (the next one, by the phrase, with the devices that stay). Read by
-- KeyService.GetAccountKey. identity-service checks every signature before it writes: nobody has to
-- believe it for that, but a key with a signature that does not hold could be corrected only by the
-- words.
--
-- construct-docs decisions/the-account-key-is-made-passed-and-replaced.md.

CREATE TABLE account_keys (
    user_id        UUID    PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    generation     INTEGER NOT NULL CHECK (generation >= 1),
    public_key     BYTEA   NOT NULL CHECK (octet_length(public_key) = 1984),
    -- By users.recovery_public_key ‖ users.recovery_mldsa_public_key.
    root_signature BYTEA   CHECK (octet_length(root_signature) = 3373),
    -- A key after the first exists only because the phrase signed it.
    CHECK (generation = 1 OR root_signature IS NOT NULL)
);

COMMENT ON TABLE account_keys IS
    'The public key of an account now. Its secret half is on the account''s devices only.';

-- Both are over the key in account_keys: replacing it clears them for every device of the account.
ALTER TABLE devices
    ADD COLUMN signed_by_account BYTEA CHECK (octet_length(signed_by_account) = 3373),
    ADD COLUMN signs_account     BYTEA CHECK (octet_length(signs_account) = 3373);

COMMENT ON COLUMN devices.signed_by_account IS 'The account''s key over this device.';
COMMENT ON COLUMN devices.signs_account IS 'This device over the account''s key.';
