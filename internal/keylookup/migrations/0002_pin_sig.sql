-- The user's own signature over a contact key pin (docs/E2EE.md, "Contact
-- key pins"): a detached OpenPGP signature, made in the browser with the
-- account key, over "uplance-pin/v1", the address and the fingerprint. The
-- server stores it as given and cannot make one; the browser trusts a pin
-- only when it verifies that signature itself. Empty: not confirmed (pins
-- from before, or a row the server made up).
ALTER TABLE contact_keys ADD COLUMN pin_sig TEXT NOT NULL DEFAULT '';
