-- Paid referral rewards wait for a confirmed referral (refreward.go): when
-- an invited account pays its first invoice while its referral is still
-- pending (referral_referrals), the decision waits here until the referral
-- program qualifies it (then the rewards are decided as on invoice.paid) or
-- refuses it (then nothing is given). Rewards of a referral the program
-- refuses or revokes later are taken back like after a refund.
CREATE TABLE billing_referral_deferred (
    referral_id INTEGER PRIMARY KEY,               -- referral_referrals.id
    invoice_id  TEXT    NOT NULL,                  -- in_… of the first paid invoice
    created_at  INTEGER NOT NULL
);
