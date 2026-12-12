-- Paid referral rewards (refreward.go): a reversal takes back only the part
-- of a credit that is still unused on the Stripe customer balance (terms
-- section 12, paragraph 13), never what Stripe already set off against an
-- invoice. reversed_amount is the amount decided for reversal_txn, in cents
-- (written before the Stripe call, so a retry posts the same amount with
-- the same idempotency key); -1 = not decided yet.
ALTER TABLE billing_referral_rewards ADD COLUMN reversed_amount INTEGER NOT NULL DEFAULT -1;
