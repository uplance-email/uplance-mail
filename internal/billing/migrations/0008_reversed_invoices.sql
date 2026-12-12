-- Invoices of our customers whose payment was refunded, credited or lost in
-- a dispute (refreward.go): recorded by the refund, credit note and dispute
-- webhooks whether or not the invoice earned paid referral rewards yet, so
-- an invoice.paid handled later (a retry after an outage) grants nothing
-- for it. Stripe keeps such an invoice "paid".
CREATE TABLE billing_reversed_invoices (
    invoice_id TEXT    PRIMARY KEY,               -- in_…
    reason     TEXT    NOT NULL,                  -- refund | credit_note | dispute_lost
    created_at INTEGER NOT NULL
);
