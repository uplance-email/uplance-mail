-- Where team replies go when it is not the requester's own address: the
-- Reply-To of the requester's mail, kept only when that mail's From was
-- verified (DMARC pass). '' = reply to requester_email.
ALTER TABLE support_tickets ADD COLUMN reply_to TEXT NOT NULL DEFAULT '';
