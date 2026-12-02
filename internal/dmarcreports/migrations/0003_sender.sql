-- The authenticated sender of a report mail (DMARC and TLS reports) (the organizational domain of
-- its From when it passed DMARC at our MX; '' when the mail carried no
-- verdict of ours: placed into the mailbox by its owner, or stored before
-- this column). Stored report ids of a sender are prefixed "<sender>:",
-- which scopes the (org_name, report_id) dedupe key: a sender cannot
-- pre-empt another organization's report by sending its id first.
ALTER TABLE dmarcreports_reports ADD COLUMN sender TEXT NOT NULL DEFAULT '';
ALTER TABLE dmarcreports_tls_reports ADD COLUMN sender TEXT NOT NULL DEFAULT '';
