-- Billing and origin data of queued messages.
--   bill_to       user charged for the recipients and queued bytes (0 = nobody)
--   origin_*      inbound SPF/DMARC verdict of a forwarded/answered message
--   origin_sender envelope sender of the forwarded message before SRS rewriting
ALTER TABLE outbound_messages ADD COLUMN bill_to INTEGER NOT NULL DEFAULT 0;
ALTER TABLE outbound_messages ADD COLUMN origin_spf TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_messages ADD COLUMN origin_dmarc TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_messages ADD COLUMN origin_sender TEXT NOT NULL DEFAULT '';
CREATE INDEX outbound_messages_bill_queued ON outbound_messages (bill_to) WHERE blob_id IS NOT NULL;
