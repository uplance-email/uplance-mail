-- No IP addresses on disk: the delivery log stops recording the connecting
-- or submitting client's address, the activity log the signing-in client's.
-- The aggregation key of login rows contained the address too; old rows
-- simply stop aggregating. HELO names that are address literals and the
-- address in old DNSBL refusals are blanked as well. The store vacuums the
-- database once afterwards (secure_delete), see internal/store/privacy.go.

DROP INDEX logs_delivery_ip;
ALTER TABLE logs_delivery DROP COLUMN remote_ip;
ALTER TABLE logs_activity DROP COLUMN ip;
UPDATE logs_activity SET agg_key = NULL WHERE agg_key IS NOT NULL;

UPDATE logs_delivery SET helo = '[address literal]'
 WHERE helo GLOB '[[]*' OR helo GLOB '*:*' OR (helo <> '' AND helo NOT GLOB '*[^0-9.]*');

UPDATE logs_delivery SET reason = substr(reason, 1, instr(reason, '[') - 1) || substr(reason, instr(reason, ']') + 2)
 WHERE reason LIKE '%client host [%] blocked%';
