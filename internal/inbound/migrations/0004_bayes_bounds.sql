-- Bounds against poisoning and growth of the learning filter.
-- global: whether the training also counted toward the global model (each
-- user's share of it is capped per day), so a reversal unlearns from the
-- global model only what it added there. Earlier trainings all did.
ALTER TABLE inbound_bayes_trained ADD COLUMN global INTEGER NOT NULL DEFAULT 1;

-- tokens: rows the model holds in inbound_bayes_tokens; at the cap only
-- known tokens are updated.
ALTER TABLE inbound_bayes_models ADD COLUMN tokens INTEGER NOT NULL DEFAULT 0;
UPDATE inbound_bayes_models SET tokens = (
    SELECT count(*) FROM inbound_bayes_tokens t WHERE t.user_id = inbound_bayes_models.user_id);
