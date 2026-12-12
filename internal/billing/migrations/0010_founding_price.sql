-- Founding slots (founding.go) remember the founding price their
-- subscription runs on: a founding subscription is known by its slot, not by
-- that price still being the active one with the founding lookup key, so
-- re-running setup-catalog with a new amount or archiving a founding price
-- does not end existing founding subscriptions (terms section 12,
-- paragraph 11: the price lasts as long as the subscription runs on
-- Business).
ALTER TABLE billing_founding_slots ADD COLUMN price_id TEXT NOT NULL DEFAULT '';
