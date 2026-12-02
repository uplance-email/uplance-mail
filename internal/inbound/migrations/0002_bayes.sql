-- Learning spam filter (Naive Bayes, Robinson/Fisher). user_id 0 is the
-- global model trained from every user's feedback; other ids are per-user
-- models (no foreign key so the global row fits; orphans are pruned).

-- Token counts: token = 64-bit FNV-1a hash of the normalised token text.
-- seen = unix day of the last training that touched the row (pruning).
CREATE TABLE inbound_bayes_tokens (
    user_id INTEGER NOT NULL,
    token   INTEGER NOT NULL,
    spam    INTEGER NOT NULL DEFAULT 0,
    ham     INTEGER NOT NULL DEFAULT 0,
    seen    INTEGER NOT NULL,
    PRIMARY KEY (user_id, token)
) WITHOUT ROWID;

-- Messages trained per model.
CREATE TABLE inbound_bayes_models (
    user_id    INTEGER PRIMARY KEY,
    spam       INTEGER NOT NULL DEFAULT 0,
    ham        INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

-- What each user's message (by blob: ids change on move, blobs do not) was
-- trained as, so repeated signals are ignored and a reversal unlearns.
-- class 1 = spam, 0 = ham; source = webmail / move / copy / bootstrap.
CREATE TABLE inbound_bayes_trained (
    user_id    INTEGER NOT NULL,
    blob_id    INTEGER NOT NULL,
    class      INTEGER NOT NULL,
    source     TEXT    NOT NULL,
    trained_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, blob_id)
) WITHOUT ROWID;
CREATE INDEX inbound_bayes_trained_at ON inbound_bayes_trained (trained_at);
