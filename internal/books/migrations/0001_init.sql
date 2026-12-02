-- Operator bookkeeping from the Stripe account (internal/books,
-- docs/BOOKS.md). Only Stripe's ids, amounts, dates, product names and the
-- invoice numbers: no customer name, e-mail address, address or charge
-- description is ever kept here.

-- One row per month the monthly job finished (report built, mail queued).
-- month: YYYY-MM in Europe/Berlin time. summary: the month's figures (JSON).
CREATE TABLE books_runs (
    month      TEXT    PRIMARY KEY,
    created_at INTEGER NOT NULL,
    summary    TEXT    NOT NULL DEFAULT '{}'
);

-- The month's journal (the Buchungsjournal CSV, gzip) and figures, kept for
-- ten years (Aufzeichnungen, § 147 AO) and pruned after that.
CREATE TABLE books_reports (
    month      TEXT    PRIMARY KEY,
    journal    BLOB    NOT NULL,
    summary    TEXT    NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

-- Kleinunternehmer thresholds already reported, once per threshold and year
-- (e.g. 2026 / "100k_80").
CREATE TABLE books_alerts (
    year       INTEGER NOT NULL,
    threshold  TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (year, threshold)
);
