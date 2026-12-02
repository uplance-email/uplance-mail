-- The Stripe mode (live | test) of the key that made a row. Only live rows
-- count for the books: a row of another mode is never read back as the
-- month's report (internal/books, docs/BOOKS.md). Rows from before this
-- migration were made with the live key.
ALTER TABLE books_runs ADD COLUMN mode TEXT NOT NULL DEFAULT 'live';
ALTER TABLE books_reports ADD COLUMN mode TEXT NOT NULL DEFAULT 'live';
ALTER TABLE books_alerts ADD COLUMN mode TEXT NOT NULL DEFAULT 'live';
