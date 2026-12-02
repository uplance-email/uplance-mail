-- Applicant addresses are kept as typed (trimmed); one application per
-- address and posting is still enforced, now ignoring case (NOCASE: ASCII,
-- like the domain part). Existing rows were stored lower case and fit.

DROP INDEX job_applications_email;
CREATE UNIQUE INDEX job_applications_email ON job_applications (posting_id, email COLLATE NOCASE);
