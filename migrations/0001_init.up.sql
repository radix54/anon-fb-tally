-- Schema submissions is created by the anon-fb init script and owned by
-- tally_svc, so submission-service holds only the grants below. No column
-- here holds a time, and ids are random UUIDv4 (never v7), so arrival order
-- is not stored (SR9).

-- tally-worker inserts the wrapped k_eph when it opens a round and deletes it
-- at close (D11). submission-service only reads it.
CREATE TABLE submissions.round_keys (
    rid            uuid  PRIMARY KEY,
    nonce          bytea NOT NULL,
    k_eph_wrapped  bytea NOT NULL
);

-- The foreign key settles a submission that races the close: its check
-- holds a lock on the round's key row until the insert commits, the close
-- takes that row FOR UPDATE, and once the row is deleted every insert fails.
CREATE TABLE submissions.staging (
    rid           uuid  NOT NULL REFERENCES submissions.round_keys (rid),
    rec_id        uuid  PRIMARY KEY,
    stage_digest  bytea NOT NULL UNIQUE, -- HMAC-SHA3-256 under k_eph
    nonce         bytea NOT NULL,
    blob          bytea NOT NULL
);
CREATE INDEX staging_rid ON submissions.staging (rid);

-- Written in shuffled order, so a row's place in the table carries no time.
CREATE TABLE submissions.published_feedback (
    rid      uuid    NOT NULL,
    pos      integer NOT NULL,
    c        bytea   NOT NULL,
    sigma    bytea   NOT NULL,
    receipt  bytea   NOT NULL,
    PRIMARY KEY (rid, pos)
);

GRANT SELECT ON submissions.round_keys TO submit_svc;
GRANT INSERT ON submissions.staging TO submit_svc;
GRANT SELECT ON submissions.staging, submissions.published_feedback TO viewer; -- anyone may read them (FR7, D14)
GRANT SELECT ON submissions.published_feedback TO round_svc;
