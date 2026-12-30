-- Frozen daccess 0.3.0 baseline. New databases apply v2_permission_reviews.sql immediately.
CREATE TABLE IF NOT EXISTS access_rule (
    id         INTEGER PRIMARY KEY,
    grantee    TEXT NOT NULL CHECK (length(grantee) > 0),
    method     TEXT NOT NULL CHECK (length(method) > 0 AND method = upper(method)),
    api        TEXT NOT NULL CHECK (
        substr(api, 1, 1) = '/' AND (api = '/' OR substr(api, -1, 1) != '/')
    ),
    effect     TEXT NOT NULL CHECK (effect IN ('allow', 'review', 'deny')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (grantee, method, api)
);

CREATE INDEX IF NOT EXISTS idx_access_rule_api
    ON access_rule (api, method);

CREATE TRIGGER IF NOT EXISTS trg_access_rule_no_all_with_named_insert
BEFORE INSERT ON access_rule
WHEN NEW.grantee = '*?' AND EXISTS (
    SELECT 1 FROM access_rule
    WHERE method = NEW.method AND api = NEW.api AND grantee IN ('**', '?')
)
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;

CREATE TRIGGER IF NOT EXISTS trg_access_rule_no_all_with_named_update
BEFORE UPDATE OF grantee, method, api ON access_rule
WHEN NEW.grantee = '*?' AND EXISTS (
    SELECT 1 FROM access_rule
    WHERE id != OLD.id AND method = NEW.method AND api = NEW.api AND grantee IN ('**', '?')
)
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;

CREATE TRIGGER IF NOT EXISTS trg_access_rule_no_named_with_all_insert
BEFORE INSERT ON access_rule
WHEN NEW.grantee IN ('**', '?') AND EXISTS (
    SELECT 1 FROM access_rule WHERE method = NEW.method AND api = NEW.api AND grantee = '*?'
)
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;

CREATE TRIGGER IF NOT EXISTS trg_access_rule_no_named_with_all_update
BEFORE UPDATE OF grantee, method, api ON access_rule
WHEN NEW.grantee IN ('**', '?') AND EXISTS (
    SELECT 1 FROM access_rule
    WHERE id != OLD.id AND method = NEW.method AND api = NEW.api AND grantee = '*?'
)
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;

CREATE TABLE IF NOT EXISTS access_review (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    visitor          TEXT NOT NULL CHECK (length(visitor) > 0),
    visitor_sid      TEXT NOT NULL CHECK (length(visitor_sid) = 64 AND visitor_sid NOT GLOB '*[^0-9a-f]*')
                          CHECK (typeof(visitor_sid) = 'text' AND instr(visitor_sid, char(0)) = 0),
    method           TEXT NOT NULL CHECK (length(method) > 0 AND method = upper(method)),
    api              TEXT NOT NULL CHECK (
        substr(api, 1, 1) = '/' AND (api = '/' OR substr(api, -1, 1) != '/')
    ),
    stage            TEXT NOT NULL CHECK (stage IN ('pending', 'allowed', 'denied', 'expired')),
    remember         INTEGER CHECK (remember IS NULL OR remember IN (0, 1)),
    decided_at       INTEGER,
    grant_expires_at INTEGER,
    consumed_at      INTEGER,
    invalidated_at   INTEGER,
    reason           TEXT NOT NULL CHECK (length(reason) > 0),
    expired_after    INTEGER NOT NULL,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_access_review_pending
    ON access_review (visitor, visitor_sid, method, api)
    WHERE stage = 'pending';

CREATE INDEX IF NOT EXISTS idx_access_review_stage
    ON access_review (stage, expired_after);

CREATE INDEX IF NOT EXISTS idx_access_review_active_grant
    ON access_review (visitor, visitor_sid, method, api)
    WHERE stage = 'allowed' AND remember = 0 AND consumed_at IS NULL AND invalidated_at IS NULL;
