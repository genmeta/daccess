CREATE TABLE IF NOT EXISTS access_rule (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    grantee    TEXT NOT NULL CHECK (length(grantee) > 0),
    method     TEXT NOT NULL CHECK (length(method) > 0 AND method = upper(method)),
    api        TEXT NOT NULL CHECK (
        substr(api, 1, 1) = '/' AND (api = '/' OR substr(api, -1, 1) != '/')
    ),
    effect     TEXT NOT NULL CHECK (effect IN ('allow', 'review', 'deny')),
    created_at INTEGER NOT NULL CHECK (typeof(created_at) = 'integer'),
    updated_at INTEGER NOT NULL CHECK (typeof(updated_at) = 'integer'),
    UNIQUE (grantee, method, api)
);

CREATE INDEX IF NOT EXISTS idx_access_rule_api
    ON access_rule (api, method);

CREATE TRIGGER IF NOT EXISTS access_rule_anyone_exclusive_insert
BEFORE INSERT ON access_rule
WHEN (NEW.grantee = '*?' AND EXISTS (
        SELECT 1 FROM access_rule
        WHERE method = NEW.method AND api = NEW.api AND grantee IN ('**', '?')
    ))
 OR (NEW.grantee IN ('**', '?') AND EXISTS (
        SELECT 1 FROM access_rule
        WHERE method = NEW.method AND api = NEW.api AND grantee = '*?'
    ))
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;

CREATE TRIGGER IF NOT EXISTS access_rule_anyone_exclusive_update
BEFORE UPDATE OF grantee, method, api ON access_rule
WHEN (NEW.grantee = '*?' AND EXISTS (
        SELECT 1 FROM access_rule
        WHERE id != NEW.id AND method = NEW.method AND api = NEW.api
          AND grantee IN ('**', '?')
    ))
 OR (NEW.grantee IN ('**', '?') AND EXISTS (
        SELECT 1 FROM access_rule
        WHERE id != NEW.id AND method = NEW.method AND api = NEW.api
          AND grantee = '*?'
    ))
BEGIN
    SELECT RAISE(ABORT, 'anyone selector conflicts with named or anonymous selector');
END;

CREATE TABLE IF NOT EXISTS access_review (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id       TEXT NOT NULL CHECK (length(request_id) > 0),
    visitor          TEXT NOT NULL CHECK (length(visitor) > 0),
    visitor_sid      BLOB NOT NULL CHECK (length(visitor_sid) BETWEEN 1 AND 64),
    method           TEXT NOT NULL CHECK (length(method) > 0 AND method = upper(method)),
    api              TEXT NOT NULL CHECK (substr(api, 1, 1) = '/'),
    stage            TEXT NOT NULL CHECK (stage IN ('pending', 'allowed', 'denied', 'expired')),
    remember         INTEGER CHECK (remember IS NULL OR remember IN (0, 1)),
    reason           TEXT NOT NULL CHECK (length(reason) > 0),
    decided_at       INTEGER CHECK (decided_at IS NULL OR typeof(decided_at) = 'integer'),
    grant_expires_at INTEGER CHECK (grant_expires_at IS NULL OR typeof(grant_expires_at) = 'integer'),
    consumed_at      INTEGER CHECK (consumed_at IS NULL OR typeof(consumed_at) = 'integer'),
    invalidated_at   INTEGER CHECK (invalidated_at IS NULL OR typeof(invalidated_at) = 'integer'),
    expired_after    INTEGER NOT NULL CHECK (typeof(expired_after) = 'integer'),
    created_at       INTEGER NOT NULL CHECK (typeof(created_at) = 'integer'),
    updated_at       INTEGER NOT NULL CHECK (typeof(updated_at) = 'integer'),
    CHECK (expired_after > created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_access_review_pending
    ON access_review (visitor, visitor_sid, method, api)
    WHERE stage = 'pending';

CREATE INDEX IF NOT EXISTS idx_access_review_stage
    ON access_review (stage, expired_after);
