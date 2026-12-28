-- Additive extension shared by standalone and embedded identities. Preserve
-- historical deadlines and never turn malformed legacy grants into new rights.
UPDATE access_review SET invalidated_at=updated_at
 WHERE stage='allowed' AND remember=0 AND grant_expires_at IS NULL
   AND consumed_at IS NULL AND invalidated_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE name='access_review_permission');

CREATE TABLE IF NOT EXISTS access_review_permission (
    review_id INTEGER PRIMARY KEY REFERENCES access_review(id) ON DELETE CASCADE,
    definition TEXT NOT NULL
);

-- A remembered set is expanded to independent operations. Neither the group
-- name nor a parent URL is a credential. The host resolves the exact template.
CREATE TABLE IF NOT EXISTS access_operation_rule (
    grantee TEXT NOT NULL,
    visitor_sid TEXT NOT NULL,
    package TEXT NOT NULL,
    method TEXT NOT NULL,
    api TEXT NOT NULL,
    effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(grantee,method,api)
);
