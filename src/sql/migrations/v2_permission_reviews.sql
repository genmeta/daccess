-- Only the published v1 layout is upgraded. Preserve row IDs, history
-- and sqlite_sequence. The old embedded reader orders every rule by id;
-- make it fail before it could interpret an operation as an inherited path.
ALTER TABLE access_rule RENAME COLUMN id TO rule_id;
ALTER TABLE access_rule ADD COLUMN package TEXT;
ALTER TABLE access_rule ADD COLUMN visitor_sid TEXT CHECK (
    (package IS NULL AND visitor_sid IS NULL)
    OR (typeof(package)='text' AND length(trim(package))>0
        AND typeof(visitor_sid)='text' AND length(visitor_sid)=64
        AND visitor_sid NOT GLOB '*[^0-9a-f]*' AND instr(visitor_sid,char(0))=0
        AND grantee NOT IN ('**','?','*?') AND instr(grantee,'@')=0
        AND method <> '*' AND effect IN ('allow','deny'))
);
ALTER TABLE access_rule ADD COLUMN scope TEXT GENERATED ALWAYS AS
    (CASE WHEN package IS NULL THEN 'path' ELSE 'operation' END) VIRTUAL;

-- Only path rules can be edited. Operation grants are revoked and
-- re-approved instead of changing owner, package, route or effect in place.
CREATE TRIGGER trg_access_rule_binding
BEFORE UPDATE ON access_rule
WHEN NEW.package IS NOT OLD.package OR NEW.visitor_sid IS NOT OLD.visitor_sid
  OR (OLD.package IS NOT NULL AND
      (NEW.rule_id,NEW.grantee,NEW.method,NEW.api,NEW.effect) IS NOT
      (OLD.rule_id,OLD.grantee,OLD.method,OLD.api,OLD.effect))
  OR EXISTS (
      SELECT 1 FROM access_rule WHERE rule_id<>OLD.rule_id AND package IS NOT NULL
        AND (rule_id=NEW.rule_id OR (grantee,method,api)=(NEW.grantee,NEW.method,NEW.api))
  )
BEGIN
    SELECT RAISE(ABORT, 'revoke the operation before changing its binding');
END;

-- SQLite REPLACE deletes the conflicting row rather than updating it.
-- Guard both the natural key and the internal ID before that can happen.
CREATE TRIGGER trg_access_rule_no_replace
BEFORE INSERT ON access_rule
WHEN EXISTS (
    SELECT 1 FROM access_rule
    WHERE (rule_id=NEW.rule_id OR (grantee,method,api)=(NEW.grantee,NEW.method,NEW.api))
      AND (package IS NOT NULL OR NEW.package IS NOT NULL)
)
BEGIN
    SELECT RAISE(ABORT, 'revoke the operation before replacing a rule');
END;

-- No deadline meant an invalid one-use grant in v1. Only new decisions
-- may have a non-expiring grant. Do not rewrite prior decisions or use times.
UPDATE access_review SET invalidated_at=updated_at
 WHERE stage='allowed' AND remember=0 AND grant_expires_at IS NULL
   AND consumed_at IS NULL AND invalidated_at IS NULL;

-- One immutable record of the router's decision at the time of the request.
-- Direct reviews and historical receipts have no snapshot.
ALTER TABLE access_review ADD COLUMN permission_snapshot TEXT CHECK (
    permission_snapshot IS NULL OR (
        reason='friend_default' AND json_valid(permission_snapshot)
        AND json_type(permission_snapshot)='object'
    )
);

CREATE TRIGGER trg_access_review_snapshot_immutable
BEFORE UPDATE OF permission_snapshot,visitor,visitor_sid,method,api,reason ON access_review
WHEN NEW.permission_snapshot IS NOT OLD.permission_snapshot
  OR (OLD.permission_snapshot IS NOT NULL AND
      (NEW.visitor,NEW.visitor_sid,NEW.method,NEW.api,NEW.reason) IS NOT
      (OLD.visitor,OLD.visitor_sid,OLD.method,OLD.api,OLD.reason))
BEGIN
    SELECT RAISE(ABORT, 'permission snapshot is immutable');
END;

CREATE TRIGGER trg_access_review_snapshot_insert
BEFORE INSERT ON access_review WHEN NEW.permission_snapshot IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'invalid permission snapshot') WHERE NOT json_valid(NEW.permission_snapshot);
    SELECT RAISE(ABORT, 'invalid permission snapshot') FROM
        (SELECT NEW.permission_snapshot AS doc)
    WHERE NOT coalesce(
        NOT EXISTS (SELECT 1 FROM json_tree(doc) GROUP BY parent,key HAVING count(*)>1)
        AND (json_type(doc,'$.package') IS NOT NULL OR json_type(doc,'$.wire') IS NOT NULL)
        AND (json_type(doc,'$.package') IS NULL OR
            (json_type(doc,'$.package')='text' AND length(trim(json_extract(doc,'$.package')))>0))
        AND (json_type(doc,'$.template') IS NULL OR
            (json_type(doc,'$.package')='text' AND json_type(doc,'$.template')='text'
             AND json_extract(doc,'$.template') LIKE '/%{%}%' AND json_extract(doc,'$.template')<>NEW.api))
        AND (json_type(doc,'$.wire') IS NULL OR
            (json_type(doc,'$.wire.method')='text' AND length(json_extract(doc,'$.wire.method'))>0
             AND json_extract(doc,'$.wire.method')=upper(json_extract(doc,'$.wire.method'))
             AND json_type(doc,'$.wire.path')='text' AND json_extract(doc,'$.wire.path') LIKE '/%'))
        AND ((json_type(doc,'$.permission') IS NULL AND json_type(doc,'$.title') IS NULL) OR
            (json_type(doc,'$.package')='text'
             AND json_type(doc,'$.title') IN ('text','object')
             AND EXISTS (SELECT 1 FROM json_each(doc,'$.title'))
             AND NOT EXISTS (SELECT 1 FROM json_each(doc,'$.title') WHERE type<>'text' OR length(trim(value))=0)
             AND json_type(doc,'$.permission.version')='text' AND length(json_extract(doc,'$.permission.version'))>0
             AND json_type(doc,'$.permission.key')='text' AND length(json_extract(doc,'$.permission.key'))>0
             AND json_type(doc,'$.permission.endpoints')='array'
             AND NOT EXISTS (SELECT 1 FROM json_each(doc,'$.permission.endpoints') e
                WHERE e.type<>'object' OR json_type(e.value,'$.method') IS NOT 'text'
                    OR json_type(e.value,'$.path') IS NOT 'text'
                    OR length(json_extract(e.value,'$.method'))=0 OR json_extract(e.value,'$.path') NOT LIKE '/%')
             AND EXISTS (SELECT 1 FROM json_each(doc,'$.permission.endpoints') e
                WHERE json_extract(e.value,'$.method')=NEW.method
                  AND json_extract(e.value,'$.path')=coalesce(json_extract(doc,'$.template'),NEW.api))))
    ,0);
END;
