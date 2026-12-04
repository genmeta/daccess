DROP TRIGGER contacts_updated;
DROP TRIGGER contacts_inserted;
DROP TRIGGER contacts_delete_exact_rules;
DROP TRIGGER access_reviews_contact_update;
DROP TRIGGER access_reviews_contact_delete;
DROP TRIGGER access_reviews_contact_insert;
DROP TRIGGER access_reviews_policy_insert;
DROP TRIGGER access_reviews_policy_update;
DROP TRIGGER access_reviews_policy_delete;
DROP TRIGGER IF EXISTS communication_grant_revoke;
DROP TRIGGER IF EXISTS communication_grant_edit;
DROP TRIGGER IF EXISTS communication_grant_contact_delete;
DROP TRIGGER IF EXISTS communication_grant_contact_transfer;

ALTER TABLE contacts RENAME TO previous_contacts;
CREATE TABLE contacts (
    name TEXT NOT NULL PRIMARY KEY CHECK(length(name)>0),
    subject_id BLOB CHECK(length(subject_id) BETWEEN 1 AND 64),
    alias TEXT,
    class TEXT,
    description TEXT NOT NULL DEFAULT '',
    offers TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(offers) AND json_type(offers)='object'),
    requests TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(requests) AND json_type(requests)='object'),
    status INTEGER NOT NULL CHECK(status IN (0,2,3,5,6,7)),
    created_at INTEGER CHECK(created_at IS NULL OR typeof(created_at)='integer'),
    updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer'),
    CHECK(status=6 OR subject_id IS NOT NULL)
);
INSERT INTO contacts(name,subject_id,alias,class,description,offers,requests,status,created_at,updated_at)
SELECT name,subject_id,alias,nullif(class,''),description,offers,requests,status,created_at,updated_at
FROM previous_contacts WHERE status IN (2,3,5);
INSERT INTO contacts(name,status,updated_at)
SELECT name,6,updated_at FROM contact_deletions WHERE true
ON CONFLICT(name) DO NOTHING;
DROP INDEX contacts_status_expired_after;
DROP INDEX contacts_updated_at;
CREATE INDEX contacts_updated_at ON contacts(updated_at,name);

ALTER TABLE access_rules RENAME TO previous_access_rules;
CREATE TABLE access_rules (
    grantee TEXT NOT NULL CHECK(length(grantee)>0),
    method TEXT NOT NULL CHECK(length(method)>0 AND method=upper(method)),
    api TEXT NOT NULL CHECK(substr(api,1,1)='/'),
    effect TEXT NOT NULL CHECK(effect IN ('allow','review','deny')),
    grantee_subject BLOB CHECK(length(grantee_subject) BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer'),
    updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer'),
    PRIMARY KEY (grantee,method,api)
);
INSERT INTO access_rules(grantee,method,api,effect,grantee_subject,created_at,updated_at)
SELECT r.grantee,r.method,r.api,r.effect,c.subject_id,r.created_at,r.updated_at
FROM previous_access_rules r LEFT JOIN previous_contacts c ON r.grantee_type=0 AND c.name=r.grantee;
DROP TABLE previous_access_rules;
DROP TABLE previous_contacts;
DROP TABLE contact_applications;
DROP TABLE contact_deletions;
CREATE INDEX access_rules_api_method ON access_rules(api,method);

ALTER TABLE access_reviews DROP COLUMN request_id;
CREATE TRIGGER access_reviews_policy_insert AFTER INSERT ON access_rules BEGIN
    UPDATE access_reviews SET invalidated_at=unixepoch()
    WHERE stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL
      AND (method=NEW.method OR NEW.method='*')
      AND (api=NEW.api OR NEW.api='/' OR substr(api,1,length(NEW.api)+1)=NEW.api||'/');
END;
CREATE TRIGGER access_reviews_policy_update AFTER UPDATE ON access_rules BEGIN
    UPDATE access_reviews SET invalidated_at=unixepoch()
    WHERE stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL
      AND (((method=OLD.method OR OLD.method='*') AND (api=OLD.api OR OLD.api='/' OR substr(api,1,length(OLD.api)+1)=OLD.api||'/'))
        OR ((method=NEW.method OR NEW.method='*') AND (api=NEW.api OR NEW.api='/' OR substr(api,1,length(NEW.api)+1)=NEW.api||'/')));
END;
CREATE TRIGGER access_reviews_policy_delete AFTER DELETE ON access_rules BEGIN
    UPDATE access_reviews SET invalidated_at=unixepoch()
    WHERE stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL
      AND (method=OLD.method OR OLD.method='*')
      AND (api=OLD.api OR OLD.api='/' OR substr(api,1,length(OLD.api)+1)=OLD.api||'/');
END;
CREATE TRIGGER access_reviews_contact_update AFTER UPDATE OF subject_id,status ON contacts
WHEN NEW.subject_id IS NOT OLD.subject_id OR NEW.status!=OLD.status BEGIN
    UPDATE access_reviews SET invalidated_at=unixepoch()
    WHERE visitor=OLD.name AND stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL;
END;
CREATE TRIGGER access_reviews_contact_insert AFTER INSERT ON contacts BEGIN
    UPDATE access_reviews SET invalidated_at=unixepoch()
    WHERE visitor=NEW.name AND visitor_sid IS NOT NEW.subject_id
      AND stage=1 AND remember=0 AND consumed_at IS NULL AND invalidated_at IS NULL;
END;

DROP TABLE IF EXISTS communication_grant;
DROP TABLE IF EXISTS communication_contract;
DROP TABLE module;
PRAGMA user_version=4;
