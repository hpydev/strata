-- Create the pipeline database (Temporal uses the 'temporal' DB created by POSTGRES_DB)
CREATE DATABASE ami_pipeline;

\connect ami_pipeline;

CREATE TABLE IF NOT EXISTS image_record (
    build_id          TEXT PRIMARY KEY,
    os_family         TEXT NOT NULL,
    ami_id            TEXT,
    git_sha           TEXT,
    build_timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status            TEXT NOT NULL DEFAULT 'built',
    sbom_s3_uri       TEXT,
    cve_critical      INT DEFAULT 0,
    cve_high          INT DEFAULT 0,
    cve_medium        INT DEFAULT 0,
    cve_low           INT DEFAULT 0
);

CREATE TABLE IF NOT EXISTS image_lifecycle_event_hot (
    event_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    build_id        TEXT REFERENCES image_record(build_id),
    event_type      TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    target_env      TEXT,
    target_type     TEXT,
    target_id       TEXT,
    initiated_by    TEXT DEFAULT 'pipeline'
);

CREATE TABLE IF NOT EXISTS package_exception (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    package_type    TEXT NOT NULL,
    package_name    TEXT NOT NULL,
    reason          TEXT NOT NULL,
    expires         DATE NOT NULL,
    reviewer        TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    build_id        TEXT,
    UNIQUE(package_type, package_name, expires, reviewer)
);

CREATE TABLE IF NOT EXISTS exception_cve_coverage (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    exception_id    UUID NOT NULL REFERENCES package_exception(id),
    cve_id          TEXT NOT NULL,
    severity        TEXT NOT NULL,
    package_version TEXT NOT NULL,
    fixed_version   TEXT,
    has_fix         BOOLEAN NOT NULL,
    UNIQUE(exception_id, cve_id)
);
