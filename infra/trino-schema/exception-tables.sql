-- Run against Trino to create external tables for exception Parquet data

CREATE TABLE IF NOT EXISTS ami_lake.default.package_exception (
    id VARCHAR,
    package_type VARCHAR,
    package_name VARCHAR,
    reason VARCHAR,
    expires VARCHAR,
    reviewer VARCHAR,
    created_at TIMESTAMP,
    build_id VARCHAR
) WITH (
    external_location = 's3a://hpydev-ami-pipeline-poc-sboms/lake/package_exception/',
    format = 'PARQUET'
);

CREATE TABLE IF NOT EXISTS ami_lake.default.exception_cve_coverage (
    id VARCHAR,
    exception_id VARCHAR,
    cve_id VARCHAR,
    severity VARCHAR,
    package_version VARCHAR,
    fixed_version VARCHAR,
    has_fix BOOLEAN
) WITH (
    external_location = 's3a://hpydev-ami-pipeline-poc-sboms/lake/exception_cve_coverage/',
    format = 'PARQUET'
);
