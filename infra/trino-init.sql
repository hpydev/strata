CREATE SCHEMA IF NOT EXISTS ami_lake.pipeline
WITH (location = 's3://hpydev-ami-pipeline-poc-sboms/lake/');

CREATE TABLE IF NOT EXISTS ami_lake.pipeline.image_vuln_snapshot (
  snapshot_id     VARCHAR,
  build_id        VARCHAR,
  scan_timestamp  TIMESTAMP,
  scanner         VARCHAR,
  cve_id          VARCHAR,
  package_name    VARCHAR,
  package_version VARCHAR,
  fixed_version   VARCHAR,
  state           VARCHAR,
  severity        VARCHAR
)
WITH (
  format = 'PARQUET',
  external_location = 's3://hpydev-ami-pipeline-poc-sboms/lake/image_vuln_snapshot/',
  partitioned_by = ARRAY['severity']
);

CREATE TABLE IF NOT EXISTS ami_lake.pipeline.image_lifecycle_event (
  event_id        VARCHAR,
  build_id        VARCHAR,
  cloud           VARCHAR,
  region          VARCHAR,
  event_type      VARCHAR,
  event_timestamp TIMESTAMP,
  target_env      VARCHAR,
  target_type     VARCHAR,
  target_id       VARCHAR,
  initiated_by    VARCHAR
)
WITH (
  format = 'PARQUET',
  external_location = 's3://hpydev-ami-pipeline-poc-sboms/lake/image_lifecycle_event/'
);
