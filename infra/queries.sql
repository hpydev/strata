-- CVEs for a specific build
-- Replace <BUILD_ID> with an actual build ID from a pipeline run.
SELECT
  cve_id,
  severity,
  package_name,
  package_version,
  fixed_version,
  state
FROM ami_lake.pipeline.image_vuln_snapshot
WHERE build_id = '<BUILD_ID>'
ORDER BY
  CASE severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    WHEN 'MEDIUM'   THEN 3
    ELSE 4
  END;

-- What CVEs are running in nonprod right now?
SELECT
  v.cve_id,
  v.severity,
  v.package_name,
  v.package_version,
  v.fixed_version,
  e.event_timestamp AS deployed_at,
  e.target_id       AS cluster
FROM ami_lake.pipeline.image_vuln_snapshot v
JOIN ami_lake.pipeline.image_lifecycle_event e ON v.build_id = e.build_id
WHERE
  e.event_type = 'promoted'
  AND e.target_env = 'nonprod'
  AND v.state = 'active'
ORDER BY
  CASE v.severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    ELSE 3
  END;

-- Full pipeline event log
SELECT
  build_id,
  event_type,
  event_timestamp,
  target_env,
  target_type,
  target_id
FROM ami_lake.pipeline.image_lifecycle_event
ORDER BY event_timestamp DESC;

-- CVE count summary across all builds
SELECT
  severity,
  COUNT(DISTINCT cve_id) AS unique_cves,
  COUNT(*)               AS total_findings
FROM ami_lake.pipeline.image_vuln_snapshot
GROUP BY severity
ORDER BY
  CASE severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    ELSE 3
  END;
