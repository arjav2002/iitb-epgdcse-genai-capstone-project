-- Self-contained matcher for the onboarding tool (no dependency on ../load or ../psql).
-- Compares the inventory (env.*) against the loaded CVE data and writes app.exposure_finding,
-- then ranks (app.v_cve_risk) and builds the impact closure (app.asset_impact_closure).
-- Re-running is safe: findings keep their IDs; new ones are added; stale ones are resolved.
-- Run:   psql <conn> -f onboarding/match.sql      (the onboarding tool runs this for you with --match)
\set ON_ERROR_STOP on
\encoding UTF8

\echo == Matching inventory against CVE data

-- Exposure matching: compare the inventory (env.*) with the CVE data and write app.exposure_finding.
-- Three methods:
--   auto:cpe       software with a CPE name (databases, middleware, web servers, tools) vs NVD CPE version ranges
--   auto:osv-rpm   OS packages vs Red Hat advisories (OSV "Red Hat" ecosystem) for the same RHEL major version;
--                  compares full package release (e.g. 8.7p1-34.el9 < 8.7p1-38.el9_4.1) because Red Hat backports fixes
--   auto:osv-pkg   application libraries in SBOMs vs OSV language ecosystems (Maven, npm, PyPI, Go, NuGet, ...)
-- Re-running is safe: findings keep their ID (stable finding_key), new ones are added, ones that no longer
-- match are marked resolved. Manual findings and statuses are kept.

-- Version key: the numbers in a version string as an array, epoch prefix removed.
-- '8.7p1-34.el9' -> {8,7,1,34,9}; arrays compare element by element. An approximation of rpm/semver ordering.
CREATE OR REPLACE FUNCTION app.ver_key(v text) RETURNS numeric[] LANGUAGE sql IMMUTABLE PARALLEL SAFE AS
$$ SELECT coalesce(array_agg(m[1]::numeric ORDER BY o), '{}')
   FROM regexp_matches(regexp_replace(coalesce(v, ''), '^[0-9]+:', ''), '([0-9]+)', 'g') WITH ORDINALITY AS t(m, o) $$;
COMMENT ON FUNCTION app.ver_key(text) IS 'Numeric parts of a version string as an array (epoch removed), for ordering versions.';

-- NVD CPE match: exact version, or a version range. Unbounded wildcards (no version, no range) never match.
CREATE OR REPLACE FUNCTION app.cpe_version_match(v text, exact text, s_incl text, s_excl text, e_incl text, e_excl text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS
$$ SELECT CASE
     WHEN coalesce(exact, '*') NOT IN ('*', '-', '') THEN app.ver_key(v) = app.ver_key(exact)
     WHEN s_incl IS NULL AND s_excl IS NULL AND e_incl IS NULL AND e_excl IS NULL THEN false
     ELSE (s_incl IS NULL OR app.ver_key(v) >= app.ver_key(s_incl))
      AND (s_excl IS NULL OR app.ver_key(v) >  app.ver_key(s_excl))
      AND (e_incl IS NULL OR app.ver_key(v) <= app.ver_key(e_incl))
      AND (e_excl IS NULL OR app.ver_key(v) <  app.ver_key(e_excl))
   END $$;
COMMENT ON FUNCTION app.cpe_version_match(text, text, text, text, text, text) IS 'True if version v is inside an NVD CPE match (exact version or start/end range).';

-- OSV range match: introduced <= v < fixed (or <= last_affected).
CREATE OR REPLACE FUNCTION app.osv_version_match(v text, introduced text, fixed text, last_affected text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE AS
$$ SELECT (introduced IS NULL OR introduced = '0' OR app.ver_key(v) >= app.ver_key(introduced))
      AND (fixed IS NULL OR app.ver_key(v) < app.ver_key(fixed))
      AND (last_affected IS NULL OR app.ver_key(v) <= app.ver_key(last_affected))
      AND (fixed IS NOT NULL OR last_affected IS NOT NULL) $$;
COMMENT ON FUNCTION app.osv_version_match(text, text, text, text) IS 'True if version v is inside an OSV affected range.';

BEGIN;
-- Current matches are collected here first, then merged into app.exposure_finding on a stable key.
CREATE TEMP TABLE cur (
  cve_id text, advisory_id text, asset_id bigint, install_id bigint, component_id bigint,
  match_method text, match_confidence numeric(3,2), matched_version text, evidence jsonb, component_ref text
) ON COMMIT DROP;

-- 1. CPE: products with a CPE name vs NVD configurations.
-- NVD files some products under more than one vendor/product name over the years; all names are tried.
CREATE TEMP TABLE cpe_alias ON COMMIT DROP AS
SELECT * FROM (VALUES
  ('oracle',    'mysql',           'oracle',           'mysql_server'),
  ('f5',        'nginx',           'nginx',            'nginx'),
  ('microsoft', 'sql_server_2019', 'microsoft',        'sql_server'),
  ('microsoft', 'sql_server_2022', 'microsoft',        'sql_server'),
  ('vmware',    'rabbitmq',        'broadcom',         'rabbitmq'),
  ('vmware',    'rabbitmq',        'pivotal_software', 'rabbitmq'),
  ('vmware',    'rabbitmq',        'vmware',           'rabbitmq_server'),
  ('elastic',   'elasticsearch',   'elasticsearch',    'elasticsearch'),
  ('redhat',    'keycloak',        'keycloak',         'keycloak'),
  ('apache',    'kafka',           'apache',           'kafka_connect')
) t(vendor, product, alt_vendor, alt_product);

INSERT INTO cur (cve_id, asset_id, install_id, match_method, match_confidence, matched_version, evidence, component_ref)
SELECT DISTINCT ON (m.cve_id, si.install_id)
       m.cve_id, si.asset_id, si.install_id, 'auto:cpe',
       CASE WHEN coalesce(m.version, '*') NOT IN ('*', '-') THEN 0.95 ELSE 0.90 END,
       c.ver,
       jsonb_strip_nulls(jsonb_build_object('criteria', m.criteria, 'version_start_including', m.version_start_incl,
         'version_start_excluding', m.version_start_excl, 'version_end_including', m.version_end_incl,
         'version_end_excluding', m.version_end_excl, 'fixed', m.version_end_excl, 'product', si.product_raw)),
       si.product_raw
FROM env.software_install si
CROSS JOIN LATERAL (SELECT split_part(si.cpe23, ':', 4) AS vendor, split_part(si.cpe23, ':', 5) AS product,
                           split_part(si.cpe23, ':', 6) AS ver) c
CROSS JOIN LATERAL (
  SELECT c.vendor AS vendor, c.product AS product
  UNION
  SELECT ca.alt_vendor, ca.alt_product FROM cpe_alias ca WHERE ca.vendor = c.vendor AND ca.product = c.product
) n
JOIN vuln.cve_cpe_match m ON m.vendor = n.vendor AND m.product = n.product AND m.vulnerable AND m.part = 'a'
WHERE si.cpe23 IS NOT NULL
  AND app.cpe_version_match(c.ver, m.version, m.version_start_incl, m.version_start_excl, m.version_end_incl, m.version_end_excl)
ORDER BY m.cve_id, si.install_id, m.version_end_excl NULLS LAST
;

-- 2. OS packages vs Red Hat advisories for the asset's RHEL major version (mainline streams only, not EUS/AUS)
CREATE TEMP TABLE rh_affected ON COMMIT DROP AS
SELECT aa.affected_id, aa.advisory_id, aa.package_name,
       substring(aa.ecosystem FROM '^Red Hat:enterprise_linux:([0-9]+)') AS rhel_major,
       r.introduced, r.fixed, r.last_affected
FROM vuln.advisory_affected aa
JOIN vuln.advisory_range r ON r.affected_id = aa.affected_id AND r.range_type = 'ECOSYSTEM'
WHERE aa.ecosystem ~ '^Red Hat:enterprise_linux:[0-9]+';
CREATE INDEX ON rh_affected (package_name, rhel_major);
ANALYZE rh_affected;

INSERT INTO cur (cve_id, advisory_id, asset_id, install_id, match_method, match_confidence, matched_version, evidence, component_ref)
SELECT DISTINCT ON (al.alias, si.install_id)
       al.alias, ra.advisory_id, si.asset_id, si.install_id, 'auto:osv-rpm', 0.90, si.version_raw,
       jsonb_build_object('advisory', ra.advisory_id, 'package', si.product_raw, 'fixed', ra.fixed),
       si.product_raw
FROM env.software_install si
JOIN env.asset a ON a.asset_id = si.asset_id
JOIN rh_affected ra ON ra.package_name = si.product_raw AND ra.rhel_major = split_part(a.os_version, '.', 1)
JOIN vuln.advisory_alias al ON al.advisory_id = ra.advisory_id AND al.alias LIKE 'CVE-%'
WHERE (si.purl LIKE 'pkg:rpm/redhat/%' OR si.purl LIKE 'pkg:rpm/centos/%')
  AND app.osv_version_match(si.version_raw, ra.introduced, ra.fixed, ra.last_affected)
ORDER BY al.alias, si.install_id, app.ver_key(ra.fixed) DESC
;

-- 3. Application libraries (SBOM components) vs OSV language ecosystems
CREATE TEMP TABLE pkg_affected ON COMMIT DROP AS
SELECT aa.affected_id, aa.advisory_id, lower(aa.ecosystem) AS eco, lower(aa.package_name) AS pkg, aa.versions,
       r.introduced, r.fixed, r.last_affected
FROM vuln.advisory_affected aa
LEFT JOIN vuln.advisory_range r ON r.affected_id = aa.affected_id AND r.range_type IN ('ECOSYSTEM', 'SEMVER')
WHERE lower(aa.ecosystem) IN ('maven', 'npm', 'pypi', 'go', 'nuget', 'rubygems', 'crates.io', 'packagist', 'github actions', 'pub', 'hex');
CREATE INDEX ON pkg_affected (eco, pkg);
ANALYZE pkg_affected;

INSERT INTO cur (cve_id, advisory_id, asset_id, component_id, match_method, match_confidence, matched_version, evidence, component_ref)
SELECT DISTINCT ON (cve, sc.component_id)
       cve, pa.advisory_id, sb.asset_id, sc.component_id, 'auto:osv-pkg',
       CASE WHEN sc.version ~ '^[0-9]' THEN 0.90 ELSE 0.70 END, sc.version,
       jsonb_strip_nulls(jsonb_build_object('advisory', pa.advisory_id, 'package', sc.name, 'ecosystem', sc.ecosystem,
                                            'fixed', pa.fixed, 'purl', sc.purl)),
       x.eco || ':' || lower(sc.name)
FROM env.sbom_component sc
JOIN env.sbom sb ON sb.sbom_id = sc.sbom_id
CROSS JOIN LATERAL (SELECT regexp_replace(coalesce(sc.version, ''), '^[^0-9]*', '') AS v,
                           CASE lower(sc.ecosystem) WHEN 'golang' THEN 'go' WHEN 'cargo' THEN 'crates.io'
                                WHEN 'gem' THEN 'rubygems' WHEN 'composer' THEN 'packagist'
                                WHEN 'githubactions' THEN 'github actions' ELSE lower(sc.ecosystem) END AS eco) x
JOIN pkg_affected pa ON pa.eco = x.eco AND pa.pkg = lower(sc.name)
CROSS JOIN LATERAL (
  SELECT pa.advisory_id AS cve WHERE pa.advisory_id LIKE 'CVE-%'
  UNION
  SELECT al.alias FROM vuln.advisory_alias al WHERE al.advisory_id = pa.advisory_id AND al.alias LIKE 'CVE-%'
) c
WHERE x.v <> ''
  AND (x.v = ANY (pa.versions) OR app.osv_version_match(x.v, pa.introduced, pa.fixed, pa.last_affected))
ORDER BY cve, sc.component_id, app.ver_key(pa.fixed) DESC
;

-- 4. Merge into app.exposure_finding on the stable key (CVE + CI + component + method)
CREATE TEMP TABLE cur_keyed ON COMMIT DROP AS
SELECT DISTINCT ON (k.finding_key) c.*, a.ci_ref, k.finding_key
FROM cur c
JOIN env.asset a ON a.asset_id = c.asset_id
CROSS JOIN LATERAL (SELECT md5(c.cve_id || '|' || a.ci_ref || '|' || c.component_ref || '|' || c.match_method) AS finding_key) k
ORDER BY k.finding_key, app.ver_key(c.matched_version);

-- New findings are inserted; existing ones are refreshed and re-linked; resolved ones that match again reopen.
-- first_seen_at and manual statuses (e.g. accepted, mitigated) are kept.
INSERT INTO app.exposure_finding AS f (finding_key, cve_id, advisory_id, ci_ref, component_ref, asset_id, install_id,
       component_id, match_method, match_confidence, matched_version, evidence, status, first_seen_at, last_seen_at, resolved_at)
SELECT finding_key, cve_id, advisory_id, ci_ref, component_ref, asset_id, install_id, component_id, match_method,
       match_confidence, matched_version, evidence, 'open', now(), now(), NULL
FROM cur_keyed
ON CONFLICT (finding_key) DO UPDATE SET
  advisory_id      = EXCLUDED.advisory_id,
  asset_id         = EXCLUDED.asset_id,
  install_id       = EXCLUDED.install_id,
  component_id     = EXCLUDED.component_id,
  match_confidence = EXCLUDED.match_confidence,
  matched_version  = EXCLUDED.matched_version,
  evidence         = EXCLUDED.evidence || jsonb_strip_nulls(jsonb_build_object('status_change', f.evidence->'status_change')),
  last_seen_at     = now(),
  status           = CASE WHEN f.status = 'resolved' THEN 'open' ELSE f.status END,
  resolved_at      = NULL;

-- Automatic findings that no longer match are resolved (kept for history, never deleted)
UPDATE app.exposure_finding f
SET status = 'resolved', resolved_at = now()
WHERE f.match_method LIKE 'auto:%'
  AND f.status <> 'resolved'
  AND NOT EXISTS (SELECT 1 FROM cur_keyed k WHERE k.finding_key = f.finding_key);

-- Findings from before stable keys existed (no finding_key) are superseded by the keyed ones
DELETE FROM app.exposure_finding f
WHERE f.finding_key IS NULL AND f.match_method LIKE 'auto:%'
  AND NOT EXISTS (SELECT 1 FROM app.assessment s WHERE s.finding_id = f.finding_id)
  AND NOT EXISTS (SELECT 1 FROM app.deliberation_run d WHERE d.finding_id = f.finding_id);

INSERT INTO ingest.load_run (source, file_or_url, rows_inserted, status, finished_at)
VALUES ('match', 'exposure matching', (SELECT count(*) FROM cur_keyed), 'success', now());
COMMIT;

-- Risk ranking of matched CVEs: one row per CVE found in the inventory, scored on severity, threat and exposure.
--
-- risk_score (0-100) =
--     30 x CVSS base score / 10                         severity
--   + 25 if on CISA KEV                                 confirmed exploitation
--   + 15 x min(EPSS x 4, 1)                             predicted exploitation (EPSS >= 0.25 scores full)
--   +  5 if a public exploit exists (Exploit-DB)
--   +  5 if KEV says it is used in ransomware
--   + 10 x highest business criticality / 5             exposure
--   + 10 if any affected production asset is internet-facing
--
-- priority / SLA:
--   P1 (7 days, or the KEV due date)  production asset AND (KEV, or EPSS >= 0.5, or CVSS >= 9 with a public exploit)
--   P2 (30 days)                      CVSS >= 9, or EPSS >= 0.1, or KEV, or a public exploit
--   P3 (90 days)                      CVSS >= 7
--   P4 (180 days)                     everything else
CREATE OR REPLACE VIEW app.v_cve_risk AS
WITH f AS (
  SELECT f.cve_id, f.match_method, f.matched_version, f.evidence->>'fixed' AS fixed,
         a.asset_id, a.name AS asset_name, a.asset_type, a.environment, a.business_criticality,
         a.internet_facing, a.business_service, a.owner_team, a.compensating_controls, a.os_name, a.os_version,
         coalesce(si.product_raw, sc.name) AS product
  FROM app.exposure_finding f
  JOIN env.asset a ON a.asset_id = f.asset_id
  LEFT JOIN env.software_install si ON si.install_id = f.install_id
  LEFT JOIN env.sbom_component sc ON sc.component_id = f.component_id
  WHERE f.status = 'open'
), agg AS (
  SELECT cve_id,
         count(DISTINCT asset_id)                                                 AS affected_assets,
         count(DISTINCT asset_id) FILTER (WHERE environment = 'prod')             AS prod_assets,
         count(DISTINCT asset_id) FILTER (WHERE environment = 'prod' AND internet_facing) AS internet_facing_prod_assets,
         max(business_criticality)                                                AS max_criticality,
         bool_or(environment = 'prod')                                            AS in_prod,
         array_agg(DISTINCT product)                                              AS products,
         array_agg(DISTINCT matched_version)                                      AS installed_versions,
         array_agg(DISTINCT fixed) FILTER (WHERE fixed IS NOT NULL)               AS fixed_versions,
         array_agg(DISTINCT business_service)                                     AS business_services,
         array_agg(DISTINCT owner_team)                                           AS owner_teams,
         array_agg(DISTINCT match_method)                                         AS match_methods,
         (array_agg(asset_name ORDER BY (environment = 'prod') DESC, internet_facing DESC, business_criticality DESC, asset_name))[1:5] AS example_assets
  FROM f GROUP BY cve_id
)
SELECT g.*, e.title, e.description, e.base_score, e.severity, e.vector, e.attack_vector,
       e.in_kev, e.kev_date_added, e.kev_due_date, e.known_ransomware_use, e.epss, e.epss_percentile,
       e.public_exploits, e.cwes, e.ssvc_exploitation, e.ssvc_automatable, e.ssvc_technical_impact,
       round( 30 * coalesce(e.base_score, 5) / 10
            + 25 * e.in_kev::int
            + 15 * least(coalesce(e.epss, 0) * 4, 1)
            +  5 * (e.public_exploits > 0)::int
            +  5 * (coalesce(e.known_ransomware_use, '') = 'Known')::int
            + 10 * coalesce(g.max_criticality, 1) / 5.0
            + 10 * (g.internet_facing_prod_assets > 0)::int, 1) AS risk_score,
       CASE WHEN g.in_prod AND (e.in_kev OR coalesce(e.epss, 0) >= 0.5 OR (e.base_score >= 9 AND e.public_exploits > 0)) THEN 'P1'
            WHEN e.base_score >= 9 OR coalesce(e.epss, 0) >= 0.1 OR e.in_kev OR e.public_exploits > 0 THEN 'P2'
            WHEN e.base_score >= 7 THEN 'P3'
            ELSE 'P4' END AS priority
FROM agg g
JOIN vuln.v_cve_enriched e ON e.cve_id = g.cve_id;
COMMENT ON VIEW app.v_cve_risk IS 'One row per CVE found in the inventory: affected assets, exposure, threat signals, risk score (0-100) and priority P1-P4.';

\echo == Building dependency closure for impact analysis
-- Impact analysis over CI relationships (env.asset_relationship).
--   app.asset_impact_closure   every (provider -> dependent) pair, direct or indirect, with the shortest path
--   app.v_cve_impact           per CVE: every asset that must be patched (direct) or is affected through a dependency (indirect)
--   app.v_cve_product_impact   per CVE and product: patch required / impacted via dependency, asset counts, example path
--   app.f_cve_impact(cve)      the product view for one CVE
--   app.f_component_impact(p)  impact of patching any component by name (e.g. 'postgresql15-server', 'log4j-core'),
--                              independent of CVEs
-- Run after the inventory is generated; re-running refreshes the closure.

-- ---------------------------------------------------------------- closure
DROP MATERIALIZED VIEW IF EXISTS app.asset_impact_closure CASCADE;
CREATE MATERIALIZED VIEW app.asset_impact_closure AS
WITH RECURSIVE c (provider_asset_id, dependent_asset_id, depth, path_ids, path_rels) AS (
  SELECT r.target_asset_id, r.source_asset_id, 1,
         ARRAY[r.target_asset_id, r.source_asset_id], ARRAY[r.relationship_type]
  FROM env.asset_relationship r
  UNION ALL
  SELECT c.provider_asset_id, r.source_asset_id, c.depth + 1,
         c.path_ids || r.source_asset_id, c.path_rels || r.relationship_type
  FROM c
  JOIN env.asset_relationship r ON r.target_asset_id = c.dependent_asset_id
  WHERE c.depth < 6 AND NOT r.source_asset_id = ANY (c.path_ids)
)
SELECT DISTINCT ON (provider_asset_id, dependent_asset_id)
       provider_asset_id, dependent_asset_id, depth, path_ids, path_rels
FROM c
ORDER BY provider_asset_id, dependent_asset_id, depth;
CREATE UNIQUE INDEX ON app.asset_impact_closure (provider_asset_id, dependent_asset_id);
CREATE INDEX ON app.asset_impact_closure (dependent_asset_id);
COMMENT ON MATERIALIZED VIEW app.asset_impact_closure IS 'Every CI that depends on another CI, directly (depth 1) or through a chain (depth 2-6), with the shortest dependency path. Refresh after the inventory or relationships change.';

-- Readable path, e.g. 'prd-use1-pg-01 <-connects_to- prd-use1-keycloak-01 <-authenticates_with- registry.../crm-service:...'
CREATE OR REPLACE FUNCTION app.impact_path_text(ids bigint[], rels text[]) RETURNS text LANGUAGE sql STABLE AS
$$ SELECT string_agg(CASE WHEN o = 1 THEN a.name ELSE ' <-' || rels[o - 1] || '- ' || a.name END, '' ORDER BY o)
   FROM unnest(ids) WITH ORDINALITY u(id, o) JOIN env.asset a ON a.asset_id = u.id $$;

-- ---------------------------------------------------------------- per CVE, per asset
CREATE OR REPLACE VIEW app.v_cve_impact AS
WITH d AS (
  SELECT DISTINCT f.cve_id, f.asset_id FROM app.exposure_finding f WHERE f.status = 'open' AND f.asset_id IS NOT NULL
), i AS (
  SELECT DISTINCT ON (d.cve_id, c.dependent_asset_id)
         d.cve_id, c.dependent_asset_id AS asset_id, c.depth, c.path_ids, c.path_rels
  FROM d JOIN app.asset_impact_closure c ON c.provider_asset_id = d.asset_id
  ORDER BY d.cve_id, c.dependent_asset_id, c.depth
)
SELECT d.cve_id, d.asset_id, 'patch required'::text AS impact, 0 AS depth, NULL::bigint[] AS path_ids, NULL::text[] AS path_rels
FROM d
UNION ALL
SELECT i.cve_id, i.asset_id, 'impacted via dependency', i.depth, i.path_ids, i.path_rels
FROM i
WHERE NOT EXISTS (SELECT 1 FROM d WHERE d.cve_id = i.cve_id AND d.asset_id = i.asset_id);
COMMENT ON VIEW app.v_cve_impact IS 'Per CVE: each asset that carries the vulnerable software (patch required) and each asset that depends on one of those, directly or indirectly (impacted via dependency), with the shortest path.';

-- ---------------------------------------------------------------- per CVE, per product
-- product = business service; app_service = the application service name for container images (NULL for servers)
CREATE OR REPLACE VIEW app.v_cve_product_impact AS
SELECT x.cve_id, a.business_service AS product, a.tags->>'service' AS app_service,
       CASE WHEN bool_or(x.impact = 'patch required') THEN 'patch required' ELSE 'impacted via dependency' END AS impact,
       count(DISTINCT a.asset_id)                                          AS assets,
       count(DISTINCT a.asset_id) FILTER (WHERE a.environment = 'prod')    AS prod_assets,
       count(DISTINCT a.asset_id) FILTER (WHERE x.impact = 'patch required') AS assets_to_patch,
       min(x.depth) FILTER (WHERE x.depth > 0)                             AS min_depth,
       (array_agg(a.name ORDER BY (a.environment = 'prod') DESC, x.depth, a.name))[1:3] AS example_assets,
       (array_agg(app.impact_path_text(x.path_ids, x.path_rels) ORDER BY x.depth)
          FILTER (WHERE x.path_ids IS NOT NULL))[1]                        AS example_path
FROM app.v_cve_impact x
JOIN env.asset a ON a.asset_id = x.asset_id
GROUP BY x.cve_id, a.business_service, a.tags->>'service';
COMMENT ON VIEW app.v_cve_product_impact IS 'Per CVE and product (business service / application service): whether the product must be patched itself or is impacted through a dependency, how many assets, and an example dependency path.';

CREATE OR REPLACE FUNCTION app.f_cve_impact(p_cve text)
RETURNS SETOF app.v_cve_product_impact LANGUAGE sql STABLE AS
$$ SELECT * FROM app.v_cve_product_impact WHERE cve_id = p_cve
   ORDER BY (impact = 'patch required') DESC, prod_assets DESC, product, app_service $$;
COMMENT ON FUNCTION app.f_cve_impact(text) IS 'Products that must patch, or are impacted by, one CVE. Example: SELECT * FROM app.f_cve_impact(''CVE-2024-0985'');';

-- ---------------------------------------------------------------- impact of patching a component (no CVE needed)
CREATE OR REPLACE FUNCTION app.f_component_impact(p_component text)
RETURNS TABLE (product text, app_service text, impact text, assets bigint, prod_assets bigint,
               installed_versions text[], example_assets text[], example_path text)
LANGUAGE sql STABLE AS
$$
WITH carrier AS (       -- assets that have the component installed or bundled
  SELECT si.asset_id, si.version_raw AS version FROM env.software_install si WHERE si.product_raw ILIKE p_component
  UNION
  SELECT sb.asset_id, sc.version FROM env.sbom_component sc JOIN env.sbom sb ON sb.sbom_id = sc.sbom_id
  WHERE sc.name ILIKE p_component AND sb.asset_id IS NOT NULL
), hit AS (
  SELECT c.asset_id, 'patch required'::text AS impact, 0 AS depth, NULL::text AS path, c.version FROM carrier c
  UNION ALL
  SELECT * FROM (
    SELECT DISTINCT ON (cl.dependent_asset_id) cl.dependent_asset_id, 'impacted via dependency'::text, cl.depth,
           app.impact_path_text(cl.path_ids, cl.path_rels), NULL::text
    FROM carrier c JOIN app.asset_impact_closure cl ON cl.provider_asset_id = c.asset_id
    WHERE NOT EXISTS (SELECT 1 FROM carrier c2 WHERE c2.asset_id = cl.dependent_asset_id)
    ORDER BY cl.dependent_asset_id, cl.depth
  ) dep
)
SELECT a.business_service, a.tags->>'service',
       CASE WHEN bool_or(h.impact = 'patch required') THEN 'patch required' ELSE 'impacted via dependency' END,
       count(DISTINCT a.asset_id), count(DISTINCT a.asset_id) FILTER (WHERE a.environment = 'prod'),
       array_agg(DISTINCT h.version) FILTER (WHERE h.version IS NOT NULL),
       (array_agg(a.name ORDER BY (a.environment = 'prod') DESC, h.depth, a.name))[1:3],
       (array_agg(h.path ORDER BY h.depth) FILTER (WHERE h.path IS NOT NULL))[1]
FROM hit h JOIN env.asset a ON a.asset_id = h.asset_id
GROUP BY a.business_service, a.tags->>'service'
ORDER BY 3 DESC, 5 DESC, 1, 2
$$;
COMMENT ON FUNCTION app.f_component_impact(text) IS 'Products affected when a component must be patched, by name pattern (ILIKE). Example: SELECT * FROM app.f_component_impact(''postgresql15%'');';

\echo == Findings by method
SELECT match_method, count(*) AS findings, count(DISTINCT cve_id) AS cves, count(DISTINCT asset_id) AS assets
FROM app.exposure_finding GROUP BY 1 ORDER BY 1;

\echo == CVEs by priority
SELECT priority, count(*) AS cves, sum(prod_assets) AS prod_asset_hits
FROM app.v_cve_risk GROUP BY 1 ORDER BY 1;