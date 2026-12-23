"""Conservative software applicability checks for native MP VM records.

Numeric releases are tuples, not floats or string prefixes. OpenSSL also
uses letter suffixes. Never compare a feed's PackageVersion with a host.
Unparseable data must not be reported as a successful version check.
"""


def _version_key(column: str) -> str:
    fields = ", ".join(f"coalesce(({column})[{i}]::int,0)" for i in range(1, 6))
    return f"""CASE WHEN {column} IS NOT NULL THEN ARRAY[{fields},
        coalesce(ascii(nullif(substr(({column})[6],1,1),''))-96,0),
        coalesce(ascii(nullif(substr(({column})[6],2,1),''))-96,0)] END"""


_VERSION = r"^([0-9]{1,9})(?:[.]([0-9]{1,9}))?(?:[.]([0-9]{1,9}))?(?:[.]([0-9]{1,9}))?(?:[.]([0-9]{1,9}))?([a-z]{0,2})$"
_NUMBER = r"([0-9]+(?:[.][0-9]+)*[a-z]{0,2})"

# The same passport/document is often referenced by hundreds of findings.
# Parse it once per batch. Do not explode all the links of a multi-CVE advisory.
VERSION_CTES = rf"""
    , documents AS MATERIALIZED (
        SELECT p.internal_id,
            CASE WHEN p.raw_detail_json IS JSON OBJECT THEN p.raw_detail_json::jsonb END AS doc
        FROM vulnerability_passports p JOIN (
            SELECT DISTINCT e.internal_id FROM eligible e
            WHERE e.method IN ('cve_product','inferred_cve_product','bdu_product','title_product','cve_component')
               OR (e.method='cve_os' AND e.os_family IN ('debian','ubuntu') AND e.os_token IS NOT NULL)
               OR (e.method='vulner_id' AND e.target IS NOT NULL AND e.source_type='software')
        ) ids ON ids.internal_id=p.internal_id
    ), advisory AS MATERIALIZED (
        SELECT internal_id, doc,
               lower(coalesce(doc#>>'{{howToFix,text}}',doc->>'howToFix','')) AS fix,
               lower(regexp_replace(coalesce(doc->>'description',''), '[_.]+', ' ', 'g')) AS components
        FROM documents
    ), release_lists AS MATERIALIZED (
        SELECT internal_id,
            ARRAY(SELECT r[1] FROM regexp_matches(fix, 'для debian ([0-9]+)\M', 'g') r) AS debian,
            ARRAY(SELECT r[1] FROM regexp_matches(fix, 'для ubuntu ([0-9]+[.][0-9]+)\M', 'g') r) AS ubuntu,
            ARRAY(SELECT r[1] FROM regexp_matches(fix, 'microsoft office (20[0-9]{{2}}):', 'g') r) AS suite,
            ARRAY(SELECT r[1] FROM regexp_matches(fix, '(20[0-9]{{2}})(?: sp[0-9]+)? - kb[0-9]+', 'g') r) AS standalone
        FROM advisory
    ), boundaries AS (
        SELECT internal_id,
               coalesce(v->>'versionStartIncluding',v->>'versionStartExcluding',v->>'from',v->>'version',
                        CASE WHEN jsonb_typeof(v)='string' THEN v#>>'{{}}' END) AS lo,
               coalesce(v->>'versionEndExcluding',v->>'versionEndIncluding',v->>'lessThan',
                        v->>'lessThanOrEqual',v->>'to',v->>'version',
                        CASE WHEN jsonb_typeof(v)='string' THEN v#>>'{{}}' END) AS hi,
               v ? 'versionStartExcluding' AS exclude_lo,
               (v ? 'versionEndExcluding' OR v ? 'lessThan') AS exclude_hi,
               lower(coalesce(v->>'status','affected')) AS applicability
        FROM advisory CROSS JOIN LATERAL jsonb_array_elements(
            CASE WHEN jsonb_typeof(doc->'affectedVersions')='array' THEN doc->'affectedVersions'
                 WHEN doc ?| array['versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding']
                     THEN jsonb_build_array(doc)
                 ELSE '[]'::jsonb END
        ) v
        UNION ALL
        SELECT internal_id, NULL, doc->>'fixedVersion', false, true, 'affected' FROM advisory
        WHERE nullif(doc->>'fixedVersion','') IS NOT NULL AND NOT doc ? 'affectedVersions'
        UNION ALL
        SELECT internal_id, r[1], r[2], false, r[3] IS NOT NULL, 'affected'
        FROM advisory CROSS JOIN LATERAL regexp_matches(fix,
             '\mс[[:space:]]+{_NUMBER}[[:space:]]+по[[:space:]]+{_NUMBER}(?:[[:space:]]*[(](исключая))?', 'g') r
        WHERE fix LIKE '%%уязвимы версии%%' AND NOT doc ? 'affectedVersions'
        UNION ALL
        SELECT internal_id, NULL, r[2], false, r[1] IS NULL, 'affected'
        FROM advisory CROSS JOIN LATERAL regexp_matches(fix,
             '\mменьше( или равн[оа])?[[:space:]]+{_NUMBER}(?:[.]?([[:space:]]|$))', 'g') r
        WHERE fix LIKE '%%уязвимы версии%%' AND NOT doc ? 'affectedVersions'
        UNION ALL
        SELECT internal_id, NULL, r[1], false, true, 'affected'
        FROM advisory CROSS JOIN LATERAL regexp_matches(fix,
            'уязвимость устранена, если версия [^[:cntrl:]]{{1,100}} больше или равна {_NUMBER}(?:[.]?([[:space:]]|$))') r
        WHERE NOT doc ? 'affectedVersions' AND NOT doc ? 'fixedVersion'
    ), releases AS MATERIALIZED (
        SELECT DISTINCT e.internal_id, lower(e.installed) AS installed
        FROM eligible e
    ), parsed AS MATERIALIZED (
        SELECT r.*, b.lo, b.hi, b.exclude_lo, b.exclude_hi, b.applicability,
               regexp_match(installed, '{_VERSION}') AS actual,
               regexp_match(lower(lo), '{_VERSION}') AS start_parts,
               regexp_match(lower(hi), '{_VERSION}') AS end_parts
        FROM releases r JOIN boundaries b USING(internal_id)
    ), comparable AS MATERIALIZED (
        SELECT *, {_version_key("actual")} AS val, {_version_key("start_parts")} AS start_key,
                  {_version_key("end_parts")} AS end_key FROM parsed
    ), intervals AS (
        SELECT *, val IS NOT NULL AND (lo IS NOT NULL OR hi IS NOT NULL)
                   AND (lo IS NULL OR val>start_key OR (NOT exclude_lo AND val=start_key))
                   AND (hi IS NULL OR val<end_key OR (NOT exclude_hi AND val=end_key)) AS within_bounds
        FROM comparable
    ), version_checks AS (
        SELECT internal_id, installed,
               CASE WHEN bool_or(within_bounds AND applicability='unaffected') THEN 'conflict'
                    WHEN bool_or(applicability NOT IN ('affected','unaffected')
                              OR val IS NULL OR (lo IS NOT NULL AND start_key IS NULL)
                              OR (hi IS NOT NULL AND end_key IS NULL) OR (hi IS NULL AND lo IS NULL))
                        THEN 'unverified'
                    WHEN bool_or(within_bounds AND applicability='affected') THEN 'confirmed'
                    WHEN NOT bool_or(applicability='affected') THEN 'unverified'
                    ELSE 'conflict' END AS status
        FROM intervals GROUP BY internal_id,installed
    ), assessed AS MATERIALIZED (
        SELECT e.finding_id,e.internal_id,e.method,
               CASE WHEN e.method='inferred_cve_product' THEN e.cve_name END AS inferred_cve,
               CASE WHEN e.method='cve_component' AND (
                       -- A generic feed cannot overrule the product's own
                       -- version constraint, even if it mentions the product.
                       bool_or(e.method IN ('cve_product','inferred_cve_product')) OVER (PARTITION BY e.finding_id)
                       OR NOT (
                       -- Generic bulletins require an explicit affected product,
                       -- not just a mention somewhere in a link or recommendation.
                       a.components LIKE 'уязвимость в %%'
                       AND length(e.canonical)>=3 AND strpos(
                           ' '||replace(a.components,',',' ')||' ',
                           ' '||replace(e.canonical,'.',' ')||' ')>0
                    ) IS TRUE) THEN 'product_conflict'
                    WHEN v.status IN ('unverified','conflict') THEN v.status
                    WHEN e.method='cve_os_version' THEN 'release'
                    WHEN e.method='cve_os' AND e.os_family='debian' AND cardinality(r.debian)>0
                        THEN CASE WHEN split_part(e.os_token,'.',1)=ANY(r.debian) THEN 'release' ELSE 'conflict' END
                    WHEN e.method='cve_os' AND e.os_family='ubuntu' AND cardinality(r.ubuntu)>0
                        THEN CASE WHEN substring(e.os_token FROM '^[0-9]+[.][0-9]+')=ANY(r.ubuntu)
                                  THEN 'release' ELSE 'conflict' END
                    WHEN e.target='vm.microsoft.office' AND e.installed ~ '^20[0-9]{{2}}$'
                         AND e.package='vm.microsoft.office' AND cardinality(r.suite)>0
                        THEN CASE WHEN e.installed=ANY(r.suite) THEN 'release' ELSE 'conflict' END
                    WHEN e.target='vm.microsoft.office' AND e.installed ~ '^20[0-9]{{2}}$'
                         AND e.package='vm.microsoft' AND cardinality(r.standalone)>0
                        THEN CASE WHEN e.installed=ANY(r.standalone) THEN 'release' ELSE 'conflict' END
                    ELSE coalesce(v.status,'unknown') END AS version_status
        FROM eligible e
        LEFT JOIN advisory a ON a.internal_id=e.internal_id
        LEFT JOIN release_lists r ON r.internal_id=e.internal_id
        LEFT JOIN version_checks v ON v.internal_id=e.internal_id
          AND coalesce(v.installed,'')=coalesce(lower(e.installed),'')
    )
"""
