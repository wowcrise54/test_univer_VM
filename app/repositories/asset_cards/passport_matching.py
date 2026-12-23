"""Set-based native passport matching for previews and all writers.

The SQL only uses catalog and finding inputs present before the evidence
migration. In particular it never trusts historical OS labels derived from URLs.
"""

from __future__ import annotations

from ...domain.passport_products import PRODUCTS
from ...persistence.passport_platform import passport_platform, platform_case
from .passport_versions import VERSION_CTES


def _aliases() -> str:
    # Only the versioned domain vocabulary is embedded in the query.
    rows = []
    for item in PRODUCTS:
        eos = item.eos
        if eos and not eos.lower().endswith("-eos"):
            eos += "-EoS"
        for label in (item.label, *item.aliases):
            values = [label.lower(), item.label.lower(), "vm." + item.package, "EolEos." + eos if eos else ""]
            rows.append("(" + ",".join("'" + s.replace("'", "''") + "'" for s in values) + ")")
    return ",\n".join(rows)


_ALIASES = _aliases()
_BDU = "BDU[_: -]([0-9]{4}-[0-9]+)"
# Strip a trailing release, not digits embedded in a name (7-Zip, 1C, PDF24).
_RELEASE = r"[[:space:]]+v?([0-9][0-9a-z.+:~-]*)([[:space:]]|$)"


def _product(label: str) -> str:
    return rf"lower(trim(regexp_replace({label}, '[[:space:]]+v?[0-9][0-9a-z.+:~-]*([[:space:]].*)?$', '', 'i')))"


def _inputs(scope_sql: str) -> str:
    return rf"""
    WITH scoped_finding AS MATERIALIZED (
        SELECT finding.id, finding.asset_id, finding.group_id, finding.name, finding.severity,
               nullif(trim(finding.vulnerability_id),'') AS vulnerability_id,
               nullif(upper(trim(finding.cve_name)), '') AS cve_name,
               finding.vulnerability_json::jsonb AS doc
        FROM asset_card_vulnerabilities finding
        WHERE {scope_sql}
    ), aliases(label, canonical, package, eos) AS (VALUES {_ALIASES}),
    groups AS NOT MATERIALIZED (
        SELECT g.id, g.source_type, g.name,
               g.group_json::jsonb->>'image_os_name' AS image_os_name,
               g.group_json::jsonb->>'image_os_version' AS image_os_version,
               {_product('g.name')} AS product,
               substring(lower(g.name) FROM '{_RELEASE}') AS release
        FROM asset_card_vulnerability_groups g
    ), facts AS MATERIALIZED (
        SELECT f.id AS finding_id, f.asset_id, f.vulnerability_id, f.name, f.severity,
               coalesce(CASE WHEN f.cve_name !~ '{_BDU}' THEN f.cve_name END,
                        substring(upper(f.name) FROM 'CVE-[0-9]{{4}}-[0-9]{{4,}}')) AS cve,
               coalesce(substring(replace(upper(f.name),'БДУ','BDU') FROM '{_BDU}'),
                        substring(f.cve_name FROM '{_BDU}')) AS bdu,
               nullif(trim(f.doc->>'vulnerability_kb'), '') AS kb,
               g.source_type,
               lower(CASE WHEN g.source_type='docker' THEN
                     coalesce(nullif(g.image_os_name,''), f.doc#>>'{{docker_image,image_os_name}}')
                     ELSE coalesce(nullif(g.image_os_name,''), card.os_name) END) AS os_name,
               CASE WHEN g.source_type='docker' THEN
                     coalesce(nullif(g.image_os_version,''), f.doc#>>'{{docker_image,image_os_version}}')
                     ELSE coalesce(nullif(g.image_os_version,''), card.os_version) END AS os_version,
               CASE WHEN g.source_type='docker' THEN lower(nullif(f.doc->>'package_name',''))
                    ELSE coalesce(nullif(g.product,''), lower(nullif(f.doc->>'package_name',''))) END AS product,
               coalesce(nullif(f.doc->>'package_version',''),
                        CASE WHEN g.source_type<>'docker' THEN g.release END) AS installed,
               nullif(regexp_replace(lower(trim(coalesce(f.doc->>'vendor', f.doc->>'manufacturer'))),
                                     '[ ,]+(inc[.]?|llc|ltd[.]?|corporation|corp[.]?)$', ''),'') AS vendor
        FROM scoped_finding f JOIN groups g ON g.id=f.group_id
        JOIN asset_cards card ON card.asset_id=f.asset_id
    ), missing_cves AS MATERIALIZED (
        -- Use original scan evidence only. A single ID with contradictory
        -- CVEs is never inferred, even if a majority of hosts agree.
        SELECT f.vulnerability_id, min(upper(trim(f.cve_name))) AS inferred,
               CASE WHEN count(DISTINCT f.asset_id)=1 THEN min(f.asset_id) END AS sole_source,
               min({_product("g.name")}) AS product
        FROM asset_card_vulnerabilities f JOIN asset_card_vulnerability_groups g ON g.id=f.group_id
        WHERE f.vulnerability_id IN (
            SELECT vulnerability_id FROM facts WHERE cve IS NULL AND bdu IS NULL AND kb IS NULL
              AND nullif(name,'') IS NULL
              AND product IS NOT NULL AND source_type='software' AND vulnerability_id IS NOT NULL
        ) AND nullif(trim(f.cve_name),'') IS NOT NULL AND g.source_type='software'
        GROUP BY f.vulnerability_id
        HAVING count(DISTINCT upper(trim(f.cve_name)))=1 AND count(DISTINCT {_product("g.name")})=1
           AND min(upper(trim(f.cve_name))) ~ '^CVE-[0-9]{{4}}-[0-9]{{4,}}$'
    ), finding_context AS MATERIALIZED (
        SELECT f.*, coalesce(f.cve, m.inferred) AS cve_name,
               coalesce(a.canonical,f.product) AS canonical, a.package AS target,
               CASE WHEN f.name ~* '(неподдерживаемая версия|конец поддержки|end.of.(life|support)|unsupported version|\m(eol|eos)\M)'
                    THEN coalesce(nullif(a.eos,''), CASE WHEN f.product ~ '^[[:alnum:]][[:alnum:] ._-]{{2,100}}$'
                         THEN 'EolEos.'||regexp_replace(f.product,'[[:space:]]+','-','g')||'-EoS' END)
               END AS eos_key,
               {platform_case('f.os_name')} AS os_family,
               substring(coalesce(nullif(f.os_version,''),f.os_name) FROM '[0-9]+(?:[.][0-9]+)*') AS os_token
        FROM facts f LEFT JOIN aliases a ON a.label=f.product
        LEFT JOIN missing_cves m ON m.vulnerability_id=f.vulnerability_id AND m.product=f.product
           AND m.sole_source IS DISTINCT FROM f.asset_id
           AND f.cve IS NULL AND nullif(f.name,'') IS NULL AND f.source_type='software'
    ), exact AS MATERIALIZED (
        SELECT f.finding_id, p.internal_id
        FROM finding_context f JOIN LATERAL (
            SELECT internal_id FROM vulnerability_passports WHERE internal_id=f.vulnerability_id OFFSET 0
        ) p ON true
    ), fallback AS MATERIALIZED (
        SELECT f.* FROM finding_context f
        WHERE NOT EXISTS (SELECT FROM exact e WHERE e.finding_id=f.finding_id)
    ), bdu_matches AS MATERIALIZED (
        SELECT b.bdu, candidate.internal_id FROM
            (SELECT DISTINCT bdu FROM fallback WHERE bdu IS NOT NULL) b
        CROSS JOIN LATERAL (
            SELECT internal_id FROM vulnerability_passports
            WHERE external_id IS NOT NULL AND upper(external_id) LIKE '%%BDU%%'
              AND substring(upper(external_id) FROM '{_BDU}')=b.bdu
              AND external_id ILIKE '%%BDU_' || b.bdu
            UNION
            SELECT internal_id FROM vulnerability_passports WHERE name='Уязвимость BDU:' || b.bdu
        ) candidate
    ), keys AS MATERIALIZED (
        SELECT finding_id, internal_id, 'vulner_id' AS anchor FROM exact
        UNION ALL
        SELECT f.finding_id, p.internal_id, 'kb'
        FROM fallback f JOIN LATERAL (
            SELECT internal_id FROM vulnerability_passports WHERE external_id=f.kb OFFSET 0
        ) p ON true
        WHERE f.kb IS NOT NULL
        UNION ALL
        SELECT f.finding_id, p.internal_id, 'eol'
        FROM fallback f JOIN vulnerability_passports p
          ON p.package_id='vm.eoleos' AND lower(p.external_id)=lower(f.eos_key)
        WHERE f.kb IS NULL AND f.eos_key IS NOT NULL
        UNION ALL
        SELECT f.finding_id, p.internal_id, 'bdu'
        FROM fallback f JOIN bdu_matches p ON p.bdu=f.bdu WHERE f.kb IS NULL
        UNION ALL
        SELECT f.finding_id, p.internal_id, 'title'
        FROM fallback f JOIN vulnerability_passports p ON p.name=f.name
        WHERE f.cve_name IS NULL AND f.kb IS NULL AND f.bdu IS NULL AND f.eos_key IS NULL
          AND f.target IS NOT NULL AND f.name ~* '^(уязвимость в |vulnerability in )'
        UNION ALL
        SELECT f.finding_id, c.passport_internal_id, 'cve'
        FROM fallback f JOIN vulnerability_passport_cves c ON c.cve_name=f.cve_name
        WHERE f.kb IS NULL AND f.bdu IS NULL AND f.eos_key IS NULL
          AND f.cve_name IS NOT NULL AND c.passport_internal_id NOT LIKE 'wazuh-cti:%%'
          AND c.passport_internal_id NOT LIKE 'circl:%%'
    )
    """


def _profiles() -> str:
    return rf"""
    , passports AS MATERIALIZED (
        SELECT p.internal_id, p.external_id, p.name,
               coalesce(lower(nullif(trim(p.package_id),'')),
                        'vm.' || substring(lower(p.external_id) FROM '^(.+)[.](?:cve-|bdu[_:])')) AS package,
               lower(coalesce(p.external_id,'')) AS external,
               {passport_platform('p')} AS os_family,
               nullif(regexp_replace(lower(CASE WHEN p.package_id LIKE 'vm.%%' THEN split_part(p.package_id,'.',2)
                   ELSE split_part(p.external_id,'.',1) END), '[^a-z0-9]', '', 'g'),'') AS vendor
        FROM vulnerability_passports p
        JOIN (SELECT DISTINCT internal_id FROM keys) k ON k.internal_id=p.internal_id
        WHERE p.internal_id NOT LIKE 'wazuh-cti:%%' AND p.internal_id NOT LIKE 'circl:%%'
    ), keyed AS MATERIALIZED (
        -- Bind each passport to its candidate IDs before comparing OS labels.
        -- Otherwise PG16 can first join every finding to every compatible OS.
        SELECT k.finding_id, k.anchor, p.* FROM keys k JOIN passports p USING(internal_id)
    ), compatible AS MATERIALIZED (
        SELECT passport.finding_id, passport.internal_id, passport.anchor, finding.cve, finding.cve_name, finding.target,
               finding.installed, finding.source_type, finding.canonical, finding.product,
               finding.os_family AS finding_os, finding.os_token,
               passport.package, passport.external_id, passport.os_family,
               passport.os_family = finding.os_family AS same_os,
               CASE
                 WHEN passport.package='vm.microsoft' AND passport.external ~ '^microsoft[.]microsoft_[.]net_framework[.]'
                      THEN finding.target='vm.microsoft.net_framework'
                 WHEN passport.package='vm.microsoft' AND passport.external LIKE 'microsoft.microsoft_%%'
                      THEN replace(split_part(passport.external,'.',2),'_', ' ')=finding.product
                 WHEN passport.package='vm.microsoft' AND passport.external LIKE 'microsoft.windows.%%'
                      THEN finding.source_type='os' AND finding.os_family='windows'
                 WHEN passport.package='vm.microsoft.office'
                      THEN finding.target='vm.microsoft.office'
                 WHEN finding.target='vm.python_software_foundation.python' AND finding.name ILIKE '%%в Python пакете%%'
                      THEN passport.package='vm.python_software_foundation.pythonpackage'
                           AND lower(passport.name)=lower(finding.name)
                 WHEN finding.target IS NOT NULL THEN passport.package=finding.target
                 WHEN finding.product IS NOT NULL AND passport.package IS NOT NULL
                      THEN regexp_replace(finding.product, '[^a-z0-9+]', '', 'g') IN (
                        regexp_replace(regexp_replace(passport.package,'^vm[.]',''), '[^a-z0-9+]', '', 'g'),
                        regexp_replace(regexp_replace(passport.package,'^.*[.]',''), '[^a-z0-9+]', '', 'g')
                      ) AND length(finding.product)>=3
                 ELSE false END AS product_match,
               CASE WHEN passport.os_family=finding.os_family AND passport.name ~ '[0-9]'
                    THEN substring(lower(passport.name) FROM
                        ('(?:^|[^a-z0-9])' || passport.os_family || '[ _-]+([0-9]+(?:[.][0-9]+)*)'))
               END AS release,
               ((passport.os_family IS NULL OR passport.os_family = finding.os_family
            OR (finding.os_family IS NULL AND passport.anchor IN ('kb','vulner_id')))
          AND (finding.kb IS NULL OR passport.external_id=finding.kb)
          AND (finding.vendor IS NULL OR passport.vendor IS NULL OR passport.os_family IS NOT NULL
            OR passport.anchor='eol'
            OR regexp_replace(finding.vendor, '[^a-z0-9]', '', 'g')=passport.vendor)
          AND (passport.anchor='cve' OR finding.cve_name IS NULL
            OR NOT EXISTS (SELECT FROM vulnerability_passport_cves c WHERE c.passport_internal_id=passport.internal_id)
            OR EXISTS (SELECT FROM vulnerability_passport_cves c
                       WHERE c.passport_internal_id=passport.internal_id AND c.cve_name=finding.cve_name))) AS compatible_key
        FROM keyed passport
        JOIN finding_context finding ON finding.finding_id=passport.finding_id
    ), plausible AS MATERIALIZED (
        SELECT c.*,
               CASE
                 WHEN c.compatible_key IS NOT TRUE THEN NULL
                 WHEN c.release IS NOT NULL AND c.os_token IS NOT NULL
                      AND NOT starts_with(c.os_token||'.', c.release||'.') THEN NULL
                 WHEN c.anchor IN ('vulner_id','kb') AND c.source_type='software'
                      AND c.target IS NOT NULL AND c.product_match IS NOT TRUE
                      AND c.package LIKE 'vm.%%' AND c.package NOT IN
                          ('vm.eoleos','vm.webengine','vm.webengine.part2','vm.nvd_expertise')
                      AND c.os_family IS NULL THEN NULL
                 WHEN c.anchor='vulner_id' THEN 'vulner_id'
                 WHEN c.anchor='kb' THEN CASE WHEN c.source_type='docker' THEN 'docker_kb' ELSE 'external_key' END
                 WHEN c.anchor='eol' THEN 'eol_product'
                 WHEN c.anchor='bdu' AND c.product_match THEN 'bdu_product'
                 WHEN c.anchor='title' AND c.product_match THEN 'title_product'
                 WHEN c.anchor<>'cve' THEN NULL
                 WHEN c.product_match AND c.cve IS NULL THEN 'inferred_cve_product'
                 WHEN c.product_match AND c.source_type<>'os' THEN 'cve_product'
                 WHEN c.same_os AND (c.source_type IN ('os','host','docker')
                      OR (c.target IS NULL AND c.finding_os<>'windows'))
                    THEN CASE WHEN c.release IS NOT NULL AND c.os_token IS NOT NULL
                              THEN 'cve_os_version' ELSE 'cve_os' END
                 WHEN c.package IN ('vm.webengine','vm.webengine.part2','vm.nvd_expertise')
                      AND c.canonical IS NOT NULL THEN 'cve_component'
                 WHEN c.os_family IS NULL AND c.product IS NULL
                      AND coalesce(c.package,'') NOT LIKE 'vm.%%' THEN 'cve_generic'
               END AS method
        FROM compatible c
    ), eligible AS MATERIALIZED (
        SELECT * FROM plausible WHERE method IS NOT NULL
    )
    """


def matching_sql(scope_sql: str) -> str:
    return _inputs(scope_sql) + _profiles() + VERSION_CTES + r"""
    , scored AS (
        SELECT finding_id,internal_id,method AS match_method,version_status,inferred_cve,
            CASE method
                WHEN 'vulner_id' THEN 1000 WHEN 'docker_kb' THEN 950 WHEN 'external_key' THEN 950
                WHEN 'bdu_product' THEN 900 WHEN 'eol_product' THEN 850
                WHEN 'title_product' THEN 800
                WHEN 'cve_product' THEN 750 WHEN 'inferred_cve_product' THEN 700
                WHEN 'cve_os_version' THEN 600 WHEN 'cve_os' THEN 550
                WHEN 'cve_component' THEN 400 ELSE 100
            END + CASE version_status WHEN 'confirmed' THEN 20 WHEN 'release' THEN 10 ELSE 0 END AS score
        FROM assessed WHERE version_status IN ('confirmed','release','unknown')
    ), ranked AS (
        SELECT *, ROW_NUMBER() OVER (PARTITION BY finding_id ORDER BY score DESC,internal_id) AS position,
               lead(score) OVER (PARTITION BY finding_id ORDER BY score DESC,internal_id) AS next_score
        FROM scored
    ), winners AS MATERIALIZED (
        SELECT finding_id,internal_id,match_method,version_status,inferred_cve,
               CASE WHEN match_method IN ('vulner_id','docker_kb','external_key','bdu_product') THEN 'high'
                    WHEN match_method='cve_product' AND version_status='confirmed' THEN 'high'
                    WHEN match_method='cve_generic' THEN 'low'
                    ELSE 'medium' END AS match_confidence
        FROM ranked WHERE position=1 AND score IS DISTINCT FROM next_score
    )
    """
