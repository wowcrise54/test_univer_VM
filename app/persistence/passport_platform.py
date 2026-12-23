"""Platform matching shared by live catalog triggers and read-only previews.

The old trigger is still imported by migration 0031. Do not change its SQL:
0071 replaces it and repairs its projection on existing installations.
"""

from .passport_cve_schema import CVE_NAME_SQL

# Package namespace first. For example, vm.microsoft.office is a product,
# not a Windows advisory. Distribution packages do not apply to other distros.
_FAMILIES = (
    ("windows", "windows|win32|win64"),
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("rhel", "red[ ._-]*hat|rhel"),
    ("centos", "centos"),
    ("rocky", "rocky"),
    ("almalinux", "alma(linux)?"),
    ("oraclelinux", "oracle[ ._-]*linux"),
    ("astra", "astra"),
    ("altlinux", "alt(linux)?"),
    ("suse", "suse|sles|opensuse"),
    ("redos", "red[ ._-]*os|redsoft"),
    ("euleros", "euleros|openeuler"),
    ("aix", "aix"),
    ("freebsd", "freebsd"),
    ("hpux", "hp[ ._-]*ux"),
    ("macos", "mac[ ._-]*os(x)?|osx"),
    ("mosos", "mosos"),
    ("msvsphere", "msvsphere"),
    ("osnova", "osnova"),
    ("sberlinux", "sberlinux"),
    ("alteros", "alteros"),
    ("mint", "linux[ ._-]*mint"),
    ("rosa", "rosa"),
    ("gaia", "gaia"),
    ("alpine", "alpine"),
    ("fedora", "fedora"),
    ("android", "android"),
)


def platform_case(expression: str) -> str:
    """Only SQL identifiers/expressions supplied by repository code are interpolated."""
    clauses = "\n".join(
        f"WHEN {expression} ~ '(^|[^a-z0-9])({pattern})([^a-z0-9]|$)' THEN '{name}'"
        for name, pattern in _FAMILIES
    )
    return f"CASE {clauses} END"


def passport_platform(alias: str) -> str:
    # Do not search raw JSON, descriptions, references or arbitrary URLs.
    # Older compact feeds sometimes supply just a short plain-text advisory.
    package = f"lower(coalesce({alias}.package_id, ''))"
    external = f"lower(coalesce({alias}.external_id, ''))"
    name = f"lower(coalesce({alias}.name, ''))"
    detail = f"{alias}.raw_detail_json"
    text = f"""CASE
        WHEN {package} ~ '^vm[.]' THEN {package}
        WHEN {external} ~ '[.]' AND {external} !~ '://' THEN split_part({external}, '.cve-', 1)
        ELSE regexp_replace({name}, '(https?://|www[.])[^[:space:]]+', '', 'g')
          || CASE WHEN octet_length({detail}) <= 160 AND {detail} !~ '[{{}}[\\]":/]' THEN ' ' || lower({detail}) ELSE '' END
        END"""
    # Evaluate the input only once, including for large TOASTed details.
    return f"""CASE WHEN starts_with({alias}.internal_id,'circl:')
                      OR starts_with({alias}.internal_id,'wazuh-cti:') THEN NULL
        ELSE (SELECT CASE
        WHEN {external} ~ '^microsoft[.]windows[.]' THEN 'windows'
        WHEN {package} = 'vm.oracle' AND {external} ~ '^oracle[.]linux[.]' THEN 'oraclelinux'
        WHEN {package} IN ('vm.microsoft','vm.suse.rancher') THEN NULL
        ELSE {platform_case('platform_label')} END
        FROM (SELECT {text} AS platform_label OFFSET 0) platform_input) END"""


SYNC_SQL = f"""
CREATE OR REPLACE FUNCTION vulnerability_passport_cves_sync() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM vulnerability_passport_cves WHERE passport_internal_id = NEW.internal_id;
    BEGIN
        INSERT INTO vulnerability_passport_cves (passport_internal_id, cve_name)
        SELECT DISTINCT NEW.internal_id, name
        FROM (
            SELECT {CVE_NAME_SQL} AS name
            FROM jsonb_array_elements(COALESCE(NULLIF(NEW.cves_json, ''), '[]')::jsonb) AS cve
        ) AS names
        WHERE name <> '';
    EXCEPTION WHEN invalid_text_representation OR invalid_parameter_value THEN
        NULL;
    END;
    INSERT INTO vulnerability_passport_os_family (passport_internal_id, os_family)
    VALUES (NEW.internal_id, {passport_platform('NEW')})
    ON CONFLICT (passport_internal_id) DO UPDATE SET os_family = EXCLUDED.os_family
    WHERE vulnerability_passport_os_family.os_family IS DISTINCT FROM EXCLUDED.os_family;
    RETURN NEW;
END
$$
"""

REFRESH_SQL = f"""
    WITH computed AS MATERIALIZED (
        SELECT p.internal_id, {passport_platform('p')} AS os_family FROM vulnerability_passports p
        WHERE p.id >= :start_id AND p.id < :end_id
    )
    INSERT INTO vulnerability_passport_os_family (passport_internal_id, os_family)
    SELECT c.internal_id, c.os_family FROM computed c
    LEFT JOIN vulnerability_passport_os_family old ON old.passport_internal_id=c.internal_id
    WHERE old.passport_internal_id IS NULL OR old.os_family IS DISTINCT FROM c.os_family
    ON CONFLICT (passport_internal_id) DO UPDATE SET os_family = EXCLUDED.os_family
    WHERE vulnerability_passport_os_family.os_family IS DISTINCT FROM EXCLUDED.os_family
"""
