"""Load and cache the public Wazuh CTI record for a single local CVE passport."""

import re
from typing import Any

import requests

from ..domain.errors import NotFound, ServiceError
from ..http_compat import legacy_http
from ..repositories.passports.wazuh_cti import save_detail
from .wazuh_asset_match import PackageRule, extract_rules

PASSPORT_ID = re.compile(r"wazuh-cti:(CVE-[0-9]{4}-[0-9]{4,})")


class TransientWazuhError(ServiceError):
    """A transport or upstream HTTP failure eligible for a retry."""


def load_passport(passport_id: str, *, session: requests.Session | None = None) -> dict[str, Any]:
    match = PASSPORT_ID.fullmatch(passport_id)
    if not match:
        raise NotFound("Паспорт Wazuh CTI не найден.")
    cve = match[1]
    url = f"https://cti.wazuh.com/vulnerabilities/cves/{cve}"
    try:
        get = session.get if session is not None else requests.get
        response = get(f"{url}/json5", timeout=(3, 10), allow_redirects=False)
        response.raise_for_status()
        record = response.json()
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else None
        if status == 404:
            raise NotFound(f"{cve} отсутствует в Wazuh CTI.") from exc
        if status == 429:
            raise ServiceError(status_code=429, detail="Wazuh CTI ограничил частоту запросов.") from exc
        if status in (408, 500, 502, 503, 504):
            raise TransientWazuhError(status_code=502, detail=f"Wazuh CTI вернул HTTP {status}.") from exc
        raise ServiceError(status_code=502, detail="Wazuh CTI временно недоступен.") from exc
    except (requests.Timeout, requests.ConnectionError, requests.exceptions.ChunkedEncodingError) as exc:
        raise TransientWazuhError(status_code=502, detail="Сбой соединения с Wazuh CTI.") from exc
    except (requests.RequestException, ValueError) as exc:
        raise ServiceError(status_code=502, detail="Не удалось загрузить запись Wazuh CTI.") from exc

    parsed = summarize_record(cve, record)
    assert parsed is not None
    saved = save_detail(passport_id, *parsed)
    if saved is None:
        raise NotFound("Паспорт Wazuh CTI не найден.")
    return saved


refresh_passport = legacy_http(load_passport)


def summarize_record(
    cve: str, record: Any, *, require_rules: bool = False,
) -> tuple[dict[str, Any], list[PackageRule]] | None:
    url = f"https://cti.wazuh.com/vulnerabilities/cves/{cve}"
    metadata = record.get("cveMetadata") if isinstance(record, dict) else None
    containers = record.get("containers") if isinstance(record, dict) else None
    if not isinstance(metadata, dict) or metadata.get("cveId") != cve or not isinstance(containers, dict):
        raise ServiceError(status_code=502, detail="Wazuh CTI вернул некорректную запись CVE.")
    adp = containers.get("adp")
    providers = [containers.get("cna"), *(adp if isinstance(adp, list) else [])]
    rules = extract_rules(providers)
    if require_rules and not rules:
        return None
    descriptions = []
    scores = []
    references: dict[str, None] = {}
    for provider in providers:
        if not isinstance(provider, dict):
            continue
        for reference in provider.get("references") or []:
            link = reference.get("url") if isinstance(reference, dict) else None
            if isinstance(link, str) and link.lower().startswith(("https://", "http://")):
                references[link] = None
        for item in provider.get("descriptions") or []:
            if isinstance(item, dict) and isinstance(item.get("value"), str):
                descriptions.append(item)
        for metric in provider.get("metrics") or []:
            if not isinstance(metric, dict):
                continue
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                score = metric.get(key)
                if isinstance(score, dict) and type(score.get("baseScore")) in (float, int):
                    scores.append({
                        "version": score.get("version") or key.removeprefix("cvssV").replace("_", "."),
                        **{field: score[field] for field in ("baseScore", "baseSeverity", "vectorString") if field in score},
                    })
    cvss = max(scores, key=lambda score: score["baseScore"], default={})
    description = next(
        (item["value"] for item in descriptions if item.get("lang") == "en"),
        descriptions[0]["value"] if descriptions else None,
    )
    return {
        "source": "wazuh-cti",
        "url": url,
        "cves": [cve],
        "description": description,
        "severity": cvss.get("baseSeverity"),
        "score": cvss.get("baseScore"),
        "cvss": scores,
        "publishedAt": metadata.get("datePublished"),
        "references": list(references),
        "rules_indexed": True,
        "rules_count": len(rules),
    }, rules
