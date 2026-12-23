import { Fragment, useEffect, useState } from "react";
import { api } from "../../api/client.js";
import { formatCount } from "../../shared/format.js";
import { sortRows, useTableSort } from "../../shared/table.jsx";
import { Button } from "../../shared/ui.jsx";
import { formatDateTime } from "../../shared/values.js";
import {
  AssetVulnerabilityFindingRow,
  AssetVulnerabilityTableHeader,
} from "./AssetVulnerabilityTable.jsx";

const PAGE_SIZE = 50;
const RESULT_POLL_MS = 30_000;

const skipLabels = {
  unsupported_platform: "Выпуск ОС не поддерживается",
  incomplete_inventory: "Инвентаризация неполная",
  kernel_auxiliary: "Вспомогательные пакеты ядра исключены из OSV",
  no_rule: "Нет правила для этого выпуска",
  version_not_listed: "Версия отсутствует в списке затронутых сборок, статус неизвестен",
  incompatible_build: "Не подходит сборка, архитектура или канал",
  ambiguous: "Нет однозначной оценки",
  missing_architecture: "Неизвестна архитектура",
  missing_revision: "Не подтверждена ревизия Windows",
};

const catalogLabels = {
  cvelistv5: "CVE List V5",
  osv_ubuntu: "Ubuntu OSV",
  osv_almalinux: "AlmaLinux OSV",
  osv_rocky: "Rocky Linux OSV",
  csaf_microsoft: "Microsoft CSAF",
  csaf_redhat: "Red Hat CSAF",
  csaf_suse: "SUSE CSAF",
  debian_tracker: "Debian Tracker (бюллетени CIRCL)",
};

function CirclCoverage({ result }) {
  const skipped = Object.entries(result.skip_reasons || {});
  const windows = result.platform?.[0] === "microsoft";
  const percent = result.packages
    ? (100 * result.evaluated_packages / result.packages).toLocaleString("ru-RU", {
        maximumFractionDigits: 2,
      })
    : null;
  return (
    <>
      {!windows && result.platform && percent !== null ? (
        <p>Оценено {percent} % пар «пакет — версия» хотя бы по одной CVE.</p>
      ) : null}
      {windows && result.evaluated_packages > 0 && !result.inventory_complete ? (
        <p>Проверены только явно установленные исправления KB.</p>
      ) : null}
      {skipped.length ? (
        <ul aria-label="Причины пропусков CIRCL">
          {skipped.map(([reason, count]) => (
            <li key={reason}>{skipLabels[reason] || reason} — {formatCount(count)}</li>
          ))}
        </ul>
      ) : null}
      {result.invalid_package_rows > 0 ? (
        <p>Строк без имени или версии вне расчёта — {formatCount(result.invalid_package_rows)}.</p>
      ) : null}
      {result.catalogs?.length ? (
        <details>
          <summary>Свежесть справочников CIRCL</summary>
          <ul>
            {result.catalogs.map(({ source, updated_at, rules_ready, age_hours }) => (
              <li key={source}>
                {catalogLabels[source] || source} — {updated_at ? formatDateTime(updated_at) : "дата неизвестна"}
                {age_hours != null && age_hours >= 0 ? ` · ${age_hours} ч назад` : ""}
                {rules_ready === false && (source.startsWith("osv_") || source === "csaf_microsoft")
                  ? " · индекс ожидает обновления"
                  : ""}
                {updated_at && result.checked_at && Date.parse(updated_at) > Date.parse(result.checked_at)
                  ? " · обновлён после сверки"
                  : ""}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </>
  );
}

export function AssetWazuhMatches({ assetId, onOpenPassport, source = "wazuh-cti" }) {
  const label = source === "circl" ? "CIRCL" : "Wazuh CTI";
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [page, setPage] = useState(0);
  const [expandedPackages, setExpandedPackages] = useState(new Set());
  const [sort, toggleSort] = useTableSort("cve_name");

  useEffect(() => {
    let active = true;
    let timer;

    async function load() {
      try {
        const data = await api(
          `/api/asset-cards/${encodeURIComponent(assetId)}/vulnerabilities/${source}?additional_only=true`,
        );
        if (active) {
          setResult(data);
          setError("");
        }
      } catch (err) {
        if (active) setError(err.operatorMessage || err.message);
      } finally {
        if (active) {
          setBusy(false);
          timer = setTimeout(load, RESULT_POLL_MS);
        }
      }
    }

    load();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [assetId, source]);

  const uniqueCves = new Set();
  const byPackage = new Map();
  let matchesWithoutVersions = 0;
  for (const match of result?.matches || []) {
    if (
      Array.isArray(match.rules) &&
      match.rules.length > 0 &&
      match.rules.every((versions) => Array.isArray(versions) && !versions.length)
    ) {
      matchesWithoutVersions += 1;
    }
    uniqueCves.add(match.cve);
    const key = JSON.stringify([match.package, match.version]);
    if (!byPackage.has(key)) {
      byPackage.set(key, {
        key,
        label: `${match.package} ${match.version}`,
        findings: new Map(),
      });
    }
    const passport = result.passports?.[match.passport_id];
    byPackage.get(key).findings.set(match.cve, {
      cve_name: match.cve,
      name: passport?.name || match.cve,
      cvss_score: passport?.cvss_score ?? null,
      passport_ids: [match.passport_id],
    });
  }
  const packages = sortRows([...byPackage.values()], {
    key: "label",
    direction: "asc",
  });
  const visiblePage = Math.min(
    page,
    Math.max(0, Math.ceil(packages.length / PAGE_SIZE) - 1),
  );

  function togglePackage(key) {
    setExpandedPackages((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  const noCoverage = !result?.platform || !result.evaluated_packages;
  const missingRules = result?.rules_available === false;
  const windows = result?.platform?.[0] === "microsoft";
  return (
    <section
      className="asset-vulnerability-table-shell asset-vulnerability-wazuh"
      aria-label={`Локальная проверка ${label}`}
      tabIndex={0}
    >
      {busy ? (
        <p role="status">Загружаем результаты сверки {label}…</p>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
      {result?.pending ? (
        <>
          <p role="status">Карточка ожидает фоновой сверки по {label}.</p>
          {source === "circl" ? <CirclCoverage result={result} /> : null}
        </>
      ) : null}
      {result && !result.pending ? (
        <>
          <p role="status">
            {!result.platform
              ? "Для выпуска этой ОС локальное сопоставление недоступно."
              : windows
                ? noCoverage
                  ? "Недостаточно данных для сверки сборки Windows с Microsoft CSAF."
                  : `Проверены исправления Windows по Microsoft CSAF. Дополнительных CVE: ${uniqueCves.size}.`
              : noCoverage
                ? `Не удалось оценить ни один пакет из ${result.packages}.`
                : `Проверено по локальным правилам: ${result.evaluated_packages} из ${result.packages} пакетов. Дополнительных CVE: ${uniqueCves.size}.`}
            {missingRules
              ? ` Индекс правил ${label} пуст. Требуется синхронизация.`
              : ""}
            {noCoverage && !missingRules && result.unknown_assessments > 0
              ? " Правила найдены, но по ним нельзя однозначно определить статус установленных версий."
              : ""}
            {result.platform && !result.inventory_complete
              ? windows
                ? " Для полной проверки нужны точная сборка и архитектура Windows."
                : " Инвентарь пакетов неполный."
              : ""}
            {result.unknown_assessments
              ? ` Неоднозначных проверок: ${result.unknown_assessments}.`
              : ""}
            {result.inventory_at
              ? ` Дата карточки: ${formatDateTime(result.inventory_at)}.`
              : ""}
            {result.checked_at
              ? ` Последняя сверка: ${formatDateTime(result.checked_at)}.`
              : ""}
          </p>
          {source === "circl" ? <CirclCoverage result={result} /> : null}
          {result.matches?.some((match) => match.version_basis === "pgdg_upstream") ? (
            <p role="note">
              Для PGDG проверена версия PostgreSQL. Уточните наличие перенесённых исправлений в конкретной сборке.
            </p>
          ) : null}
          {matchesWithoutVersions > 0 ? (
            <p role="note">
              Совпадений без ограничения по версии пакета:{" "}
              {formatCount(matchesWithoutVersions)} из{" "}
              {formatCount(result.matches.length)}. Для них источник указал
              статус пакета без диапазона версий.
              {result.platform?.[0] === "redhat"
                ? " Для CentOS 7 используются правила Red Hat Enterprise Linux 7. Проверьте применимость к установленной сборке."
                : ""}
            </p>
          ) : null}
          <table className="asset-vulnerability-table">
            <AssetVulnerabilityTableHeader sort={sort} onSort={toggleSort} />
            <tbody>
              {packages.length ? (
                packages
                  .slice(visiblePage * PAGE_SIZE, (visiblePage + 1) * PAGE_SIZE)
                  .map(({ key, label, findings }) => {
                    const expanded = expandedPackages.has(key);
                    return (
                      <Fragment key={key}>
                        <tr className="asset-vulnerability-group">
                          <td colSpan={3}>
                            <button
                              type="button"
                              className="asset-vulnerability-toggle"
                              aria-expanded={expanded}
                              onClick={() => togglePackage(key)}
                            >
                              <span
                                className="asset-vulnerability-caret"
                                aria-hidden="true"
                              >
                                {expanded ? "⌄" : "›"}
                              </span>
                              <span>{label}</span>
                              <small>{formatCount(findings.size)} CVE</small>
                            </button>
                          </td>
                        </tr>
                        {expanded &&
                          sortRows([...findings.values()], sort, {
                            cvss_score: (finding) =>
                              finding.cvss_score === null
                                ? null
                                : Number(finding.cvss_score),
                          }).map((finding) => (
                            <AssetVulnerabilityFindingRow
                              key={finding.cve_name}
                              finding={finding}
                              onOpenPassport={onOpenPassport}
                            />
                          ))}
                      </Fragment>
                    );
                  })
              ) : (
                <tr>
                  <td colSpan={3} className="empty-cell">
                    {noCoverage || missingRules
                      ? "Недостаточно данных для оценки уязвимостей."
                      : windows
                        ? "Среди проверенных обновлений Windows дополнительных совпадений нет."
                        : `Среди проверенных пакетов дополнительных уязвимостей ${label} не найдено.`}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          {packages.length > PAGE_SIZE ? (
            <div>
              <Button
                disabled={visiblePage === 0}
                onClick={() => setPage(visiblePage - 1)}
              >
                Назад
              </Button>
              <Button
                disabled={(visiblePage + 1) * PAGE_SIZE >= packages.length}
                onClick={() => setPage(visiblePage + 1)}
              >
                Далее
              </Button>
            </div>
          ) : null}
        </>
      ) : null}
    </section>
  );
}
