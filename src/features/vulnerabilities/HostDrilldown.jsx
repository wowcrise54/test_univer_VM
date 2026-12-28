import { QueryError } from "./QueryState.jsx";
import { remediationStatusLabel, severityLabel } from "../../shared/labels.js";
import { PassportModal } from "../passports/PassportCard.jsx";
import { formatCount, formatDate } from "../../shared/format.js";
import { SortableHeader } from "../../shared/table.jsx";
import { Button } from "../../shared/ui.jsx";
import {
  Pagination,
  SeverityBadge,
  VulnerabilitySourceBadge,
  VulnerabilityComponent,
} from "./VulnerabilityCells.jsx";
import {
  vulnerabilityLabel,
  hostLabel,
  remediationStartLabel,
  formatScore,
  formatSources,
  isDockerVulnerability,
  formatList,
} from "./vulnerabilityPresentation.js";

export function HostDrilldown({
  selected,
  rows,
  total,
  offset,
  sort,
  pending,
  fetching,
  error,
  headingRef,
  canReadRemediation,
  canManageRemediation,
  canManageAssetGroups,
  assetGroupBusy,
  remediationBusyAssetId,
  onRetry,
  onSort,
  onPage,
  onClose,
  onOpenPassport,
  onOpenFinding,
  onStartRemediation,
  onCreateAssetGroup,
}) {
  const label = vulnerabilityLabel(selected);
  const hasPassport = Boolean(selected.passports?.[0]?.internal_id);
  return (
    <section className="host-drilldown" aria-labelledby="host-drilldown-title">
      <div className="vulnerability-section-heading">
        <div>
          <h3 id="host-drilldown-title" ref={headingRef} tabIndex="-1">
            Хосты с уязвимостью «{label}»
          </h3>
          <p>
            {[selected.cve, severityLabel(selected.severity)]
              .filter(Boolean)
              .join(" · ")}
          </p>
        </div>
        <div className="host-drilldown__actions">
          {canManageAssetGroups ? (
            <Button busy={assetGroupBusy} onClick={onCreateAssetGroup}>
              Создать группу
            </Button>
          ) : null}
          {hasPassport ? (
            <Button
              variant="secondary"
              onClick={() => onOpenPassport(selected)}
            >
              Открыть паспорт
            </Button>
          ) : null}
          <Button variant="ghost" onClick={onClose}>
            Закрыть
          </Button>
        </div>
      </div>
      <div className="host-drilldown__summary">
        <article>
          <span>Идентификатор</span>
          <strong>{selected.vulnerability_id || selected.cve || "—"}</strong>
        </article>
        <article>
          <span>Критичность</span>
          <SeverityBadge value={selected.severity} />
        </article>
        <article>
          <span>Затронуто хостов</span>
          <strong>{formatCount(selected.affected_hosts ?? total)}</strong>
        </article>
        <article>
          <span>Находки</span>
          <strong>{formatCount(selected.findings)}</strong>
        </article>
        <article>
          <span>Паспорт</span>
          <strong>{hasPassport ? "Сопоставлен" : "Не сопоставлен"}</strong>
        </article>
      </div>
      {error ? (
        <QueryError
          title="Не удалось загрузить хосты"
          error={error}
          retryLabel="Повторить загрузку хостов"
          onRetry={onRetry}
        />
      ) : null}
      <div className="table-shell vulnerability-table-shell">
        <table className="vulnerability-table vulnerability-host-table action-table">
          <caption className="vulnerability-sr-only">
            Хосты, затронутые выбранной уязвимостью
          </caption>
          <thead>
            <tr>
              <SortableHeader column="display_name" sort={sort} onSort={onSort}>
                Хост
              </SortableHeader>
              <th>IP / FQDN</th>
              <th>ОС</th>
              <SortableHeader column="severity" sort={sort} onSort={onSort}>
                Критичность
              </SortableHeader>
              <SortableHeader
                column="cvss_score"
                sort={sort}
                onSort={onSort}
                initialDirection="desc"
              >
                Макс. CVSS
              </SortableHeader>
              <SortableHeader
                column="findings"
                sort={sort}
                onSort={onSort}
                initialDirection="desc"
              >
                Находки
              </SortableHeader>
              <th>Объекты</th>
              <th>Тип</th>
              <th>Контейнер / компонент</th>
              <SortableHeader
                column="last_seen"
                sort={sort}
                onSort={onSort}
                initialDirection="desc"
              >
                Обновлено
              </SortableHeader>
              <th>Действия</th>
            </tr>
          </thead>
          <tbody>
            {pending ? (
              <tr>
                <td colSpan={11} className="empty-cell">
                  Загрузка…
                </td>
              </tr>
            ) : rows.length ? (
              rows.map((row, index) => (
                <tr key={`${row.asset_id || hostLabel(row)}-${index}`}>
                  <td>
                    <button
                      type="button"
                      className="vulnerability-host-link"
                      onClick={() => onOpenFinding(row)}
                    >
                      {hostLabel(row)}
                    </button>
                    {row.asset_id ? <code>{row.asset_id}</code> : null}
                  </td>
                  <td data-label="IP / FQDN">
                    <span>{row.ip_address || "—"}</span>
                    <small>{row.fqdn || ""}</small>
                  </td>
                  <td data-label="ОС">
                    <span>{row.os_name || "—"}</span>
                    <small>{row.os_version || ""}</small>
                  </td>
                  <td>
                    <SeverityBadge value={row.severity} />
                  </td>
                  <td data-label="Макс. CVSS">
                    {formatScore(row.max_cvss ?? row.cvss_score)}
                  </td>
                  <td data-label="Находки">{formatCount(row.finding_count)}</td>
                  <td data-label="Объекты">{formatList(row.objects)}</td>
                  <td data-label="Тип">
                    <VulnerabilitySourceBadge sources={row.sources} />
                  </td>
                  <td data-label="Контейнер / компонент">
                    <VulnerabilityComponent row={row} />
                  </td>
                  <td data-label="Обновлено">{formatDate(row.last_seen)}</td>
                  <td>
                    <HostRemediationActions
                      row={row}
                      compact
                      canRead={canReadRemediation}
                      canManage={canManageRemediation}
                      busy={remediationBusyAssetId === row.asset_id}
                      onOpenFinding={() => onOpenFinding(row)}
                      onStart={() => onStartRemediation(row)}
                    />
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={11} className="empty-cell">
                  Для выбранной уязвимости хосты не найдены.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {fetching && !pending ? (
        <span className="vulnerability-fetching" role="status">
          Обновляю хосты…
        </span>
      ) : null}
      <Pagination
        label="Хосты"
        offset={offset}
        total={total}
        disabled={fetching}
        onPage={onPage}
      />
    </section>
  );
}

export function HostFindingModal({
  selected,
  row,
  canReadRemediation,
  canManageRemediation,
  busy,
  onStartRemediation,
  onClose,
}) {
  const remediation = row.remediation;
  return (
    <PassportModal
      title="Уязвимость на хосте"
      className="asset-modal host-finding-modal"
      overlayClassName="asset-modal-overlay"
      closeLabel="Закрыть"
      onClose={onClose}
    >
      <article className="host-finding-card">
        <header>
          <div>
            <h3>{vulnerabilityLabel(selected)}</h3>
            {row.finding_id ? <p>Находка #{row.finding_id}</p> : null}
            <p>
              {hostLabel(row)} ·{" "}
              {row.ip_address || row.fqdn || "адрес не указан"}
            </p>
          </div>
          <SeverityBadge value={row.severity || selected?.severity} />
        </header>

        <div className="host-finding-card__facts">
          <div>
            <span>Идентификатор</span>
            <strong>
              {selected?.cve || selected?.vulnerability_id || "—"}
            </strong>
          </div>
          <div>
            <span>CVSS</span>
            <strong>{formatScore(row.max_cvss ?? row.cvss_score)}</strong>
          </div>
          <div>
            <span>Находки на хосте</span>
            <strong>{formatCount(row.finding_count)}</strong>
          </div>
          <div>
            <span>Последнее обновление</span>
            <strong>{formatDate(row.last_seen)}</strong>
          </div>
        </div>

        <div className="host-finding-card__details">
          <section>
            <h4>Затронутые объекты</h4>
            <p>{formatList(row.objects)}</p>
          </section>
          <section>
            <h4>Источники</h4>
            <p>{formatSources(row.sources)}</p>
          </section>
          {isDockerVulnerability(row) ? (
            <section>
              <h4>Docker-контейнеры</h4>
              <VulnerabilityComponent row={row} />
            </section>
          ) : null}
          <section>
            <h4>Операционная система</h4>
            <p>
              {[row.os_name, row.os_version].filter(Boolean).join(" ") || "—"}
            </p>
          </section>
        </div>

        {canReadRemediation ? (
          <section className="host-finding-card__remediation">
            <div>
              <span>Задача устранения</span>
              <RemediationStatus status={remediation?.status} />
            </div>
            <dl>
              <div>
                <dt>Ответственный</dt>
                <dd>{remediation?.assignee || "Не назначен"}</dd>
              </div>
              <div>
                <dt>Срок</dt>
                <dd>
                  {formatDate(remediation?.due_at)}
                  {remediation?.overdue ? " · просрочен" : ""}
                </dd>
              </div>
            </dl>
          </section>
        ) : null}

        <div className="host-finding-card__actions">
          <a
            className="button secondary"
            href={`/asset-cards?asset=${encodeURIComponent(row.asset_id)}`}
          >
            Карточка актива
          </a>
          {canReadRemediation && remediation?.case_id ? (
            <a
              className="button secondary"
              href={`/remediation?case=${encodeURIComponent(
                remediation.case_id,
              )}`}
            >
              Открыть задачу
            </a>
          ) : null}
          {canManageRemediation && remediation?.status !== "in_progress" ? (
            <Button busy={busy} onClick={() => onStartRemediation(row)}>
              {remediationStartLabel(remediation?.status)}
            </Button>
          ) : null}
        </div>
        {!canManageRemediation ? (
          <small className="host-finding-card__permission">
            Нет прав на устранение.
          </small>
        ) : null}
      </article>
    </PassportModal>
  );
}

function HostRemediationActions({
  row,
  compact = false,
  canRead,
  canManage,
  busy,
  onOpenFinding,
  onStart,
}) {
  const remediation = row.remediation;
  return (
    <div
      className={`host-remediation-actions ${
        compact ? "host-remediation-actions--compact" : ""
      }`}
    >
      {canRead ? <RemediationStatus status={remediation?.status} /> : null}
      <Button
        variant="tiny"
        aria-label={`Открыть находку на хосте ${hostLabel(row)}`}
        onClick={onOpenFinding}
      >
        Открыть находку
      </Button>
      {canManage && remediation?.status !== "in_progress" ? (
        <Button
          variant="secondary"
          busy={busy}
          aria-label={`${remediationStartLabel(
            remediation?.status,
          )} на хосте ${hostLabel(row)}`}
          onClick={onStart}
        >
          {remediationStartLabel(remediation?.status)}
        </Button>
      ) : null}
      {canRead && remediation?.case_id ? (
        <a
          className="button tiny"
          aria-label={`Открыть задачу на хосте ${hostLabel(row)}`}
          href={`/remediation?case=${encodeURIComponent(remediation.case_id)}`}
        >
          Открыть задачу
        </a>
      ) : null}
    </div>
  );
}

export function RemediationStatus({ status }) {
  const normalized = status || "missing";
  return (
    <span
      className={`remediation-status remediation-status--${normalized.replaceAll(
        "_",
        "-",
      )}`}
    >
      {remediationStatusLabel(status)}
    </span>
  );
}
