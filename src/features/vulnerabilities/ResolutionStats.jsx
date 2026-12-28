import { RESOLUTION_PERIODS, formatTrendDate } from "./RiskTrendSection.jsx";
import { EmptyState, LoadingState, QueryError } from "./QueryState.jsx";
import { formatCount, formatDate } from "../../shared/format.js";
import { RemediationStatus } from "./HostDrilldown.jsx";
import { SeverityBadge } from "./VulnerabilityCells.jsx";
import {
  hostLabel,
  formatScore,
  barWidth,
} from "./vulnerabilityPresentation.js";

export function ResolutionStats({ query, periodDays, onPeriodChange }) {
  const data = query.data || {};
  const severityRows = data.by_severity || [];
  const trend = data.trend || [];
  const recent = data.recent || [];
  const maximumSeverity = Math.max(
    0,
    ...severityRows.map((row) =>
      Number(row.confirmed_resolutions ?? row.resolved_cases ?? 0),
    ),
  );
  const maximumTrend = Math.max(
    0,
    ...trend.map((row) =>
      Number(row.confirmed_resolutions ?? row.resolved_cases ?? 0),
    ),
  );

  return (
    <section
      className="resolution-stats"
      aria-labelledby="resolution-stats-title"
    >
      <header className="resolution-stats__header">
        <div>
          <h3 id="resolution-stats-title">Подтверждённые устранения</h3>
          <p>Учитываются только после свежего полного сканирования.</p>
        </div>
        <div
          className="risk-trend__periods"
          role="group"
          aria-label="Период статистики устранений"
        >
          {RESOLUTION_PERIODS.map((days) => (
            <button
              type="button"
              className={periodDays === days ? "is-active" : ""}
              aria-pressed={periodDays === days}
              onClick={() => onPeriodChange(days)}
              key={days}
            >
              {days} дней
            </button>
          ))}
        </div>
      </header>

      {query.isPending ? (
        <LoadingState label="Загрузка…" />
      ) : query.isError ? (
        <QueryError
          title="Не удалось загрузить статистику устранений"
          error={query.error}
          retryLabel="Повторить загрузку статистики"
          onRetry={query.refetch}
        />
      ) : (
        <>
          <div
            className="resolution-kpi-grid"
            aria-label="Показатели устранения"
          >
            <ResolutionMetric
              label="Подтверждений"
              value={data.confirmed_resolutions ?? data.resolved_cases}
              note={`за ${formatCount(data.period_days || periodDays)} дней`}
            />
            <ResolutionMetric
              label="Уязвимостей"
              value={data.resolved_vulnerabilities}
              note="уникальных типов"
            />
            <ResolutionMetric
              label="Хостов"
              value={data.resolved_hosts}
              note="с подтверждённым устранением"
            />
            <ResolutionMetric
              label="Остаются устранёнными"
              value={data.currently_resolved ?? data.resolved_cases}
              note="из подтверждений выбранного периода"
            />
            <ResolutionMetric
              label="Средний срок"
              value={
                data.mean_time_to_resolve_days == null
                  ? "—"
                  : `${formatScore(data.mean_time_to_resolve_days)} дн.`
              }
              note="от первого обнаружения"
            />
          </div>

          <div className="resolution-stats__grid">
            <article className="resolution-card">
              <header>
                <h4>По критичности</h4>
                <p>Количество подтверждений за выбранный период</p>
              </header>
              {severityRows.length ? (
                <div className="resolution-severity-list">
                  {severityRows.map((row) => {
                    const value = Number(
                      row.confirmed_resolutions ?? row.resolved_cases ?? 0,
                    );
                    return (
                      <div
                        className="resolution-severity-row"
                        key={row.severity}
                      >
                        <div>
                          <SeverityBadge value={row.severity} />
                          <strong>{formatCount(value)}</strong>
                        </div>
                        <span aria-hidden="true">
                          <i
                            style={{
                              "--bar-width": `${barWidth(value, maximumSeverity)}%`,
                            }}
                          />
                        </span>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <EmptyState>За этот период устранений нет.</EmptyState>
              )}
            </article>

            <article className="resolution-card">
              <header>
                <h4>Динамика подтверждений</h4>
                <p>По дням завершившихся проверочных сканирований</p>
              </header>
              {trend.length ? (
                <div
                  className="resolution-trend"
                  role="list"
                  aria-label="Динамика подтверждённых устранений по дням"
                >
                  {trend.map((row) => {
                    const value =
                      row.confirmed_resolutions ?? row.resolved_cases;
                    return (
                      <div
                        className="resolution-trend__point"
                        role="listitem"
                        aria-label={`${formatTrendDate(
                          row.bucket_start,
                        )}: ${formatCount(value)} подтверждений`}
                        key={row.bucket_start}
                      >
                        <span
                          style={{
                            "--bar-height": `${barWidth(value, maximumTrend)}%`,
                          }}
                          title={`${formatTrendDate(row.bucket_start)}: ${formatCount(
                            value,
                          )}`}
                        >
                          <i />
                        </span>
                        <strong>{formatCount(value)}</strong>
                        <small>{formatTrendDate(row.bucket_start)}</small>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <EmptyState>Динамика за выбранный период пуста.</EmptyState>
              )}
            </article>
          </div>

          <section
            className="resolution-recent"
            aria-labelledby="resolution-recent-title"
          >
            <div className="vulnerability-section-heading">
              <div>
                <h3 id="resolution-recent-title">
                  Последние подтверждения устранения
                </h3>
                <p>
                  История сохраняется, даже если находка позднее появилась
                  снова.
                </p>
              </div>
            </div>
            <div className="table-shell">
              <table className="resolution-recent__table">
                <thead>
                  <tr>
                    <th>Уязвимость</th>
                    <th>Хост</th>
                    <th>Критичность</th>
                    <th>Подтверждено</th>
                    <th>Текущий статус</th>
                    <th>Задача</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.length ? (
                    recent.map((row, index) => (
                      <tr
                        key={`${row.case_id}-${row.resolution_confirmed_at || index}`}
                      >
                        <td>
                          <strong>
                            {row.resolution_cve ||
                              row.cve ||
                              row.resolution_title ||
                              row.title ||
                              row.vulnerability_key}
                          </strong>
                          {(row.resolution_cve || row.cve) &&
                          (row.resolution_title || row.title) ? (
                            <small>{row.resolution_title || row.title}</small>
                          ) : null}
                        </td>
                        <td>
                          <strong>{hostLabel(row)}</strong>
                          <small>
                            {row.ip_address || row.fqdn || row.asset_id}
                          </small>
                        </td>
                        <td>
                          <SeverityBadge
                            value={row.resolution_severity || row.severity}
                          />
                        </td>
                        <td>
                          {formatDate(
                            row.resolution_confirmed_at || row.resolved_at,
                          )}
                        </td>
                        <td>
                          <RemediationStatus status={row.status} />
                        </td>
                        <td>
                          <a
                            className="button tiny"
                            aria-label={`Открыть задачу ${row.resolution_cve || row.cve || row.title || row.case_id} на хосте ${hostLabel(row)}`}
                            href={`/remediation?case=${encodeURIComponent(
                              row.case_id,
                            )}`}
                          >
                            Открыть
                          </a>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6} className="empty-cell">
                        За выбранный период подтверждённых устранений нет.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </section>
  );
}

function ResolutionMetric({ label, value, note }) {
  return (
    <article className="resolution-metric">
      <span>{label}</span>
      <strong>
        {typeof value === "number" ? formatCount(value) : (value ?? "—")}
      </strong>
      <small>{note}</small>
    </article>
  );
}
