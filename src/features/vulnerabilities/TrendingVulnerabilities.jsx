import { EmptyState, LoadingState, QueryError } from "./QueryState.jsx";
import { severityClass } from "../../shared/labels.js";
import { formatCount } from "../../shared/format.js";
import { SeverityBadge } from "./VulnerabilityCells.jsx";
import {
  resultRows,
  formatScore,
  trendTagValues,
  formatCalendarDate,
} from "./vulnerabilityPresentation.js";

export function TrendingVulnerabilities({
  query,
  context,
  onContextChange,
  onOpenPassport,
}) {
  const rows = resultRows(query.data);

  return (
    <section
      className="trending-vulnerabilities"
      aria-label="Трендовые уязвимости"
    >
      <div className="trending-vulnerabilities__heading">
        <div className="trending-vulnerabilities__tools">
          <div
            className="trending-vulnerabilities__contexts"
            role="group"
            aria-label="Место обнаружения трендовых уязвимостей"
          >
            {[
              ["all", "Все"],
              ["docker", "Docker-контейнеры"],
              ["host", "ПО и ОС"],
            ].map(([value, label]) => (
              <button
                type="button"
                aria-pressed={context === value}
                className={context === value ? "is-active" : ""}
                key={value}
                onClick={() => onContextChange(value)}
              >
                {label}
              </button>
            ))}
          </div>
          {query.isFetching && !query.isPending ? (
            <span role="status">Обновляю…</span>
          ) : null}
        </div>
      </div>

      {query.isPending ? (
        <LoadingState label="Загрузка…" />
      ) : query.isError ? (
        <QueryError
          title="Не удалось загрузить трендовые уязвимости"
          error={query.error}
          retryLabel="Повторить загрузку трендовых уязвимостей"
          onRetry={query.refetch}
        />
      ) : rows.length ? (
        <ol className="trending-vulnerabilities__list">
          {rows.map((row, index) => {
            const label =
              row.cve ||
              row.external_id ||
              row.name ||
              row.internal_id ||
              "Без названия";
            const vendors = trendTagValues(row.vendors);
            const components = trendTagValues(row.affected_components);
            const containers = trendTagValues(row.docker_containers);
            const images = trendTagValues(row.docker_images);
            const contexts = new Set(row.contexts || []);
            (row.sources || []).forEach((source) => {
              contexts.add(source === "docker" ? "docker" : "software_os");
            });
            return (
              <li
                className={`trending-vulnerability trending-vulnerability--${severityClass(row.severity)}`}
                key={`${row.internal_id || label}-${index}`}
              >
                <span
                  className="trending-vulnerability__marker"
                  aria-hidden="true"
                />
                <div className="trending-vulnerability__content">
                  <div className="trending-vulnerability__identity">
                    <button
                      type="button"
                      disabled={!row.internal_id}
                      aria-label={`Открыть паспорт уязвимости ${label}`}
                      onClick={() => onOpenPassport(row)}
                    >
                      {label}
                    </button>
                    <SeverityBadge value={row.severity} />
                    {contexts.has("docker") ? (
                      <span className="trending-vulnerability__context trending-vulnerability__context--docker">
                        Docker
                      </span>
                    ) : null}
                    {contexts.has("software_os") ? (
                      <span className="trending-vulnerability__context trending-vulnerability__context--host">
                        ПО / ОС
                      </span>
                    ) : null}
                    {row.score !== null &&
                    row.score !== undefined &&
                    row.score !== "" ? (
                      <span className="trending-vulnerability__score">
                        CVSS {formatScore(row.score)}
                      </span>
                    ) : null}
                  </div>
                  {row.name && row.name !== label ? (
                    <strong className="trending-vulnerability__name">
                      {row.name}
                    </strong>
                  ) : null}
                  <p className="trending-vulnerability__description">
                    {row.description || "Описание отсутствует."}
                  </p>
                  <div className="trending-vulnerability__dates">
                    <span>
                      В тренде с{" "}
                      <time dateTime={row.is_trend_since || undefined}>
                        {formatCalendarDate(row.is_trend_since)}
                      </time>
                    </span>
                    <span>
                      Опубликована{" "}
                      <time dateTime={row.issue_time || undefined}>
                        {formatCalendarDate(row.issue_time)}
                      </time>
                    </span>
                  </div>
                  {vendors.length ||
                  components.length ||
                  containers.length ||
                  images.length ? (
                    <div className="trending-vulnerability__tags">
                      {vendors.length ? (
                        <TrendTags label="Поставщик" values={vendors} />
                      ) : null}
                      {components.length ? (
                        <TrendTags
                          label="Уязвимые компоненты"
                          values={components}
                        />
                      ) : null}
                      {containers.length ? (
                        <TrendTags label="Контейнеры" values={containers} />
                      ) : null}
                      {images.length ? (
                        <TrendTags label="Образы" values={images} />
                      ) : null}
                    </div>
                  ) : null}
                </div>
                <div
                  className="trending-vulnerability__hosts"
                  aria-label={`Затронутых активов: ${formatCount(row.affected_hosts)}`}
                >
                  <strong>{formatCount(row.affected_hosts)}</strong>
                  <span>Затронутых активов</span>
                </div>
              </li>
            );
          })}
        </ol>
      ) : (
        <EmptyState>
          Трендовые уязвимости в выбранной категории не найдены.
        </EmptyState>
      )}
    </section>
  );
}

function TrendTags({ label, values }) {
  return (
    <div className="trending-vulnerability__tag-group">
      <strong>{label}:</strong>
      <span>
        {values.map((value) => (
          <span className="trending-vulnerability__tag" key={value}>
            {value}
          </span>
        ))}
      </span>
    </div>
  );
}
