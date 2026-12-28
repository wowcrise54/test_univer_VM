import { PAGE_SIZE, RESULT_COLUMNS, friendlyFieldName } from "./model.js";
import { formatDate } from "../../shared/format.js";
import { SortableHeader } from "../../shared/table.jsx";
import { Button, Disclosure } from "../../shared/ui.jsx";

export function AssetQueryResults({
  columns,
  setColumns,
  manualQueryReady,
  busy,
  exportCsv,
  result,
  resultState,
  sort,
  changeSort,
  runQuery,
}) {
  return (
    <>
      <Disclosure
        title="Настройки результата"
        meta={`${columns.length} колонок`}
      >
        <div className="asset-query-result-options">
          <div className="asset-query-columns" aria-label="Колонки результата">
            <span>Колонки:</span>
            {RESULT_COLUMNS.map(([key, label]) => (
              <label key={key}>
                <input
                  type="checkbox"
                  checked={columns.includes(key)}
                  onChange={() =>
                    setColumns((current) =>
                      current.includes(key)
                        ? current.length > 1
                          ? current.filter((item) => item !== key)
                          : current
                        : [...current, key],
                    )
                  }
                />
                {label}
              </label>
            ))}
          </div>
          <Button
            variant="secondary"
            disabled={!manualQueryReady}
            busy={busy.assetQueryExport}
            onClick={exportCsv}
          >
            Скачать CSV
          </Button>
        </div>
      </Disclosure>

      <div className="asset-query-result-header">
        <strong>Найдено активов: {result.total || 0}</strong>
      </div>
      <div className="table-shell">
        <table className="asset-query-table action-table">
          <thead>
            <tr>
              {columns.includes("display_name") ? (
                <SortableHeader
                  column="display_name"
                  sort={sort}
                  onSort={changeSort}
                >
                  Хост
                </SortableHeader>
              ) : null}
              {columns.includes("ip_address") ? (
                <SortableHeader
                  column="ip_address"
                  sort={sort}
                  onSort={changeSort}
                >
                  IP-адрес
                </SortableHeader>
              ) : null}
              {columns.includes("fqdn") ? (
                <SortableHeader column="fqdn" sort={sort} onSort={changeSort}>
                  FQDN
                </SortableHeader>
              ) : null}
              {columns.includes("os_name") ? (
                <SortableHeader
                  column="os_name"
                  sort={sort}
                  onSort={changeSort}
                >
                  ОС
                </SortableHeader>
              ) : null}
              {columns.includes("last_seen") ? (
                <SortableHeader
                  column="last_seen"
                  sort={sort}
                  onSort={changeSort}
                  initialDirection="desc"
                >
                  Обновлено
                </SortableHeader>
              ) : null}
              <th>Совпадение</th>
            </tr>
          </thead>
          <tbody>
            {resultState.status === "loading" ? (
              <tr>
                <td
                  colSpan={columns.length + 1}
                  className="empty-cell"
                  role="status"
                >
                  Загрузка активов…
                </td>
              </tr>
            ) : resultState.status === "error" ? (
              <tr>
                <td colSpan={columns.length + 1} className="empty-cell">
                  <div className="query-state query-state--error" role="alert">
                    <span>
                      Не удалось выполнить выборку:{" "}
                      {resultState.error?.message || "сервис недоступен"}
                    </span>
                    <Button
                      variant="tiny"
                      onClick={() => runQuery(result.offset || 0)}
                    >
                      Повторить
                    </Button>
                  </div>
                </td>
              </tr>
            ) : result.rows?.length ? (
              result.rows.map((row) => (
                <tr key={row.asset_id}>
                  {columns.includes("display_name") ? (
                    <td>
                      <strong>
                        {row.display_name || row.hostname || row.asset_id}
                      </strong>
                      <code>{row.asset_id}</code>
                    </td>
                  ) : null}
                  {columns.includes("ip_address") ? (
                    <td data-label="IP-адрес">{row.ip_address || "—"}</td>
                  ) : null}
                  {columns.includes("fqdn") ? (
                    <td data-label="FQDN">{row.fqdn || "—"}</td>
                  ) : null}
                  {columns.includes("os_name") ? (
                    <td data-label="ОС">{row.os_name || "—"}</td>
                  ) : null}
                  {columns.includes("last_seen") ? (
                    <td data-label="Обновлено">{formatDate(row.last_seen)}</td>
                  ) : null}
                  <td data-label="Совпадение">
                    <QueryEvidence matches={row.matches || []} />
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={columns.length + 1} className="empty-cell">
                  {resultState.status === "success"
                    ? "Активы с такими условиями не найдены."
                    : "Задайте условия и нажмите «Показать активы»."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="passport-pagination">
        <Button
          variant="secondary"
          disabled={!result.offset}
          onClick={() => runQuery(Math.max(0, result.offset - PAGE_SIZE))}
        >
          Назад
        </Button>
        <span>
          {result.total
            ? `${result.offset + 1}–${Math.min(result.offset + PAGE_SIZE, result.total)} из ${result.total}`
            : "Нет результатов"}
        </span>
        <Button
          variant="secondary"
          disabled={result.offset + PAGE_SIZE >= result.total}
          onClick={() => runQuery(result.offset + PAGE_SIZE)}
        >
          Далее
        </Button>
      </div>
    </>
  );
}

function QueryEvidence({ matches }) {
  if (!matches.length) return "—";
  return (
    <details className="query-evidence-details">
      <summary>
        {matches.length === 1
          ? "Почему актив найден"
          : `Почему актив найден · ${matches.length}`}
      </summary>
      <div className="query-evidence">
        {matches.map((match, index) => (
          <div key={`${match.entity_path}-${match.field_path}-${index}`}>
            <strong>
              {match.field_name || friendlyFieldName(match.field_path)}
            </strong>
            <span>{String(match.value ?? "—")}</span>
            <small>
              <code>{match.field_path}</code>
              {match.entity_path && match.entity_path !== match.field_path ? (
                <code>{match.entity_path}</code>
              ) : null}
            </small>
          </div>
        ))}
      </div>
    </details>
  );
}
