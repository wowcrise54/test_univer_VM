import { PRESET_PAGE_SIZE } from "./model.js";
import { formatDate } from "../../shared/format.js";
import { Button } from "../../shared/ui.jsx";

export function PresetAssets({
  selection,
  result,
  state,
  busy,
  onClose,
  onRetry,
  onPage,
}) {
  const isOs = Object.hasOwn(selection, "os_name");
  const label = [
    isOs ? selection.os_name || "ОС не указана" : null,
    isOs ? selection.os_version || "Версия не указана" : null,
    selection.software_name,
    selection.software_version,
    selection.vendor && !selection.software_name
      ? `вендор ${selection.vendor}`
      : null,
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <section
      className="asset-query-preset-assets"
      aria-label={isOs ? "Активы с ОС" : "Активы с ПО"}
    >
      <div className="asset-query-preset-assets__header">
        <div>
          <span>
            {isOs ? "Активы с выбранной ОС и версией" : "Активы с выбранным ПО"}
          </span>
          <h4>{label}</h4>
        </div>
        <Button variant="ghost" onClick={onClose}>
          Закрыть
        </Button>
      </div>
      <div className="table-shell">
        <table className="asset-query-table">
          <thead>
            <tr>
              <th>Хост</th>
              <th>IP-адрес</th>
              <th>ОС</th>
              {!isOs ? (
                <>
                  <th>Версия ПО</th>
                  <th>Вендор</th>
                  <th>Архитектура</th>
                  <th>Путь установки</th>
                </>
              ) : null}
              <th>Обновлено</th>
            </tr>
          </thead>
          <tbody>
            {state.status === "loading" ? (
              <tr>
                <td colSpan={isOs ? 4 : 8} className="empty-cell">
                  Загрузка активов…
                </td>
              </tr>
            ) : state.status === "error" ? (
              <tr>
                <td colSpan={isOs ? 4 : 8} className="empty-cell">
                  <div className="query-state query-state--error" role="alert">
                    <span>
                      Не удалось загрузить активы:{" "}
                      {state.error?.message || "сервис недоступен"}
                    </span>
                    <Button variant="tiny" busy={busy} onClick={onRetry}>
                      Повторить
                    </Button>
                  </div>
                </td>
              </tr>
            ) : result.rows?.length ? (
              result.rows.map((row) => (
                <tr key={row.asset_id}>
                  <td>
                    <a
                      href={`/asset-cards?asset=${encodeURIComponent(row.asset_id)}`}
                    >
                      {row.display_name || row.hostname || row.asset_id}
                    </a>
                    <code>{row.asset_id}</code>
                  </td>
                  <td>{row.ip_address || row.fqdn || "—"}</td>
                  <td>
                    {[row.os_name, row.os_version].filter(Boolean).join(" ") ||
                      "—"}
                  </td>
                  {!isOs ? (
                    <>
                      <td>{row.soft_version || "—"}</td>
                      <td>{row.vendor || "—"}</td>
                      <td>{row.architecture || "—"}</td>
                      <td>{row.install_path || "—"}</td>
                    </>
                  ) : null}
                  <td>{formatDate(row.last_seen)}</td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={isOs ? 4 : 8} className="empty-cell">
                  {isOs
                    ? "Активы с выбранной ОС не найдены."
                    : "Активы с выбранным ПО не найдены."}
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
          onClick={() => onPage(Math.max(0, result.offset - PRESET_PAGE_SIZE))}
        >
          Назад
        </Button>
        <span>
          {result.total
            ? `${result.offset + 1}–${Math.min(
                result.offset + PRESET_PAGE_SIZE,
                result.total,
              )} из ${result.total} активов`
            : "Нет результатов"}
        </span>
        <Button
          variant="secondary"
          disabled={result.offset + PRESET_PAGE_SIZE >= result.total}
          onClick={() => onPage(result.offset + PRESET_PAGE_SIZE)}
        >
          Далее
        </Button>
      </div>
    </section>
  );
}
