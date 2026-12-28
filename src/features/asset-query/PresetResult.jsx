import { PRESET_PAGE_SIZE } from "./model.js";
import { Button } from "../../shared/ui.jsx";

export function PresetResult({
  preset,
  result,
  state,
  onRetry,
  onPage,
  onShowAssets,
}) {
  const columns = preset.columns || [];
  const supportsAssets = true;
  const tableColumnCount = columns.length + (supportsAssets ? 1 : 0);
  return (
    <section
      className="asset-query-preset-result"
      aria-label="Результат пресета"
    >
      <div className="asset-query-result-header">
        <strong>Строк результата: {result.total || 0}</strong>
        <span>Источник: локальные карточки активов</span>
      </div>
      <div className="table-shell">
        <table className="asset-query-table">
          <thead>
            <tr>
              {columns.map((column) => (
                <th key={column.key}>{column.label}</th>
              ))}
              {supportsAssets ? <th>Активы</th> : null}
            </tr>
          </thead>
          <tbody>
            {state.status === "loading" ? (
              <tr>
                <td
                  colSpan={Math.max(tableColumnCount, 1)}
                  className="empty-cell"
                >
                  Выполняется локальная группировка…
                </td>
              </tr>
            ) : state.status === "error" ? (
              <tr>
                <td
                  colSpan={Math.max(tableColumnCount, 1)}
                  className="empty-cell"
                >
                  <div className="query-state query-state--error" role="alert">
                    <span>
                      Не удалось выполнить пресет:{" "}
                      {state.error?.message || "сервис недоступен"}
                    </span>
                    <Button variant="tiny" onClick={onRetry}>
                      Повторить
                    </Button>
                  </div>
                </td>
              </tr>
            ) : result.rows?.length ? (
              result.rows.map((row, index) => (
                <tr
                  key={columns
                    .map((column) => String(row[column.key] ?? ""))
                    .concat(index)
                    .join("-")}
                >
                  {columns.map((column) => (
                    <td key={column.key}>
                      {row[column.key] === null ||
                      row[column.key] === undefined ||
                      row[column.key] === ""
                        ? "Не указано"
                        : String(row[column.key])}
                    </td>
                  ))}
                  {supportsAssets ? (
                    <td>
                      <Button variant="tiny" onClick={() => onShowAssets(row)}>
                        Показать активы
                      </Button>
                    </td>
                  ) : null}
                </tr>
              ))
            ) : (
              <tr>
                <td
                  colSpan={Math.max(tableColumnCount, 1)}
                  className="empty-cell"
                >
                  Данные по этому пресету не найдены в локальных карточках.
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
              )} из ${result.total}`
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
