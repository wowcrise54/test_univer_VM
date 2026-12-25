import { SortableHeader } from "../../shared/table.jsx";
import { Button } from "../../shared/ui.jsx";
import { formatDateTime } from "../../shared/values.js";

export function AssetCandidates({
  form,
  collection,
  canBuildAssetCards,
  update,
}) {
  const {
    candidates,
    candidateSearch,
    setCandidateSearch,
    queryRaw,
    candidateSort,
    toggleCandidateSort,
    sortedCandidates,
    batchAssetIds,
    toggleBatchAsset,
  } = collection;
  return (
    <>
      {canBuildAssetCards && candidates.length ? (
        <>
          <div className="passport-controls">
            <input
              value={candidateSearch}
              onChange={(event) => setCandidateSearch(event.target.value)}
              placeholder="Поиск по asset_id, имени, ОС"
            />
            <select
              value={form.selected_asset_id}
              onChange={(event) =>
                update("selected_asset_id", event.target.value)
              }
            >
              <option value="">Выберите актив</option>
              {sortedCandidates.slice(0, 1000).map((row, index) => (
                <option
                  value={row.asset_id || ""}
                  key={row.asset_id || `${row.display_name}-${index}`}
                >
                  {[row.display_name, row.os_name, row.asset_id]
                    .filter(Boolean)
                    .join(" · ")}
                </option>
              ))}
            </select>
          </div>
          <div className="table-shell asset-candidates-shell">
            <table className="asset-candidates-table">
              <thead>
                <tr>
                  <SortableHeader
                    column="display_name"
                    sort={candidateSort}
                    onSort={toggleCandidateSort}
                  >
                    Актив
                  </SortableHeader>
                  <SortableHeader
                    column="os_name"
                    sort={candidateSort}
                    onSort={toggleCandidateSort}
                  >
                    ОС
                  </SortableHeader>
                  <SortableHeader
                    column="creation_time"
                    sort={candidateSort}
                    onSort={toggleCandidateSort}
                    initialDirection="desc"
                  >
                    Создан
                  </SortableHeader>
                  <SortableHeader
                    column="update_time"
                    sort={candidateSort}
                    onSort={toggleCandidateSort}
                    initialDirection="desc"
                  >
                    Обновлён
                  </SortableHeader>
                  <SortableHeader
                    column="asset_id"
                    sort={candidateSort}
                    onSort={toggleCandidateSort}
                  >
                    ID актива
                  </SortableHeader>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {sortedCandidates.slice(0, 300).map((row, index) => (
                  <tr key={row.asset_id || `${row.display_name}-${index}`}>
                    <td>{row.display_name || "—"}</td>
                    <td>{row.os_name || "—"}</td>
                    <td>{formatDateTime(row.creation_time)}</td>
                    <td>{formatDateTime(row.update_time)}</td>
                    <td>
                      <code>{row.asset_id || "n/a"}</code>
                    </td>
                    <td>
                      <Button
                        variant="tiny"
                        disabled={!row.asset_id}
                        onClick={() =>
                          update("selected_asset_id", row.asset_id || "")
                        }
                      >
                        Выбрать
                      </Button>
                      <Button
                        variant="tiny"
                        disabled={
                          !row.asset_id ||
                          (!batchAssetIds.includes(row.asset_id) &&
                            batchAssetIds.length >= 2)
                        }
                        aria-pressed={batchAssetIds.includes(row.asset_id)}
                        onClick={() => toggleBatchAsset(row.asset_id)}
                      >
                        {batchAssetIds.includes(row.asset_id)
                          ? "Убрать из пакета"
                          : "В пакет"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      ) : canBuildAssetCards && queryRaw ? (
        <details className="raw-details">
          <summary>Raw-ответ PDQL запроса активов</summary>
          <pre>{JSON.stringify(queryRaw, null, 2)}</pre>
        </details>
      ) : null}
    </>
  );
}
