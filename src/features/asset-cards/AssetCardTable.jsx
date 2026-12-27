import { formatCount } from "../../shared/format.js";
import { SortableHeader } from "../../shared/table.jsx";
import { ActionMenu, Button, CopyableId } from "../../shared/ui.jsx";
import { FreshnessBadge } from "../../shared/badges.jsx";
import { assetCardStats } from "./AssetCard.jsx";

export function AssetCardTable({
  cards,
  loading,
  hasFeedback,
  cardSort,
  changeCardSort,
  busy,
  selectedCard,
  openLocalCard,
  canBuildAssetCards,
  canManageAssetCards,
  assetCardJobActive,
  assetRefreshActive,
  onRequestRescan,
  setPendingCardDelete,
}) {
  return (
    <table className="asset-card-list-table action-table">
      <thead>
        <tr>
          <SortableHeader
            column="display_name"
            sort={cardSort}
            onSort={changeCardSort}
          >
            Актив
          </SortableHeader>
          <SortableHeader
            column="ip_address"
            sort={cardSort}
            onSort={changeCardSort}
          >
            IP / FQDN
          </SortableHeader>
          <SortableHeader
            column="os_name"
            sort={cardSort}
            onSort={changeCardSort}
          >
            Платформа
          </SortableHeader>
          <SortableHeader
            column="last_seen"
            sort={cardSort}
            onSort={changeCardSort}
            initialDirection="desc"
          >
            Обновлено
          </SortableHeader>
          <th>Действия</th>
        </tr>
      </thead>
      <tbody>
        {cards.length ? (
          cards.map((row) => {
            const stats = assetCardStats(row);
            return (
              <tr key={row.asset_id}>
                <td className="wide-cell">
                  <strong>
                    {row.display_name || row.hostname || row.asset_id}
                  </strong>
                  <span>
                    <CopyableId value={row.asset_id} label="ID актива" />
                  </span>
                </td>
                <td data-label="IP / FQDN">
                  {[row.ip_address, row.fqdn].filter(Boolean).join(" / ") ||
                    "—"}
                </td>
                <td data-label="Платформа">
                  {[row.os_name, row.os_version].filter(Boolean).join(" ") ||
                    "—"}
                  <small className="table-cell-meta">
                    {row.asset_type || "Тип не указан"} ·{" "}
                    {formatCount(stats.table_rows)} строк ·{" "}
                    {formatCount(stats.collections)} коллекций
                  </small>
                </td>
                <td>
                  <FreshnessBadge
                    value={row.last_seen}
                    freshForHours={14 * 24}
                    staleAfterHours={14 * 24}
                  />
                </td>
                <td>
                  <div className="row-actions">
                    <Button
                      variant="tiny"
                      busy={
                        busy.assetCardOpen &&
                        selectedCard?.asset_id === row.asset_id
                      }
                      onClick={() => openLocalCard(row)}
                    >
                      Открыть
                    </Button>
                    {canBuildAssetCards || canManageAssetCards ? (
                      <ActionMenu label="Ещё">
                        {canBuildAssetCards ? (
                          <Button
                            variant="tiny"
                            disabled={assetCardJobActive || assetRefreshActive}
                            busy={busy[`assetCardUpdate:${row.asset_id}`]}
                            onClick={() => onRequestRescan(row)}
                          >
                            Пересканировать актив…
                          </Button>
                        ) : null}
                        {canManageAssetCards ? (
                          <Button
                            variant="tiny-danger"
                            busy={busy[`assetCardDelete:${row.asset_id}`]}
                            onClick={() => setPendingCardDelete(row)}
                          >
                            Удалить
                          </Button>
                        ) : null}
                      </ActionMenu>
                    ) : null}
                  </div>
                </td>
              </tr>
            );
          })
        ) : loading || !hasFeedback ? (
          <tr>
            <td colSpan={5} className="empty-cell">
              <span role="status">
                {loading
                  ? "Загружаем карточки…"
                  : "Сохранённых карточек пока нет."}
              </span>
            </td>
          </tr>
        ) : null}
      </tbody>
    </table>
  );
}
