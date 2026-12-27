import { useState, useEffect } from "react";
import { api } from "../../api/client.js";
import { formatCount } from "../../shared/format.js";
import { useCardPassport } from "./useCardPassport.ts";
import { ConfirmDialog } from "../../shared/ui.jsx";
import { AssetCard } from "./AssetCard.jsx";
import { PassportCard, PassportModal } from "../passports/PassportCard.jsx";

export function RescanDialog({
  row,
  template,
  busy,
  blocked,
  onClose,
  onConfirm,
}) {
  const [total, setTotal] = useState(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    if (row) return;
    const controller = new AbortController();
    // The operation covers all saved cards, including those outside the filter.
    api("/api/asset-cards/local?limit=1", { signal: controller.signal })
      .then((result) => {
        if (controller.signal.aborted) return;
        if (!Number.isSafeInteger(result?.total) || result.total < 0)
          setError(true);
        else setTotal(result.total);
      })
      .catch(() => {
        if (!controller.signal.aborted) setError(true);
      });
    return () => controller.abort();
  }, [row]);
  const scope = row
    ? [row.display_name || row.hostname || row.asset_id, row.ip_address]
        .filter(Boolean)
        .join(" · ")
    : error
      ? "Не удалось определить количество активов. Закройте окно и повторите попытку."
      : total === null
        ? "Подсчитываем сохранённые активы…"
        : `Все сохранённые активы · ${formatCount(total)} на момент проверки. Фильтр списка не применяется.`;
  return (
    <ConfirmDialog
      open
      title={
        row
          ? "Пересканировать актив?"
          : "Пересканировать все сохранённые активы?"
      }
      description={scope}
      impact={[
        ...(row
          ? [`ID актива · ${row.asset_id}`]
          : [
              `Шаблон · ${template?.name || template?.mp_task_id || "не выбран"}`,
            ]),
        "В MP VM начнётся новое сканирование. После обработки результатов локальные карточки обновятся.",
        ...(blocked
          ? ["Дождитесь завершения текущей операции и проверьте настройки."]
          : []),
      ]}
      confirmDisabled={Boolean(blocked || (!row && !total))}
      confirmLabel="Начать пересканирование"
      onConfirm={onConfirm}
      onClose={onClose}
      busy={Boolean(busy)}
    />
  );
}

export function CardDialogs({
  currentUser,
  selectedCard,
  assetWindowOpen,
  setAssetWindowOpen,
  runBusy,
  pendingCardDelete,
  setPendingCardDelete,
  deleteLocalCard,
  busy,
}) {
  const { selected, open, close } = useCardPassport(runBusy);
  return (
    <>
      {assetWindowOpen ? (
        <PassportModal
          title="Карточка актива"
          className="asset-modal"
          overlayClassName="asset-modal-overlay"
          closeLabel="Закрыть"
          onClose={() => setAssetWindowOpen(false)}
        >
          <AssetCard
            card={selectedCard}
            loading={busy.assetCardBuild || busy.assetCardOpen}
            onOpenPassport={open}
          />
        </PassportModal>
      ) : null}
      {selected ? (
        <PassportModal
          title="Паспорт уязвимости"
          className="asset-modal"
          overlayClassName="asset-modal-overlay"
          closeLabel="Назад к активу"
          onClose={close}
        >
          <PassportCard
            row={selected.row}
            detail={selected.details}
            currentUser={currentUser}
            error={selected.error}
            onRetry={() => open(selected.row)}
            loading={busy.assetCardPassportDetail && !selected.details}
          />
        </PassportModal>
      ) : null}
      <ConfirmDialog
        open={Boolean(pendingCardDelete)}
        title="Удалить локальную карточку?"
        description={`Карточка «${pendingCardDelete?.display_name || pendingCardDelete?.hostname || pendingCardDelete?.asset_id || ""}» будет удалена только из PostgreSQL.`}
        impact={[
          "Актив в MP VM не изменится",
          "Карточку можно собрать заново из MP VM",
        ]}
        confirmLabel="Удалить из БД"
        busy={Boolean(
          pendingCardDelete &&
          busy[`assetCardDelete:${pendingCardDelete.asset_id}`],
        )}
        onClose={() => setPendingCardDelete(null)}
        onConfirm={() => deleteLocalCard(pendingCardDelete)}
      />
    </>
  );
}
