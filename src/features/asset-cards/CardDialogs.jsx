import { useCardPassport } from "./useCardPassport.ts";
import { ConfirmDialog } from "../../shared/ui.jsx";
import { AssetCard } from "./AssetCard.jsx";
import { PassportCard, PassportModal } from "../passports/PassportCard.jsx";

export function CardDialogs({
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
          {selected.error ? (
            <div className="passport-load-error" role="alert">
              Не удалось загрузить паспорт: {selected.error}
            </div>
          ) : null}
          <PassportCard
            row={selected.row}
            detail={selected.details}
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
