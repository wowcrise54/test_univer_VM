import { useEffect, useMemo, useState } from "react";
import { api, createIdempotencyKey } from "../../api/client.js";
import { useTableSort } from "../../shared/table.jsx";
import { ActionMenu, Button, Panel } from "../../shared/ui.jsx";
import { AssetCardTable } from "./AssetCardTable.jsx";
import { clampNumber } from "../../shared/values.js";
import {
  ACTIVE_ASSET_CARD_JOB_STATUSES,
  ACTIVE_BULK_REFRESH_STATUSES,
  ACTIVE_SCAN_POSTPROCESS_STATUSES,
  useAssetCardProgress,
} from "./useAssetCardProgress.js";
import { useLocalCards } from "./useLocalCards.js";
import { bulkCommand, refreshCommand } from "./assetCommands.ts";

import { CardBuildForm } from "./CardBuildForm.jsx";
import { CardOperations } from "./CardOperations.jsx";
import { AssetCandidates } from "./AssetCandidates.jsx";
import { CardDialogs, RescanDialog } from "./CardDialogs.jsx";
import { useCardCollection } from "./useCardCollection.js";
import { useCardLink } from "./useCardLink.ts";

export function AssetCardsPanel({
  defaults,
  busy,
  runBusy,
  showAlert,
  currentUser,
}) {
  const [form, setForm] = useState({
    pdql: "",
    utc_offset: "+05:00",
    group_ids: "",
    asset_ids: "",
    asset_limit: "1001",
    batch_size: "5000",
    include_nested_groups: true,
    selected_asset_id: "",
    batch_asset_ids: "",
    timeline_timestamp: "",
    limit_per_collection: "5000",
    max_items_per_collection: "5000",
    max_depth: "64",
    docker_vulnerability_pdql: "",
    asset_refresh_parallelism: "",
    save_to_db: true,
  });
  const [selectedCard, setSelectedCard] = useState(null);
  const [cardSearch, setCardSearch] = useState("");
  const [assetWindowOpen, setAssetWindowOpen] = useState(false);
  const [assetRefreshTemplates, setAssetRefreshTemplates] = useState([]);
  const [selectedRefreshTemplateId, setSelectedRefreshTemplateId] =
    useState("");
  const [assetRefreshTemplatesError, setAssetRefreshTemplatesError] =
    useState("");
  const [pendingCardDelete, setPendingCardDelete] = useState(null);
  const [rescan, setRescan] = useState(null);
  const [cardSort, toggleCardSort] = useTableSort("last_seen", "desc");
  const permissions = useMemo(
    () => new Set(currentUser?.permissions || []),
    [currentUser],
  );
  const canBuildAssetCards = permissions.has("asset_cards.build");
  const canManageAssetCards = permissions.has("asset_cards.manage");

  const {
    cards,
    setCards,
    refreshLocalCards,
    appliedSearch,
    isFetching,
    error,
  } = useLocalCards(currentUser, cardSearch, form.asset_limit, cardSort);
  const progress = useAssetCardProgress({
    refreshLocalCards,
    showAlert,
    openCard: (card) => {
      setSelectedCard(card);
      setAssetWindowOpen(true);
    },
  });
  const {
    assetCardJob,
    setAssetCardJob,
    assetCardBatchJobs,
    setAssetCardBatchJobs,
    assetRefreshRun,
    setAssetRefreshRun,
    assetBulkRefreshOperation,
    setAssetBulkRefreshOperation,
  } = progress;

  useEffect(() => {
    if (!defaults) return;
    setForm((value) => ({
      ...value,
      pdql: value.pdql || defaults.asset_card_pdql || "",
      docker_vulnerability_pdql:
        value.docker_vulnerability_pdql ||
        defaults.docker_vulnerability_pdql ||
        "",
      asset_refresh_parallelism:
        value.asset_refresh_parallelism ||
        String(defaults.asset_card_refresh_workers || 10),
      utc_offset: value.utc_offset || defaults.utc_offset || "+05:00",
    }));
  }, [defaults]);

  useEffect(() => {
    let alive = true;
    Promise.allSettled([
      api("/api/asset-cards/build-jobs/active"),
      api("/api/asset-cards/refresh-scan/templates"),
    ]).then(([activeRequest, templatesRequest]) => {
      if (!alive) return;
      if (activeRequest.status === "fulfilled" && activeRequest.value.job) {
        setAssetCardJob((current) => current ?? activeRequest.value.job);
      }
      if (templatesRequest.status === "rejected") {
        const error = templatesRequest.reason;
        setAssetRefreshTemplatesError(
          error?.operatorMessage || error?.message || String(error),
        );
        return;
      }
      const templatesResult = templatesRequest.value;
      const rows = templatesResult.rows || [];
      setAssetRefreshTemplates(rows);
      setSelectedRefreshTemplateId(
        templatesResult.recommended_task_id || rows[0]?.mp_task_id || "",
      );
      setAssetRefreshTemplatesError("");
    });
    return () => {
      alive = false;
    };
  }, [setAssetCardJob]);

  const update = (key, value) =>
    setForm((current) => ({ ...current, [key]: value }));
  const collection = useCardCollection({
    form,
    update,
    runBusy,
    showAlert,
    setSelectedCard,
    setAssetWindowOpen,
    setCards,
    setAssetCardJob,
    setAssetCardBatchJobs,
  });
  const changeCardSort = (key, initialDirection = "asc") => {
    const next = {
      key,
      direction:
        cardSort.key === key
          ? cardSort.direction === "asc"
            ? "desc"
            : "asc"
          : initialDirection,
    };
    toggleCardSort(key, initialDirection);
    loadLocalCards(cardSearch, next);
  };

  const loadLocalCards = (query = cardSearch, sorting = cardSort) =>
    runBusy("assetCardsLocal", () =>
      // React Query exposes the failure next to the list, including on first load.
      refreshLocalCards(sorting, query).catch(() => undefined),
    );

  const openLocalCard = useCardLink(
    setSelectedCard,
    setAssetWindowOpen,
    showAlert,
  );
  const updateLocalCard = (row) =>
    runBusy(`assetCardUpdate:${row.asset_id}`, async () => {
      const result = await api(
        `/api/asset-cards/${encodeURIComponent(row.asset_id)}/refresh-scan`,
        {
          method: "POST",
          headers: {
            "X-Idempotency-Key": createIdempotencyKey(
              "asset-card-refresh-scan",
            ),
          },
          body: JSON.stringify(refreshCommand()),
        },
      );
      if (!result.postprocess_run_id || result.status !== "started") {
        throw new Error(
          result.error ||
            result.message ||
            "Автоматическая задача не была запущена.",
        );
      }
      setAssetRefreshRun({
        ...result.postprocess,
        run_id: result.postprocess_run_id,
        mp_task_id: result.postprocess?.mp_task_id || result.task_id,
      });
      showAlert(
        `Создана задача ${result.task_id}; IP ${result.target_ip} отправлен на повторное сканирование.`,
        "info",
      );
    });

  const updateAllLocalCards = () =>
    runBusy("assetCardsBulkRefresh", async () => {
      const result = await api("/api/asset-cards/refresh-scan/bulk", {
        method: "POST",
        headers: {
          "X-Idempotency-Key": createIdempotencyKey("asset-cards-bulk-refresh"),
        },
        body: JSON.stringify(
          bulkCommand(
            selectedRefreshTemplateId,
            form.asset_refresh_parallelism,
            defaults?.asset_card_refresh_workers || 10,
          ),
        ),
      });
      if (!result.operation_id || !result.operation) {
        throw new Error(
          "Массовое обновление карточек не было поставлено в очередь.",
        );
      }
      setAssetBulkRefreshOperation(result.operation);
      showAlert(
        `Все сохранённые карточки поставлены на обновление: до ${clampNumber(
          form.asset_refresh_parallelism,
          defaults?.asset_card_refresh_workers || 10,
          1,
          defaults?.asset_card_refresh_workers || 10,
        )} одновременно. Прогресс доступен в центре операций.`,
        "info",
      );
    });

  const cancelAssetCardJob = () => {
    if (!assetCardJob?.job_id) return;
    runBusy("assetCardJobCancel", async () => {
      const result = await api(
        `/api/asset-cards/build-jobs/${encodeURIComponent(assetCardJob.job_id)}/cancel`,
        {
          method: "POST",
        },
      );
      setAssetCardJob(result);
      showAlert("Остановка сборки карточки запрошена.", "info");
    });
  };

  const deleteLocalCard = (row) => {
    const label = row.display_name || row.hostname || row.asset_id;
    runBusy(`assetCardDelete:${row.asset_id}`, async () => {
      await api(`/api/asset-cards/${encodeURIComponent(row.asset_id)}`, {
        method: "DELETE",
      });
      setCards((items) =>
        items.filter((item) => item.asset_id !== row.asset_id),
      );
      if (selectedCard?.asset_id === row.asset_id) {
        setSelectedCard(null);
        setAssetWindowOpen(false);
      }
      showAlert(`Карточка актива ${label} удалена.`, "success");
      setPendingCardDelete(null);
    });
  };

  const assetCardJobActive = ACTIVE_ASSET_CARD_JOB_STATUSES.has(
    assetCardJob?.status,
  );
  const assetCardBatchActive = assetCardBatchJobs.some((job) =>
    ACTIVE_ASSET_CARD_JOB_STATUSES.has(job.status),
  );
  const assetRefreshActive = ACTIVE_SCAN_POSTPROCESS_STATUSES.has(
    assetRefreshRun?.status,
  );
  const assetBulkRefreshActive = ACTIVE_BULK_REFRESH_STATUSES.has(
    assetBulkRefreshOperation?.status,
  );
  const rescanBlocked =
    assetCardJobActive ||
    assetCardBatchActive ||
    assetRefreshActive ||
    assetBulkRefreshActive;
  const template = assetRefreshTemplates.find(
    (task) => task.mp_task_id === selectedRefreshTemplateId,
  );

  return (
    <Panel
      id="asset-cards"
      action={
        <div className="row-actions">
          {canBuildAssetCards ? (
            <ActionMenu label="Ещё">
              <Button
                busy={busy.assetCardsBulkRefresh}
                disabled={!template || rescanBlocked}
                onClick={() => setRescan({ all: true })}
              >
                Пересканировать все сохранённые активы…
              </Button>
            </ActionMenu>
          ) : null}
        </div>
      }
    >
      <div className="asset-local-header">
        <label className="field">
          <span>Поиск по карточкам</span>
          <input
            value={cardSearch}
            onChange={(event) => setCardSearch(event.target.value)}
            onKeyDown={(event) => event.key === "Enter" && loadLocalCards()}
            placeholder="IP, FQDN, имя хоста или ОС"
          />
        </label>
        <Button
          variant="secondary"
          busy={busy.assetCardsLocal || isFetching}
          onClick={() => loadLocalCards()}
        >
          Показать сохранённые
        </Button>
      </div>
      {error && !isFetching && (
        <div className="list-feedback" role="alert">
          <span>
            Не удалось загрузить карточки.{" "}
            {error.operatorMessage || error.message}
          </span>
          <Button
            variant="secondary"
            onClick={() => loadLocalCards(appliedSearch)}
          >
            Повторить
          </Button>
        </div>
      )}
      {appliedSearch && !error && !isFetching && (
        <div className="list-feedback" role="status">
          <span>
            {cards.length ? "Результаты поиска" : "Ничего не найдено"} по
            запросу «{appliedSearch}»
          </span>
          <Button
            variant="secondary"
            onClick={() => {
              setCardSearch("");
              return loadLocalCards("");
            }}
          >
            Сбросить поиск
          </Button>
        </div>
      )}
      <div className="table-shell" aria-busy={isFetching}>
        <AssetCardTable
          cards={error ? [] : cards}
          loading={isFetching}
          hasFeedback={Boolean(error || appliedSearch)}
          cardSort={cardSort}
          changeCardSort={changeCardSort}
          busy={busy}
          selectedCard={selectedCard}
          openLocalCard={openLocalCard}
          canBuildAssetCards={canBuildAssetCards}
          canManageAssetCards={canManageAssetCards}
          assetCardJobActive={assetCardJobActive}
          assetRefreshActive={rescanBlocked}
          onRequestRescan={(row) => setRescan({ row })}
          setPendingCardDelete={setPendingCardDelete}
        />
      </div>
      <CardBuildForm
        form={form}
        templates={{
          assetRefreshTemplates,
          selectedRefreshTemplateId,
          setSelectedRefreshTemplateId,
          assetRefreshTemplatesError,
        }}
        canBuildAssetCards={canBuildAssetCards}
        update={update}
        collection={collection}
        assetCardJobActive={assetCardJobActive}
        assetCardBatchActive={assetCardBatchActive}
        busy={busy}
        defaults={defaults}
      />
      <CardOperations
        canBuildAssetCards={canBuildAssetCards}
        progress={progress}
        cancelAssetCardJob={cancelAssetCardJob}
        assetCardJobActive={assetCardJobActive}
        assetRefreshActive={assetRefreshActive}
        assetBulkRefreshActive={assetBulkRefreshActive}
        busy={busy}
      />
      <AssetCandidates
        form={form}
        update={update}
        canBuildAssetCards={canBuildAssetCards}
        collection={collection}
      />
      {canBuildAssetCards && rescan && (
        <RescanDialog
          row={rescan.row}
          template={template}
          blocked={rescanBlocked || (rescan.all && !template)}
          busy={
            rescan.all
              ? busy.assetCardsBulkRefresh
              : busy[`assetCardUpdate:${rescan.row.asset_id}`]
          }
          onClose={() => setRescan(null)}
          onConfirm={async () => {
            if (rescanBlocked || (rescan.all && !template)) return;
            if (rescan.all) await updateAllLocalCards();
            else await updateLocalCard(rescan.row);
            setRescan(null);
          }}
        />
      )}
      <CardDialogs
        currentUser={currentUser}
        selectedCard={selectedCard}
        assetWindowOpen={assetWindowOpen}
        setAssetWindowOpen={setAssetWindowOpen}
        pendingCardDelete={pendingCardDelete}
        setPendingCardDelete={setPendingCardDelete}
        deleteLocalCard={deleteLocalCard}
        runBusy={runBusy}
        busy={busy}
      />
    </Panel>
  );
}
