import { useMemo, useState } from "react";
import { api, createIdempotencyKey } from "../../api/client.js";
import { formatCount, splitTokens } from "../../shared/format.js";
import { useSortedRows, useTableSort } from "../../shared/table.jsx";
import { filterAssetCandidates } from "./cardPresentation.js";
import { assetCardStats } from "./AssetCard.jsx";
import { clampNumber } from "../../shared/values.js";
import { batchCommand, buildCommand } from "./assetCommands.ts";

export function useCardCollection({
  form,
  update,
  runBusy,
  showAlert,
  setSelectedCard,
  setAssetWindowOpen,
  setCards,
  setAssetCardJob,
  setAssetCardBatchJobs,
}) {
  const [candidates, setCandidates] = useState([]);
  const [candidateSearch, setCandidateSearch] = useState("");
  const [queryRaw, setQueryRaw] = useState(null);
  const [candidateSort, toggleCandidateSort] = useTableSort();
  const filteredCandidates = useMemo(
    () => filterAssetCandidates(candidates, candidateSearch),
    [candidates, candidateSearch],
  );
  const sortedCandidates = useSortedRows(filteredCandidates, candidateSort);
  const queryAssets = () =>
    runBusy("assetCandidateQuery", async () => {
      const requestedLimit = clampNumber(form.asset_limit, 1001, 1, 50000);
      const requestedBatchSize = clampNumber(form.batch_size, 5000, 1, 10000);
      const result = await api("/api/asset-cards/query-assets", {
        method: "POST",
        body: JSON.stringify({
          pdql: form.pdql,
          utc_offset: form.utc_offset || null,
          group_ids: splitTokens(form.group_ids),
          asset_ids: splitTokens(form.asset_ids),
          include_nested_groups: form.include_nested_groups,
          limit: requestedLimit,
          batch_size: requestedBatchSize,
        }),
      });
      const records = result.records || [];
      setCandidates(records);
      setQueryRaw(result.raw || null);
      if (!form.selected_asset_id && records[0]?.asset_id) {
        update("selected_asset_id", records[0].asset_id);
      }
      showAlert(
        `Получено активов: ${formatCount(records.length)}.`,
        records.length ? "success" : "info",
      );
    });

  const buildCard = () =>
    runBusy("assetCardBuild", async () => {
      const assetId = form.selected_asset_id.trim();
      if (!assetId)
        throw new Error("Введите asset_id или выберите актив из списка.");
      const payload = buildCommand(assetId, form);
      if (form.save_to_db) {
        const result = await api("/api/asset-cards/build-jobs", {
          method: "POST",
          headers: { "X-Idempotency-Key": createIdempotencyKey("asset-card") },
          body: JSON.stringify(payload),
        });
        setAssetCardJob(result.job);
        showAlert(`Сборка карточки ${assetId} запущена в фоне.`, "info");
        return;
      }
      const result = await api("/api/asset-cards/build", {
        method: "POST",
        body: JSON.stringify({ ...payload, save_to_db: false }),
      });
      const nextCard = result.card;
      setSelectedCard(nextCard);
      setAssetWindowOpen(true);
      if (result.saved) {
        setCards((items) => [
          nextCard,
          ...items.filter((item) => item.asset_id !== nextCard.asset_id),
        ]);
      }
      const stats = assetCardStats(nextCard);
      showAlert(
        `Карточка собрана: ${formatCount(stats.table_rows)} строк data, ${formatCount(stats.collections)} коллекций.`,
        "success",
      );
    });

  const batchAssetIds = useMemo(
    () => [...new Set(splitTokens(form.batch_asset_ids))],
    [form.batch_asset_ids],
  );
  const batchAssetIdsValid =
    batchAssetIds.length >= 1 && batchAssetIds.length <= 2;

  const toggleBatchAsset = (assetId) => {
    if (!assetId) return;
    const selected = new Set(batchAssetIds);
    if (selected.has(assetId)) selected.delete(assetId);
    else if (selected.size < 2) selected.add(assetId);
    update("batch_asset_ids", [...selected].join("\n"));
  };

  const buildCardBatch = () =>
    runBusy("assetCardBatchBuild", async () => {
      if (!batchAssetIdsValid) {
        throw new Error("Укажите один или два уникальных asset_id.");
      }
      const result = await api("/api/asset-cards/build-jobs/batch", {
        method: "POST",
        headers: {
          "X-Idempotency-Key": createIdempotencyKey("asset-card-batch"),
        },
        body: JSON.stringify(batchCommand(batchAssetIds, form)),
      });
      const responseJobs =
        result.jobs || result.items || result.batch?.jobs || [];
      if (!Array.isArray(responseJobs) || responseJobs.length === 0) {
        throw new Error("Backend не вернул задачи пакетной сборки.");
      }
      const jobs = responseJobs.map((item) => item.job || item);
      setAssetCardBatchJobs(jobs);
      showAlert(
        `Запущена сборка ${formatCount(jobs.length)} карточек активов.`,
        "info",
      );
    });

  return {
    candidates,
    candidateSearch,
    setCandidateSearch,
    queryRaw,
    candidateSort,
    toggleCandidateSort,
    filteredCandidates,
    sortedCandidates,
    queryAssets,
    buildCard,
    buildCardBatch,
    batchAssetIds,
    batchAssetIdsValid,
    toggleBatchAsset,
  };
}
