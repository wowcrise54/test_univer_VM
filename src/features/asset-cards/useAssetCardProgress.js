import { useState } from "react";
import { api } from "../../api/client.js";
import { formatCount } from "../../shared/format.js";
import { usePolling } from "../../shared/usePolling.ts";
import { assetCardJobStatusLabel } from "./cardPresentation.js";

export const ACTIVE_ASSET_CARD_JOB_STATUSES = new Set([
  "queued",
  "running",
  "cancelling",
]);

export const ACTIVE_SCAN_POSTPROCESS_STATUSES = new Set([
  "monitoring",
  "resolving",
  "processing",
  "waiting",
  "cancelling",
]);

export const ACTIVE_BULK_REFRESH_STATUSES = new Set([
  "queued",
  "running",
  "cancelling",
  "recovering",
]);

const readJob = (id, signal) =>
  api(`/api/asset-cards/build-jobs/${encodeURIComponent(id)}`, { signal });
const summary = (id, signal) =>
  api(`/api/asset-cards/${encodeURIComponent(id)}/summary`, { signal });

export function useAssetCardProgress({
  refreshLocalCards,
  openCard,
  showAlert,
}) {
  const [job, setJob] = useState(null);
  const [batch, setBatch] = useState([]);
  const [scan, setScan] = useState(null);
  const [bulk, setBulk] = useState(null);
  const report = (error) =>
    showAlert(error.operatorMessage || error.message, "error");

  usePolling(
    ACTIVE_ASSET_CARD_JOB_STATUSES.has(job?.status) ? job.job_id : null,
    1000,
    async (signal) => {
      const next = await readJob(job.job_id, signal);
      if (signal.aborted) return false;
      if (ACTIVE_ASSET_CARD_JOB_STATUSES.has(next.status)) {
        setJob((old) => (old?.status === "cancelling" ? old : next));
        return true;
      }
      if (next.status === "completed") {
        const [card] = await Promise.all([
          summary(next.asset_id, signal),
          refreshLocalCards(),
        ]);
        if (signal.aborted) return false;
        openCard(card);
        showAlert(
          `Карточка актива ${card.display_name || card.asset_id} собрана.`,
          "success",
        );
      } else {
        showAlert(
          `Сборка карточки завершена со статусом «${assetCardJobStatusLabel(next.status)}».`,
          next.status === "failed" ? "error" : "info",
        );
      }
      setJob(next);
      return false;
    },
    (error) => {
      setJob(null);
      report(error);
    },
  );

  const active = batch.filter(
    (item) => item.job_id && ACTIVE_ASSET_CARD_JOB_STATUSES.has(item.status),
  );
  usePolling(
    active.length ? JSON.stringify(batch.map((item) => item.job_id)) : null,
    1000,
    async (signal) => {
      const results = await Promise.allSettled(
        active.map((item) => readJob(item.job_id, signal)),
      );
      if (signal.aborted) return false;
      const updates = new Map();
      for (const [index, result] of results.entries()) {
        if (result.status === "fulfilled") {
          updates.set(active[index].job_id, result.value);
        } else if (result.reason?.status === 404) {
          updates.set(active[index].job_id, {
            ...active[index],
            status: "unavailable",
            stage: "unavailable",
          });
        } else if ([401, 403].includes(result.reason?.status)) {
          throw result.reason;
        }
      }
      const next = batch.map((item) => updates.get(item.job_id) || item);
      if (
        next.some((item) => ACTIVE_ASSET_CARD_JOB_STATUSES.has(item.status))
      ) {
        setBatch(next);
        const failure = results.find(
          (result) =>
            result.status === "rejected" && result.reason?.status !== 404,
        );
        if (failure) throw failure.reason;
        return true;
      }
      await refreshLocalCards();
      if (signal.aborted) return false;
      setBatch(next);
      const completed = next.filter(
        (item) => item.status === "completed",
      ).length;
      showAlert(
        `Пакетная сборка завершена: ${formatCount(completed)} из ${formatCount(next.length)} карточек сохранено.`,
        completed === next.length ? "success" : "error",
      );
      return false;
    },
    (error) => {
      setBatch([]);
      report(error);
    },
  );

  usePolling(
    ACTIVE_SCAN_POSTPROCESS_STATUSES.has(scan?.status)
      ? scan.run_id || scan.mp_task_id
      : null,
    3000,
    async (signal) => {
      const next = await api(
        `/api/scanner-tasks/${encodeURIComponent(scan.mp_task_id)}/postprocess-runs/${encodeURIComponent(scan.run_id || "latest")}`,
        { signal },
      );
      if (signal.aborted) return false;
      if (ACTIVE_SCAN_POSTPROCESS_STATUSES.has(next.status)) {
        setScan(next);
        return true;
      }
      const refreshed = await refreshLocalCards();
      if (signal.aborted) return false;
      const id = (next.items || []).find(
        (item) => item.status === "completed",
      )?.asset_id;
      const rows = refreshed.rows || [];
      const row =
        rows.find((item) => id && item.asset_id === id) ||
        rows.find(
          (item) =>
            next.options?.refresh_target_ip &&
            item.ip_address === next.options.refresh_target_ip,
        );
      if (next.status === "completed" && row?.asset_id) {
        const card = await summary(row.asset_id, signal);
        if (signal.aborted) return false;
        openCard(card);
        showAlert(
          `Карточка ${card.display_name || card.asset_id} обновлена после повторного сканирования IP.`,
          "success",
        );
      } else {
        showAlert(
          next.message ||
            "Повторное сканирование карточки завершилось с ошибками.",
          "error",
        );
      }
      setScan(next);
      return false;
    },
    (error) => {
      setScan(null);
      report(error);
    },
  );

  usePolling(
    ACTIVE_BULK_REFRESH_STATUSES.has(bulk?.status) ? bulk.operation_id : null,
    3000,
    async (signal) => {
      const next = await api(
        `/api/operations/${encodeURIComponent(bulk.operation_id)}`,
        { signal },
      );
      if (signal.aborted) return false;
      if (ACTIVE_BULK_REFRESH_STATUSES.has(next.status)) {
        setBulk(next);
        return true;
      }
      await refreshLocalCards();
      if (signal.aborted) return false;
      setBulk(next);
      const result = next.result || {};
      showAlert(
        next.message ||
          `Массовое обновление завершено: ${formatCount(result.completed_count)} из ${formatCount(result.selected_count)}.`,
        next.status === "completed" ? "success" : "error",
      );
      return false;
    },
    (error) => {
      setBulk(null);
      report(error);
    },
  );

  return {
    assetCardJob: job,
    setAssetCardJob: setJob,
    assetCardBatchJobs: batch,
    setAssetCardBatchJobs: setBatch,
    assetRefreshRun: scan,
    setAssetRefreshRun: setScan,
    assetBulkRefreshOperation: bulk,
    setAssetBulkRefreshOperation: setBulk,
  };
}
