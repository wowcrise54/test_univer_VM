import { messageLabel } from "../../shared/labels.js";
import { formatCount } from "../../shared/format.js";
import { Button } from "../../shared/ui.jsx";
import {
  assetCardJobStageLabel,
  assetCardJobStatusLabel,
} from "./cardPresentation.js";
import { TaskPostprocessPanel } from "../tasks/TaskPostprocessPanel.jsx";
import { ACTIVE_ASSET_CARD_JOB_STATUSES } from "./useAssetCardProgress.js";

export function CardOperations({
  canBuildAssetCards,
  progress,
  cancelAssetCardJob,
  assetCardJobActive,
  assetRefreshActive,
  assetBulkRefreshActive,
  busy,
}) {
  const {
    assetCardJob,
    assetCardBatchJobs,
    assetRefreshRun,
    assetBulkRefreshOperation,
  } = progress;
  const assetCardJobProgress = Math.max(
    0,
    Math.min(100, Number(assetCardJob?.progress_percent) || 0),
  );
  const assetCardBatchCompletedCount = assetCardBatchJobs.filter(
    (job) => job.status === "completed",
  ).length;
  const assetCardBatchFailedCount = assetCardBatchJobs.filter((job) =>
    ["failed", "cancelled", "interrupted", "unavailable"].includes(job.status),
  ).length;
  const assetCardBatchActiveCount = assetCardBatchJobs.filter((job) =>
    ACTIVE_ASSET_CARD_JOB_STATUSES.has(job.status),
  ).length;
  return (
    <>
      {canBuildAssetCards && assetCardBatchJobs.length ? (
        <section className="passport-job asset-card-job" aria-live="polite">
          <div className="passport-job__header">
            <strong>Пакетная сборка карточек</strong>
            <span>
              Готово: {formatCount(assetCardBatchCompletedCount)} · Ошибки:{" "}
              {formatCount(assetCardBatchFailedCount)} · В работе:{" "}
              {formatCount(assetCardBatchActiveCount)}
            </span>
          </div>
          {assetCardBatchJobs.map((job, index) => {
            const progress = Math.max(
              0,
              Math.min(100, Number(job.progress_percent) || 0),
            );
            return (
              <div key={job.job_id || job.asset_id || index}>
                <div className="asset-local-header">
                  <div>
                    <strong>{job.asset_id || `Карточка ${index + 1}`}</strong>
                    <small>
                      {assetCardJobStatusLabel(job.status)} ·{" "}
                      {assetCardJobStageLabel(job.stage)} ·{" "}
                      {formatCount(progress)}%
                    </small>
                  </div>
                  <span
                    className={`status-pill ${ACTIVE_ASSET_CARD_JOB_STATUSES.has(job.status) ? "status-pill--running" : ""}`}
                  >
                    {assetCardJobStatusLabel(job.status)}
                  </span>
                </div>
                <div
                  className="passport-job__track"
                  role="progressbar"
                  aria-label={`Прогресс сборки карточки ${
                    job.asset_id || index + 1
                  }`}
                  aria-valuemin="0"
                  aria-valuemax="100"
                  aria-valuenow={progress}
                  aria-valuetext={`${progress}% — ${assetCardJobStageLabel(job.stage)}`}
                >
                  <span style={{ width: `${progress}%` }} />
                </div>
                {job.message ? (
                  <small>{messageLabel(job.message)}</small>
                ) : null}
              </div>
            );
          })}
        </section>
      ) : null}

      {canBuildAssetCards && assetCardJob ? (
        <section
          className={`passport-job asset-card-job passport-job--${assetCardJob.status}${assetCardJobActive ? " asset-card-job--active" : ""}`}
          aria-live="polite"
        >
          <div className="passport-job__header">
            <div>
              <strong>
                Сборка карточки {assetCardJob.asset_id}:{" "}
                {assetCardJobStatusLabel(assetCardJob.status)}
              </strong>
              <span>
                Этап: {assetCardJobStageLabel(assetCardJob.stage)} ·{" "}
                {formatCount(assetCardJobProgress)}% · запросов{" "}
                {formatCount(assetCardJob.completed_requests)} /{" "}
                {formatCount(assetCardJob.discovered_requests)} · узлов{" "}
                {formatCount(assetCardJob.node_count)} · коллекций{" "}
                {formatCount(assetCardJob.collection_count)} · уязвимостей{" "}
                {formatCount(assetCardJob.finding_count)} · предупреждений{" "}
                {formatCount(assetCardJob.warning_count)}
              </span>
            </div>
            {assetCardJobActive ? (
              <Button
                variant="tiny-danger"
                busy={busy.assetCardJobCancel}
                onClick={cancelAssetCardJob}
              >
                Остановить
              </Button>
            ) : null}
          </div>
          {assetCardJob.trace_id ? (
            <small>
              Trace ID: <code>{assetCardJob.trace_id}</code>
            </small>
          ) : null}
          <div
            className="passport-job__track"
            role="progressbar"
            aria-label="Прогресс сборки карточки"
            aria-valuemin="0"
            aria-valuemax="100"
            aria-valuenow={assetCardJobProgress}
            aria-valuetext={`${assetCardJobProgress}% — ${assetCardJobStageLabel(assetCardJob.stage)}`}
          >
            <span style={{ width: `${assetCardJobProgress}%` }} />
          </div>
          {assetCardJob.message ? (
            <small>{messageLabel(assetCardJob.message)}</small>
          ) : null}
        </section>
      ) : null}

      {canBuildAssetCards && assetRefreshRun ? (
        <div className="asset-refresh-scan">
          <div className="asset-local-header">
            <div>
              <strong>Обновление карточки через повторное сканирование</strong>
              <small>
                Задача MP VM: <code>{assetRefreshRun.mp_task_id}</code>
              </small>
            </div>
            {assetRefreshActive ? (
              <span className="status-pill status-pill--running">
                Выполняется
              </span>
            ) : null}
          </div>
          <TaskPostprocessPanel run={assetRefreshRun} />
        </div>
      ) : null}

      {canBuildAssetCards && assetBulkRefreshOperation ? (
        <section className="passport-job asset-refresh-scan" aria-live="polite">
          <div className="asset-local-header">
            <div>
              <strong>Массовое обновление карточек активов</strong>
              <small>
                {messageLabel(assetBulkRefreshOperation.message) ||
                  "Операция поставлена в очередь."}
              </small>
            </div>
            <span
              className={`status-pill ${assetBulkRefreshActive ? "status-pill--running" : ""}`}
            >
              {formatCount(assetBulkRefreshOperation.progress_percent)}%
            </span>
          </div>
          <div
            className="passport-job__track"
            role="progressbar"
            aria-label="Прогресс массового обновления карточек"
            aria-valuemin="0"
            aria-valuemax="100"
            aria-valuenow={
              Number(assetBulkRefreshOperation.progress_percent) || 0
            }
          >
            <span
              style={{
                width: `${Math.max(0, Math.min(100, Number(assetBulkRefreshOperation.progress_percent) || 0))}%`,
              }}
            />
          </div>
        </section>
      ) : null}
    </>
  );
}
