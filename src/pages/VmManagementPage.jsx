import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import {
  campaignStatusLabel,
  remediationStatusLabel,
  severityLabel,
} from "../shared/labels.js";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, createIdempotencyKey } from "../api/client.js";
import {
  Button,
  Panel,
  SnapshotStamp,
  useDialogAccessibility,
} from "../shared/ui.jsx";

const ACTIVE = new Set(["queued", "running", "cancelling"]);
const workflowStatus = {
  queued: "В очереди",
  running: "Выполняется",
  cancelling: "Отменяется",
  completed: "Завершён",
  completed_with_errors: "Завершён с ошибками",
  failed: "Ошибка",
  cancelled: "Отменён",
};
const stepLabels = {
  validation: "Проверка задачи",
  targets: "Подготовка целей",
  scan: "Сканирование MP VM",
  postprocess: "Загрузка и карточки",
  reconcile: "Сверка находок",
};

export function VmManagementPage({
  session,
  currentUser,
  showAlert,
  onNavigate,
}) {
  const queryClient = useQueryClient();
  const preferenceKey = `mpvm.vm-launch.${currentUser?.username || "default"}`;
  const savedPreferences = useMemo(
    () => readPreferences(preferenceKey),
    [preferenceKey],
  );
  const [selectedWorkflowId, setSelectedWorkflowId] = useState(() =>
    queryValue("workflow"),
  );
  const [selectedCampaignId, setSelectedCampaignId] = useState(() =>
    queryValue("campaign"),
  );
  const [taskId, setTaskId] = useState(() => savedPreferences.taskId || "");
  const [options, setOptions] = useState(
    () =>
      savedPreferences.options || {
        precheck_enabled: false,
        require_clean_jobs: false,
        task_timeout_minutes: 120,
      },
  );
  const [preflight, setPreflight] = useState(null);
  const [checking, setChecking] = useState(false);
  const [warningsAccepted, setWarningsAccepted] = useState(false);
  const [starting, setStarting] = useState(false);
  const permissions = useMemo(
    () => new Set(currentUser?.permissions || []),
    [currentUser],
  );
  const canExecute = permissions.has("tasks.execute");

  const overview = useQuery({
    queryKey: ["vm-overview"],
    queryFn: () => api("/api/vm/overview"),
    refetchInterval: (query) =>
      Number(query.state.data?.active_workflows || 0) ? 2000 : 15000,
  });
  const tasks = useQuery({
    queryKey: ["scanner-tasks"],
    queryFn: () => api("/api/scanner-tasks"),
    enabled: canExecute && session.connected && permissions.has("tasks.read"),
  });
  const campaigns = useQuery({
    queryKey: ["remediation-campaigns"],
    queryFn: () => api("/api/remediation/campaigns"),
    enabled: permissions.has("remediation.read"),
    refetchInterval: 15000,
  });
  const workflow = useQuery({
    queryKey: ["vm-workflow", selectedWorkflowId],
    queryFn: () =>
      api(`/api/vm/workflows/${encodeURIComponent(selectedWorkflowId)}`),
    enabled: Boolean(selectedWorkflowId),
    refetchInterval: (query) =>
      ACTIVE.has(query.state.data?.status) ? 1500 : false,
  });
  const campaign = useQuery({
    queryKey: ["remediation-campaign", selectedCampaignId],
    queryFn: () =>
      api(
        `/api/remediation/campaigns/${encodeURIComponent(selectedCampaignId)}`,
      ),
    enabled: Boolean(selectedCampaignId) && permissions.has("remediation.read"),
  });
  const attention = useQuery({
    queryKey: ["attention"],
    queryFn: () => api("/api/attention?limit=100"),
    enabled:
      permissions.has("operations.read") ||
      permissions.has("remediation.read") ||
      permissions.has("assets.read") ||
      permissions.has("automations.read"),
    refetchInterval: 15000,
  });

  useEffect(() => {
    if (!taskId && tasks.data?.length) setTaskId(tasks.data[0].mp_task_id);
  }, [taskId, tasks.data]);
  useEffect(() => {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(preferenceKey, JSON.stringify({ taskId, options }));
    }
  }, [preferenceKey, taskId, options]);
  useEffect(() => {
    if (workflow.data && !ACTIVE.has(workflow.data.status)) {
      void queryClient.invalidateQueries({ queryKey: ["vm-overview"] });
      void queryClient.invalidateQueries({
        queryKey: ["remediation-campaigns"],
      });
      if (selectedCampaignId)
        void queryClient.invalidateQueries({
          queryKey: ["remediation-campaign", selectedCampaignId],
        });
    }
  }, [workflow.data, queryClient, selectedCampaignId]);

  const openWorkflow = (id) => {
    setSelectedWorkflowId(id);
    setSelectedCampaignId(null);
    setQuery({ workflow: id });
  };
  const openCampaign = (id) => {
    setSelectedCampaignId(id);
    setSelectedWorkflowId(null);
    setQuery({ campaign: id });
  };
  const refresh = async () => {
    await Promise.all([
      overview.refetch(),
      permissions.has("remediation.read")
        ? campaigns.refetch()
        : Promise.resolve(),
      attention.refetch(),
      selectedWorkflowId ? workflow.refetch() : Promise.resolve(),
      selectedCampaignId && permissions.has("remediation.read")
        ? campaign.refetch()
        : Promise.resolve(),
    ]);
  };
  const updateTask = (value) => {
    setTaskId(value);
    setPreflight(null);
    setWarningsAccepted(false);
  };
  const updateOptions = (next) => {
    setOptions(next);
    setPreflight(null);
    setWarningsAccepted(false);
  };
  const runPreflight = async () => {
    if (!taskId) return;
    setChecking(true);
    setWarningsAccepted(false);
    try {
      const result = await api("/api/vm/workflows/scan/preflight", {
        method: "POST",
        body: JSON.stringify({ task_id: taskId, options }),
      });
      setPreflight(result);
    } catch (error) {
      setPreflight(null);
      showAlert(error.operatorMessage || error.message, "error");
    } finally {
      setChecking(false);
    }
  };
  const startScan = async () => {
    if (
      !taskId ||
      !preflight?.ready ||
      (preflight.warnings?.length && !warningsAccepted)
    )
      return;
    setStarting(true);
    try {
      const result = await api("/api/vm/workflows/scan", {
        method: "POST",
        headers: { "X-Idempotency-Key": createIdempotencyKey("vm-scan") },
        body: JSON.stringify({ task_id: taskId, options }),
      });
      showAlert(
        result.status === "queued"
          ? "Сканирование поставлено в очередь."
          : "Запрос на запуск принят.",
        "success",
      );
      openWorkflow(result.workflow_id);
      setPreflight(null);
      await refresh();
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    } finally {
      setStarting(false);
    }
  };
  const workflowAction = async (action) => {
    try {
      const result = await api(
        `/api/vm/workflows/${selectedWorkflowId}/${action}`,
        {
          method: "POST",
          headers:
            action === "retry"
              ? { "X-Idempotency-Key": createIdempotencyKey("vm-retry") }
              : undefined,
        },
      );
      const next = result.workflow || result;
      if (action === "retry") openWorkflow(next.workflow_id);
      showAlert(
        action === "cancel" ? "Отмена запрошена." : "Повтор запущен.",
        "success",
      );
      await refresh();
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    }
  };

  const data = overview.data || {};
  return (
    <div className="vm-page">
      <Panel
        id="vm-overview"
        action={
          <Button
            variant="secondary"
            busy={overview.isFetching || attention.isFetching}
            onClick={refresh}
          >
            Обновить
          </Button>
        }
      >
        {overview.error ? (
          <div className="inline-error" role="alert">
            {overview.error.operatorMessage || overview.error.message}
          </div>
        ) : null}
        <SnapshotStamp snapshot={data.snapshot} />
        <div className="vm-kpis" aria-label="Сводка">
          <Kpi
            label="Активные процессы"
            value={data.active_workflows}
            tone="blue"
          />
          <Kpi label="Открытые кейсы" value={data.open_cases} />
          <Kpi label="Просрочено" value={data.overdue_cases} tone="danger" />
          <Kpi
            label="Ожидают проверки"
            value={data.awaiting_verification}
            tone="warning"
          />
        </div>
      </Panel>

      <div className={canExecute ? "vm-grid" : "vm-grid vm-grid--reader"}>
        {canExecute && (
          <section className="panel vm-launcher">
            <div className="panel__header">
              <div>
                <h2>Запуск сканирования</h2>
              </div>
            </div>
            {!session.connected ? (
              <p className="vm-launch-note">
                Нет подключения к MP VM.
                {permissions.has("connection.manage") ? (
                  <>
                    {" "}
                    <a
                      href="/connection"
                      onClick={(event) => {
                        if (!event.metaKey && !event.ctrlKey) {
                          event.preventDefault();
                          onNavigate("/connection");
                        }
                      }}
                    >
                      Подключить
                    </a>
                  </>
                ) : null}
              </p>
            ) : null}
            {session.connected && !tasks.isLoading && !tasks.data?.length ? (
              <p className="vm-launch-note">
                {tasks.isError
                  ? "Не удалось загрузить список задач."
                  : "Нет доступных задач для запуска."}
              </p>
            ) : null}
            <label>
              <span>Задача MP VM</span>
              <select
                value={taskId}
                onChange={(event) => updateTask(event.target.value)}
                disabled={!session.connected || !canExecute}
              >
                <option value="">Выберите задачу</option>
                {(tasks.data || []).map((task) => (
                  <option value={task.mp_task_id} key={task.mp_task_id}>
                    {task.payload?.name || task.name || task.mp_task_id}
                  </option>
                ))}
              </select>
            </label>
            {taskId ? (
              <TaskSummary
                task={(tasks.data || []).find(
                  (item) => item.mp_task_id === taskId,
                )}
                preflight={preflight}
              />
            ) : null}
            <details className="vm-launch-options">
              <summary>Дополнительные настройки</summary>
              <label>
                <input
                  type="checkbox"
                  checked={options.precheck_enabled}
                  onChange={(event) =>
                    updateOptions({
                      ...options,
                      precheck_enabled: event.target.checked,
                    })
                  }
                />{" "}
                Проверить доступность целей
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={options.require_clean_jobs}
                  onChange={(event) =>
                    updateOptions({
                      ...options,
                      require_clean_jobs: event.target.checked,
                    })
                  }
                />{" "}
                Строгий режим: не запускать при активных процессах и считать
                ошибки заданий сбоем
              </label>
              <label>
                <span>Таймаут, минут</span>
                <input
                  type="number"
                  min="1"
                  max="1440"
                  value={options.task_timeout_minutes}
                  onChange={(event) =>
                    updateOptions({
                      ...options,
                      task_timeout_minutes: Number(event.target.value),
                    })
                  }
                />
              </label>
            </details>
            {!preflight ? (
              <Button
                busy={checking}
                disabled={!taskId || !session.connected || !canExecute}
                onClick={runPreflight}
              >
                Проверить перед запуском
              </Button>
            ) : (
              <PreflightResult
                result={preflight}
                accepted={warningsAccepted}
                onAccept={setWarningsAccepted}
              />
            )}
            {preflight ? (
              <div className="vm-launch-actions">
                <Button
                  variant="secondary"
                  onClick={runPreflight}
                  busy={checking}
                >
                  Проверить снова
                </Button>
                <Button
                  busy={starting}
                  disabled={
                    !preflight.ready ||
                    Boolean(preflight.warnings?.length && !warningsAccepted)
                  }
                  onClick={startScan}
                >
                  Запустить сканирование
                </Button>
              </div>
            ) : null}
          </section>
        )}

        <AttentionQueue
          query={attention}
          currentUser={currentUser}
          onNavigate={onNavigate}
        />
      </div>

      <section className="panel" id="vm-workflows">
        <div className="panel__header">
          <div>
            <h2>Последние процессы</h2>
          </div>
          <Button variant="secondary" onClick={() => onNavigate("/operations")}>
            Все операции
          </Button>
        </div>
        {!overview.isLoading && !(data.recent_workflows || []).length ? (
          <p className="empty-cell">Процессов пока нет.</p>
        ) : null}
        <div className="vm-workflow-list">
          {(data.recent_workflows || []).map((item) => (
            <button
              type="button"
              onClick={() => openWorkflow(item.workflow_id)}
              key={item.workflow_id}
            >
              <Status value={item.status} />
              <div>
                <strong>{workflowTitle(item)}</strong>
                <small>
                  {workflowSubject(item)} · {date(item.created_at)}
                </small>
              </div>
              <Progress value={item.progress_percent} />
              <b>{item.progress_percent}%</b>
            </button>
          ))}
        </div>
      </section>

      {permissions.has("remediation.read") && (
        <section className="panel" id="vm-campaigns">
          <div className="panel__header">
            <div>
              <h2>Кампании устранения</h2>
            </div>
            <Button
              variant="secondary"
              onClick={() => onNavigate("/remediation")}
            >
              Устранение
            </Button>
          </div>
          {!campaigns.isLoading && !(campaigns.data?.rows || []).length ? (
            <p className="empty-cell">Кампаний нет.</p>
          ) : null}
          <div className="vm-campaign-grid">
            {(campaigns.data?.rows || []).map((item) => (
              <button
                type="button"
                onClick={() => openCampaign(item.campaign_id)}
                key={item.campaign_id}
              >
                <span
                  className={`campaign-state campaign-state--${item.status}`}
                >
                  {campaignStatusLabel(item.status)}
                </span>
                <strong>{item.name}</strong>
                <small>
                  {item.assignee || "Ответственный не назначен"} ·{" "}
                  {date(item.due_at)}
                </small>
                <Progress
                  value={
                    item.total
                      ? Math.round((item.resolved * 100) / item.total)
                      : 0
                  }
                />
                <span>
                  {item.resolved}/{item.total} подтверждено · {item.overdue}{" "}
                  просрочено
                </span>
              </button>
            ))}
          </div>
        </section>
      )}

      {selectedWorkflowId ? (
        <WorkflowDrawer
          onNavigate={onNavigate}
          item={workflow.data}
          loading={workflow.isLoading}
          onClose={() => {
            setSelectedWorkflowId(null);
            setQuery({});
          }}
          onCancel={() => workflowAction("cancel")}
          onRetry={() => workflowAction("retry")}
        />
      ) : null}
      {selectedCampaignId && permissions.has("remediation.read") ? (
        <CampaignDrawer
          key={selectedCampaignId}
          item={campaign.data}
          loading={campaign.isLoading}
          permissions={permissions}
          showAlert={showAlert}
          onWorkflow={openWorkflow}
          onRefresh={refresh}
          onReread={() => campaign.refetch()}
          onClose={() => {
            setSelectedCampaignId(null);
            setQuery({});
          }}
        />
      ) : null}
    </div>
  );
}

function AttentionQueue({ query, currentUser, onNavigate }) {
  const [type, setType] = useState("");
  const [priority, setPriority] = useState("");
  const [mine, setMine] = useState(false);
  const permissions = useMemo(
    () => new Set(currentUser?.permissions || []),
    [currentUser],
  );
  const allItems =
    query.data?.items || (Array.isArray(query.data) ? query.data : []);
  const username = currentUser?.username || currentUser?.id;
  const items = allItems.filter(
    (item) =>
      (!type || item.type === type) &&
      (!priority || item.priority === priority) &&
      (!mine ||
        !username ||
        item.owner === username ||
        item.assignee === username),
  );
  const counts = allItems.reduce((acc, item) => {
    acc[item.type] = (acc[item.type] || 0) + 1;
    return acc;
  }, {});
  return (
    <section className="panel vm-attention" aria-labelledby="attention-title">
      <div className="panel__header">
        <div>
          <h2 id="attention-title">Требуют действия</h2>
        </div>
        {!permissions.has("tasks.execute") &&
          permissions.has("assets.read") && (
            <a
              className="button secondary"
              href="/dashboards"
              onClick={(event) => {
                if (
                  !event.metaKey &&
                  !event.ctrlKey &&
                  !event.shiftKey &&
                  !event.altKey
                ) {
                  event.preventDefault();
                  onNavigate("/dashboards");
                }
              }}
            >
              Перейти к дашбордам
            </a>
          )}
      </div>
      <div className="attention-summary" aria-label="Счётчики очереди">
        <span>
          Всего <b>{allItems.length}</b>
        </span>
        <span>
          Кейсы <b>{counts.case || 0}</b>
        </span>
        <span>
          Операции <b>{counts.operation || 0}</b>
        </span>
        <span>
          Покрытие <b>{counts.coverage || 0}</b>
        </span>
      </div>
      <div className="attention-filters">
        <label>
          Тип
          <select
            value={type}
            onChange={(event) => setType(event.target.value)}
          >
            <option value="">Все типы</option>
            <option value="case">Кейсы</option>
            <option value="operation">Операции</option>
            <option value="coverage">Покрытие</option>
            <option value="automation">Автоматизация</option>
          </select>
        </label>
        <label>
          Приоритет
          <select
            value={priority}
            onChange={(event) => setPriority(event.target.value)}
          >
            <option value="">Все приоритеты</option>
            <option value="critical">Критичный</option>
            <option value="high">Высокий</option>
            <option value="medium">Средний</option>
          </select>
        </label>
        <label className="attention-mine">
          <input
            type="checkbox"
            checked={mine}
            onChange={(event) => setMine(event.target.checked)}
          />{" "}
          Только мои
        </label>
      </div>
      {query.isLoading ? <p className="empty-cell">Загрузка очереди…</p> : null}
      {query.error ? (
        <div className="inline-error" role="alert">
          {query.error.operatorMessage || query.error.message}
          <Button variant="secondary" onClick={() => query.refetch()}>
            Повторить
          </Button>
        </div>
      ) : null}
      {!query.isLoading && !query.error && !items.length ? (
        <p className="empty-cell">
          {type || priority || mine
            ? "Нет задач по выбранным фильтрам."
            : "Нет задач, требующих действия."}
        </p>
      ) : null}
      <div className="vm-attention-list" aria-live="polite">
        {items.map((item) => {
          const href = normalizeAttentionHref(item);
          const canRetry =
            item.type === "operation" &&
            (item.action === "retry" ||
              item.action === "retry_operation" ||
              item.can_retry) &&
            permissions.has("operations.retry");
          return (
            <div className="attention-item" key={`${item.type}:${item.id}`}>
              <span
                className={`severity severity--${item.priority || item.severity || "medium"}`}
              >
                {severityLabel(item.priority || item.severity || "medium")}
              </span>
              <div>
                <a
                  href={href}
                  onClick={(event) => {
                    if (!event.metaKey && !event.ctrlKey) {
                      event.preventDefault();
                      navigateHref(href, onNavigate);
                    }
                  }}
                >
                  <strong>{item.title || item.cve || item.id}</strong>
                </a>
                <small>
                  {item.reason || item.subtitle || item.type} ·{" "}
                  {item.due_at ? "Срок " : ""}
                  {date(item.due_at || item.updated_at)}
                </small>
              </div>
              {canRetry ? (
                <Button
                  variant="tiny"
                  onClick={async () => {
                    try {
                      await api(
                        `/api/operations/${encodeURIComponent(item.operation_id || item.id)}/retry`,
                        {
                          method: "POST",
                          headers: {
                            "X-Idempotency-Key":
                              createIdempotencyKey("attention-retry"),
                          },
                        },
                      );
                      await query.refetch();
                    } catch {
                      /* queue remains visible */
                    }
                  }}
                >
                  Повторить
                </Button>
              ) : (
                <a
                  className="attention-open"
                  href={href}
                  aria-label={`Открыть ${item.title || item.id}`}
                  onClick={(event) => {
                    if (!event.metaKey && !event.ctrlKey) {
                      event.preventDefault();
                      navigateHref(href, onNavigate);
                    }
                  }}
                >
                  →
                </a>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

function Kpi({ label, value, tone = "neutral" }) {
  return (
    <article className={`vm-kpi vm-kpi--${tone}`}>
      <strong>{value ?? 0}</strong>
      <span>{label}</span>
    </article>
  );
}
function TaskSummary({ task, preflight }) {
  const payload = task?.payload || {};
  const targets = task?.include_targets || payload.include?.targets || [];
  const last = preflight?.task?.last_execution || task?.postprocess;
  return (
    <div className="vm-task-summary">
      <div>
        <span>Цели</span>
        <strong>{preflight?.target_count ?? targets.length}</strong>
      </div>
      <div>
        <span>Последний запуск</span>
        <strong>
          {last?.created_at ? date(last.created_at) : "Нет данных"}
        </strong>
      </div>
      {preflight ? (
        <div>
          <span>Конфликты</span>
          <strong>{preflight.conflicting_operations?.length ?? 0}</strong>
        </div>
      ) : null}
    </div>
  );
}
function PreflightResult({ result, accepted, onAccept }) {
  return (
    <section
      className={`vm-preflight ${result.ready ? "vm-preflight--ready" : "vm-preflight--blocked"}`}
      aria-live="polite"
    >
      <header>
        <strong>
          {result.ready ? "Проверка пройдена" : "Запуск заблокирован"}
        </strong>
        {result.ready ? null : <span>Исправьте и проверьте снова.</span>}
      </header>
      {(result.blocking_issues || []).map((issue) => (
        <div
          className="vm-preflight__issue vm-preflight__issue--blocking"
          key={issue.code}
        >
          <b>Блокирует</b>
          <span>{issue.message}</span>
        </div>
      ))}
      {(result.warnings || []).map((issue) => (
        <div
          className="vm-preflight__issue vm-preflight__issue--warning"
          key={issue.code}
        >
          <b>Внимание</b>
          <span>{issue.message}</span>
        </div>
      ))}
      {result.ready && result.warnings?.length ? (
        <label className="vm-warning-confirm">
          <input
            type="checkbox"
            checked={accepted}
            onChange={(event) => onAccept(event.target.checked)}
          />{" "}
          Запустить, несмотря на предупреждения
        </label>
      ) : null}
    </section>
  );
}
function Status({ value }) {
  return (
    <span className={`vm-status vm-status--${value}`}>
      {workflowStatus[value] || value}
    </span>
  );
}
function Progress({ value = 0 }) {
  return (
    <span
      className="vm-progress"
      role="progressbar"
      aria-valuemin="0"
      aria-valuemax="100"
      aria-valuenow={value}
    >
      <i style={{ width: `${value}%` }} />
    </span>
  );
}

function VmDrawer({ titleId, className = "", onClose, children }) {
  const ref = useDialogAccessibility(true, onClose);
  return createPortal(
    <div
      className="vm-drawer-overlay"
      role="presentation"
      onMouseDown={(event) => event.target === event.currentTarget && onClose()}
    >
      <aside
        ref={ref}
        tabIndex={-1}
        className={`vm-drawer ${className}`.trim()}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        {children}
      </aside>
    </div>,
    document.body,
  );
}

function WorkflowDrawer({
  item,
  loading,
  onClose,
  onCancel,
  onRetry,
  onNavigate,
}) {
  return (
    <VmDrawer titleId="vm-workflow-title" onClose={onClose}>
      <header>
        <div>
          <span>Процесс</span>
          <h2 id="vm-workflow-title">{workflowTitle(item)}</h2>
        </div>
        <button onClick={onClose} aria-label="Закрыть">
          ×
        </button>
      </header>
      {loading || !item ? (
        <p>Загрузка процесса…</p>
      ) : (
        <>
          <div className="vm-drawer-summary">
            <Status value={item.status} />
            <strong>{item.progress_percent}%</strong>
            <span>{item.workflow_id}</span>
          </div>
          <Progress value={item.progress_percent} />
          <p className="vm-workflow-time">
            Запущен: {date(item.created_at)} · обновлён: {date(item.updated_at)}
          </p>
          <ol className="vm-step-list">
            {item.steps.map((step) => (
              <li className={`is-${step.status}`} key={step.step_key}>
                <span>{step.status === "completed" ? "✓" : step.position}</span>
                <div>
                  <strong>{stepLabels[step.step_key] || step.step_key}</strong>
                  <small>
                    {step.message || workflowStatus[step.status] || step.status}
                  </small>
                  {step.error?.message ? <em>{step.error.message}</em> : null}
                </div>
                <b>{step.progress_percent}%</b>
              </li>
            ))}
          </ol>
          {item.error?.message ? (
            <div className="inline-error" role="alert">
              {item.error.message}
            </div>
          ) : null}
          <div className="action-row">
            {item.can_cancel ? (
              <Button variant="danger" onClick={onCancel}>
                Остановить
              </Button>
            ) : null}
            {item.can_retry ? (
              <Button onClick={onRetry}>Повторить с места сбоя</Button>
            ) : null}
            {item.operation_id ? (
              <a
                className="button secondary"
                href={`/operations?operation=${encodeURIComponent(item.operation_id)}`}
                onClick={(event) => {
                  if (!event.metaKey && !event.ctrlKey) {
                    event.preventDefault();
                    navigateHref(
                      `/operations?operation=${encodeURIComponent(item.operation_id)}`,
                      onNavigate,
                    );
                  }
                }}
              >
                Открыть операцию
              </a>
            ) : null}
            {!item.can_retry && !item.can_cancel ? (
              <Button
                variant="secondary"
                onClick={() => onNavigate?.("/vulnerabilities")}
              >
                Открыть уязвимости
              </Button>
            ) : null}
          </div>
        </>
      )}
    </VmDrawer>
  );
}

function CampaignDrawer({
  item,
  loading,
  permissions,
  showAlert,
  onWorkflow,
  onRefresh,
  onReread,
  onClose,
}) {
  const [draft, setDraft] = useState(null);
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState(false);
  useEffect(() => {
    if (item && !draft) setDraft(campaignDraft(item));
  }, [item, draft]);
  const save = async () => {
    setBusy(true);
    try {
      const next = await api(`/api/remediation/campaigns/${item.campaign_id}`, {
        method: "PATCH",
        body: JSON.stringify({ ...draft, due_at: draft.due_at || null }),
      });
      setDraft(campaignDraft(next));
      showAlert("Кампания обновлена.", "success");
      await onRefresh();
    } catch (error) {
      if (error.code === "VERSION_CONFLICT") setConflict(true);
      showAlert(error.operatorMessage || error.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const reread = async () => {
    setBusy(true);
    try {
      const result = await onReread();
      if (result.error) throw result.error;
      setDraft(campaignDraft(result.data));
      setConflict(false);
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const verify = async () => {
    setBusy(true);
    try {
      const result = await api(
        `/api/remediation/campaigns/${item.campaign_id}/verify`,
        {
          method: "POST",
          headers: {
            "X-Idempotency-Key": createIdempotencyKey("campaign-verify"),
          },
        },
      );
      showAlert("Проверочное сканирование запущено.", "success");
      onWorkflow(result.workflow_id);
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <VmDrawer
      titleId="vm-campaign-title"
      className="vm-campaign-drawer"
      onClose={onClose}
    >
      <header>
        <div>
          <span>Кампания устранения</span>
          <h2 id="vm-campaign-title">{item?.name || "Загрузка…"}</h2>
        </div>
        <button onClick={onClose} aria-label="Закрыть">
          ×
        </button>
      </header>
      {loading || !item || !draft ? (
        <p>Загрузка кампании…</p>
      ) : (
        <>
          <div className="form-grid">
            <label>
              Название
              <input
                value={draft.name}
                onChange={(event) =>
                  setDraft({ ...draft, name: event.target.value })
                }
              />
            </label>
            <label>
              Ответственный
              <input
                value={draft.assignee}
                onChange={(event) =>
                  setDraft({ ...draft, assignee: event.target.value })
                }
              />
            </label>
            <label>
              Срок
              <input
                type="datetime-local"
                value={draft.due_at}
                onChange={(event) =>
                  setDraft({ ...draft, due_at: event.target.value })
                }
              />
            </label>
            <label>
              Статус
              <select
                value={draft.status}
                onChange={(event) =>
                  setDraft({ ...draft, status: event.target.value })
                }
              >
                {["draft", "active", "completed", "cancelled"].map((value) => (
                  <option key={value} value={value}>
                    {campaignStatusLabel(value)}
                  </option>
                ))}
              </select>
            </label>
            <label className="span-2">
              Комментарий
              <textarea
                value={draft.comment}
                onChange={(event) =>
                  setDraft({ ...draft, comment: event.target.value })
                }
              />
            </label>
          </div>
          {conflict ? (
            <div role="alert" className="inline-error">
              Кампанию изменил другой пользователь.
              <Button busy={busy} variant="secondary" onClick={reread}>
                Перечитать кампанию
              </Button>
            </div>
          ) : null}
          <div className="action-row">
            <Button
              busy={busy}
              disabled={conflict || !permissions.has("risk.manage")}
              onClick={save}
            >
              Сохранить
            </Button>
            <Button
              busy={busy}
              disabled={
                !permissions.has("tasks.execute") ||
                !permissions.has("risk.manage") ||
                !permissions.has("remediation.manage")
              }
              onClick={verify}
            >
              Запустить проверку
            </Button>
          </div>
          {item.asset_group_id ? (
            <p className="vm-workflow-time">
              Группа активов:{" "}
              <a
                href={`/asset-groups?group=${encodeURIComponent(item.asset_group_id)}`}
              >
                {item.asset_group_name || item.asset_group_id}
              </a>
            </p>
          ) : null}
          <h3>Кейсы · {item.cases?.length || 0}</h3>
          <div className="vm-case-list">
            {(item.cases || []).map((entry) => (
              <a
                href={`/remediation?case=${encodeURIComponent(entry.case_id)}`}
                key={entry.case_id}
              >
                <span className={`severity severity--${entry.severity}`}>
                  {severityLabel(entry.severity)}
                </span>
                <div>
                  <strong>{entry.cve || entry.title}</strong>
                  <small>{entry.asset_id}</small>
                </div>
                <b>{remediationStatusLabel(entry.status)}</b>
              </a>
            ))}
          </div>
          <details>
            <summary>История кампании ({item.events?.length || 0})</summary>
            <ul className="audit-list">
              {(item.events || []).map((event) => (
                <li key={event.event_id}>
                  <strong>{event.event_type}</strong> · {date(event.created_at)}
                </li>
              ))}
            </ul>
          </details>
        </>
      )}
    </VmDrawer>
  );
}

function campaignDraft(item) {
  return {
    name: item.name,
    assignee: item.assignee || "",
    due_at: inputDate(item.due_at),
    status: item.status,
    comment: item.comment || "",
    expected_version: item.version,
  };
}

function queryValue(key) {
  return typeof window === "undefined"
    ? null
    : new URLSearchParams(window.location.search).get(key);
}
function navigateHref(href, onNavigate) {
  if (/[?#]/.test(href) && typeof window !== "undefined") {
    window.history.pushState({}, "", href);
    window.dispatchEvent(new PopStateEvent("popstate"));
  } else onNavigate?.(href);
}
function normalizeAttentionHref(item) {
  if (
    item.href &&
    item.type === "coverage" &&
    String(item.href).startsWith("/asset-cards/")
  ) {
    return `/asset-cards?asset_id=${encodeURIComponent(item.id)}`;
  }
  if (
    item.type === "task" &&
    String(item.href || "").startsWith("/scanner-tasks")
  ) {
    return String(item.href).replace(/^\/scanner-tasks/, "/tasks");
  }
  if (
    item.type === "automation" &&
    String(item.href || "").startsWith("/automations/runs")
  ) {
    return `/automations?run=${encodeURIComponent(item.id)}`;
  }
  return (
    item.href ||
    (item.type === "case"
      ? `/remediation?case=${encodeURIComponent(item.id)}`
      : "/operations")
  );
}
function setQuery(values) {
  if (typeof window === "undefined") return;
  const params = new URLSearchParams(
    Object.entries(values).filter(([, value]) => value),
  );
  window.history.replaceState({}, "", `/vm${params.size ? `?${params}` : ""}`);
}
function date(value) {
  if (!value) return "без срока";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleString("ru-RU");
}
function inputDate(value) {
  if (!value) return "";
  const parsed = new Date(value);
  return new Date(parsed.getTime() - parsed.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
function workflowTitle(item) {
  const request = item?.request || {};
  if (request.asset_group_id)
    return request.options?.mode === "group_scan"
      ? "Сканирование группы"
      : "Проверка группы";
  return item?.kind === "verification"
    ? "Проверка кампании"
    : "Полное сканирование";
}
function workflowSubject(item) {
  const request = item?.request || {};
  return (
    item?.task_id ||
    item?.campaign_id ||
    request.asset_group_id ||
    item?.workflow_id ||
    ""
  );
}
function readPreferences(key) {
  if (typeof localStorage === "undefined") return {};
  try {
    const value = JSON.parse(localStorage.getItem(key) || "{}");
    return {
      taskId: typeof value.taskId === "string" ? value.taskId : "",
      options:
        value.options && typeof value.options === "object"
          ? {
              precheck_enabled: Boolean(value.options.precheck_enabled),
              require_clean_jobs: Boolean(value.options.require_clean_jobs),
              task_timeout_minutes: Math.min(
                1440,
                Math.max(1, Number(value.options.task_timeout_minutes) || 120),
              ),
            }
          : undefined,
    };
  } catch {
    return {};
  }
}
