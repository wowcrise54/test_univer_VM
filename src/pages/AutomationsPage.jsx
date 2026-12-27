import { messageLabel } from "../shared/labels.js";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { formatDate } from "../shared/format.js";
import { useRef, useState } from "react";
import { api } from "../api/client.js";
import {
  Button,
  ConfirmDialog,
  Disclosure,
  Field,
  Panel,
  Toggle,
} from "../shared/ui.jsx";

const DEFAULT_SCHEDULE = {
  task_id: "",
  name: "",
  cron_expression: "0 2 * * *",
  timezone: "Asia/Yekaterinburg",
  enabled: true,
};

// Common schedules are picked from a list; «Свой cron» keeps full control.
const REPEAT_OPTIONS = [
  ["daily", "Ежедневно"],
  ["weekdays", "По будням"],
  ["weekly", "Еженедельно (пн)"],
  ["monthly", "Ежемесячно (1-го числа)"],
  ["custom", "Свой cron"],
];
const REPEAT_DAYS = {
  daily: "* * *",
  weekdays: "* * 1-5",
  weekly: "* * 1",
  monthly: "1 * *",
};

function parseCron(expression) {
  const match = /^(\d{1,2}) (\d{1,2}) (.+)$/.exec(String(expression).trim());
  const repeat = match
    ? Object.keys(REPEAT_DAYS).find((key) => REPEAT_DAYS[key] === match[3])
    : null;
  if (!repeat || Number(match[1]) > 59 || Number(match[2]) > 23) {
    return { repeat: "custom", time: "02:00" };
  }
  return {
    repeat,
    time: `${match[2].padStart(2, "0")}:${match[1].padStart(2, "0")}`,
  };
}

function buildCron(repeat, time) {
  const [hours, minutes] = String(time || "02:00").split(":");
  return `${Number(minutes) || 0} ${Number(hours) || 0} ${REPEAT_DAYS[repeat]}`;
}

function describeCron(expression) {
  const { repeat, time } = parseCron(expression);
  if (repeat === "custom") return expression;
  const label = REPEAT_OPTIONS.find(([value]) => value === repeat)[1];
  return `${label}, ${time}`;
}

export function AutomationsPage({ showAlert }) {
  const [tab, setTab] = useState("schedules");
  const [unreadOnly, setUnreadOnly] = useState(true);
  const [busy, setBusy] = useState({});
  const busyRef = useRef(new Set());
  const [scheduleForm, setScheduleForm] = useState(DEFAULT_SCHEDULE);
  const [selectedRun, setSelectedRun] = useState(null);

  const runbooksQuery = useQuery({
    queryKey: ["automations", "runbooks"],
    queryFn: () => api("/api/automations/runbooks"),
  });
  const schedulesQuery = useQuery({
    queryKey: ["automations", "schedules"],
    queryFn: () => api("/api/automations/schedules"),
  });
  const runsQuery = useQuery({
    queryKey: ["automations", "runs"],
    queryFn: () => api("/api/automations/runs"),
    refetchInterval: (query) =>
      (query.state.data?.rows || []).some((item) =>
        ["queued", "running", "cancelling"].includes(item.status),
      )
        ? 2000
        : false,
  });
  const notificationsQuery = useQuery({
    queryKey: [
      "automations",
      "notifications",
      unreadOnly ? "unread" : "history",
    ],
    queryFn: () =>
      api(
        unreadOnly
          ? "/api/notifications?unread_only=true"
          : "/api/notifications",
      ),
  });
  const scannerTasksQuery = useQuery({
    queryKey: ["automations", "scanner-tasks"],
    queryFn: () => api("/api/scanner-tasks"),
  });

  const runbooks = runbooksQuery.data?.rows || [];
  const schedules = schedulesQuery.data?.rows || [];
  const runs = runsQuery.data?.rows || [];
  const notifications = notificationsQuery.data || { rows: [], unread: 0 };
  const scannerTaskData = scannerTasksQuery.data;
  const scannerTasks = Array.isArray(scannerTaskData)
    ? scannerTaskData
    : scannerTaskData?.rows || [];
  const queries = [
    runbooksQuery,
    schedulesQuery,
    runsQuery,
    notificationsQuery,
    scannerTasksQuery,
  ];

  const refreshAll = () =>
    Promise.allSettled(queries.map((query) => query.refetch()));

  const perform = async (key, action, success) => {
    if (busyRef.current.has(key)) return false;
    busyRef.current.add(key);
    setBusy((current) => ({ ...current, [key]: true }));
    try {
      await action();
      await refreshAll();
      if (success) showAlert(success, "success");
      return true;
    } catch (error) {
      showAlert(error.message, "error");
      return false;
    } finally {
      busyRef.current.delete(key);
      setBusy((current) => ({ ...current, [key]: false }));
    }
  };

  const createSchedule = async () => {
    const required = [
      [scheduleForm.task_id, "Выберите задачу."],
      [scheduleForm.name.trim(), "Введите название расписания."],
      [scheduleForm.cron_expression.trim(), "Укажите расписание."],
      [scheduleForm.timezone.trim(), "Укажите часовой пояс."],
    ];
    const invalid = required.find(([value]) => !value);
    if (invalid) {
      showAlert(invalid[1], "error");
      return;
    }

    const task = scannerTasks.find(
      (item) => item.mp_task_id === scheduleForm.task_id,
    );
    const created = await perform(
      "schedule:create",
      async () => {
        let runbook;
        try {
          runbook = await api("/api/automations/runbooks", {
            method: "POST",
            body: JSON.stringify({
              name: scheduleForm.name.trim(),
              description:
                "Служебный сценарий для запуска задачи MP VM по расписанию.",
              steps: [
                {
                  step_id: "scheduled-scan",
                  type: "scanner_task_start",
                  config: {
                    task_id: scheduleForm.task_id,
                    wait: true,
                    timeout_seconds: 7200,
                    options: {
                      precheck_enabled: false,
                      task_timeout_minutes: 120,
                      require_clean_jobs: false,
                    },
                  },
                  condition: null,
                  on_error: "stop",
                  max_retries: 0,
                },
              ],
            }),
          });
          await api(`/api/automations/runbooks/${runbook.runbook_id}/publish`, {
            method: "POST",
            body: JSON.stringify({ confirm_name: null }),
          });
          await api("/api/automations/schedules", {
            method: "POST",
            body: JSON.stringify({
              runbook_id: runbook.runbook_id,
              name: scheduleForm.name.trim(),
              cron_expression: scheduleForm.cron_expression.trim(),
              timezone: scheduleForm.timezone.trim(),
              enabled: scheduleForm.enabled,
            }),
          });
        } catch (error) {
          if (runbook?.runbook_id) {
            try {
              await api(`/api/automations/runbooks/${runbook.runbook_id}`, {
                method: "DELETE",
              });
            } catch {
              // Preserve the original failure; cleanup can be retried separately.
            }
          }
          throw error;
        }
      },
      `Расписание для задачи «${task?.name || scheduleForm.task_id}» создано.`,
    );
    if (created) setScheduleForm(DEFAULT_SCHEDULE);
  };

  const parsedCron = parseCron(scheduleForm.cron_expression);
  const repeat = scheduleForm.custom_cron ? "custom" : parsedCron.repeat;
  const repeatTime = parsedCron.time;
  const runbookById = new Map(
    runbooks.map((runbook) => [runbook.runbook_id, runbook]),
  );
  const taskById = new Map(scannerTasks.map((task) => [task.mp_task_id, task]));
  const tabs = [
    ["schedules", "Расписания"],
    ["runs", "Запуски"],
    ["notifications", `Уведомления · ${notifications.unread || 0}`],
  ];

  return (
    <>
      <AutomationTabs tab={tab} tabs={tabs} onChange={setTab} />

      {tab === "schedules" && (
        <Panel
          id="automation-panel-schedules"
          role="tabpanel"
          aria-labelledby="automation-tab-schedules"
          title="Расписания"
        >
          <Disclosure
            key={schedulesQuery.isSuccess ? "loaded" : "loading"}
            title="Новое расписание"
            defaultOpen={!schedulesQuery.isSuccess || !schedules.length}
          >
            {scannerTasksQuery.isError ? (
              <AutomationQueryError
                label="задачи сканирования"
                query={scannerTasksQuery}
              />
            ) : null}
            <div className="form-grid form-grid--four automation-schedule-form">
              <Field label="Задача">
                <select
                  value={scheduleForm.task_id}
                  disabled={scannerTasksQuery.isPending}
                  onChange={(event) =>
                    setScheduleForm({
                      ...scheduleForm,
                      task_id: event.target.value,
                    })
                  }
                >
                  <option value="">
                    {scannerTasksQuery.isPending
                      ? "Загрузка задач…"
                      : "Выберите задачу"}
                  </option>
                  {scannerTasks.map((task) => (
                    <option key={task.mp_task_id} value={task.mp_task_id}>
                      {task.name || task.mp_task_id}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Название расписания">
                <input
                  value={scheduleForm.name}
                  onChange={(event) =>
                    setScheduleForm({
                      ...scheduleForm,
                      name: event.target.value,
                    })
                  }
                />
              </Field>
              <Field label="Повтор">
                <select
                  value={repeat}
                  onChange={(event) =>
                    setScheduleForm({
                      ...scheduleForm,
                      cron_expression:
                        event.target.value === "custom"
                          ? scheduleForm.cron_expression
                          : buildCron(event.target.value, repeatTime),
                      custom_cron: event.target.value === "custom",
                    })
                  }
                >
                  {REPEAT_OPTIONS.map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              {repeat === "custom" ? (
                <Field label="Cron">
                  <input
                    aria-label="Cron"
                    value={scheduleForm.cron_expression}
                    title="Минута · час · день месяца · месяц · день недели"
                    onChange={(event) =>
                      setScheduleForm({
                        ...scheduleForm,
                        cron_expression: event.target.value,
                      })
                    }
                  />
                </Field>
              ) : (
                <Field label="Время">
                  <input
                    type="time"
                    value={repeatTime}
                    onChange={(event) =>
                      setScheduleForm({
                        ...scheduleForm,
                        cron_expression: buildCron(repeat, event.target.value),
                      })
                    }
                  />
                </Field>
              )}
              <Field label="Часовой пояс">
                <input
                  value={scheduleForm.timezone}
                  onChange={(event) =>
                    setScheduleForm({
                      ...scheduleForm,
                      timezone: event.target.value,
                    })
                  }
                />
              </Field>
            </div>
            <div className="action-row">
              <Toggle
                label="Включено"
                checked={scheduleForm.enabled}
                onChange={(enabled) =>
                  setScheduleForm({ ...scheduleForm, enabled })
                }
              />
              <Button busy={busy["schedule:create"]} onClick={createSchedule}>
                Создать расписание
              </Button>
            </div>
          </Disclosure>

          <SchedulesTable
            schedules={schedules}
            query={schedulesQuery}
            runbookById={runbookById}
            taskById={taskById}
            busy={busy}
            perform={perform}
          />
        </Panel>
      )}

      {tab === "runs" && (
        <RunsPanel
          runs={runs}
          query={runsQuery}
          selectedRun={selectedRun}
          setSelectedRun={setSelectedRun}
          busy={busy}
          perform={perform}
        />
      )}

      {tab === "notifications" && (
        <NotificationsPanel
          notifications={notifications}
          unreadOnly={unreadOnly}
          setUnreadOnly={setUnreadOnly}
          query={notificationsQuery}
          busy={busy}
          perform={perform}
        />
      )}
    </>
  );
}

function AutomationTabs({ tab, tabs, onChange }) {
  return (
    <div
      className="automation-tabs"
      role="tablist"
      aria-label="Разделы автоматизации"
    >
      {tabs.map(([id, label], index) => (
        <button
          type="button"
          role="tab"
          id={`automation-tab-${id}`}
          aria-controls={`automation-panel-${id}`}
          aria-selected={tab === id}
          tabIndex={tab === id ? 0 : -1}
          key={id}
          className={tab === id ? "is-active" : ""}
          onClick={() => onChange(id)}
          onKeyDown={(event) => {
            if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key))
              return;
            event.preventDefault();
            const nextIndex =
              event.key === "Home"
                ? 0
                : event.key === "End"
                  ? tabs.length - 1
                  : (index +
                      (event.key === "ArrowRight" ? 1 : -1) +
                      tabs.length) %
                    tabs.length;
            onChange(tabs[nextIndex][0]);
            event.currentTarget.parentElement
              ?.querySelectorAll('[role="tab"]')
              ?.[nextIndex]?.focus();
          }}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

function SchedulesTable({
  schedules,
  query,
  runbookById,
  taskById,
  busy,
  perform,
}) {
  const [deleting, setDeleting] = useState(null);
  return (
    <div className="table-shell">
      <table className="action-table">
        <thead>
          <tr>
            <th>Название</th>
            <th>Задача</th>
            <th>Расписание</th>
            <th>Следующий запуск</th>
            <th>Статус</th>
            <th>Действия</th>
          </tr>
        </thead>
        <tbody>
          {query.isPending ? (
            <LoadingRow columns="6" label="Загрузка расписаний…" />
          ) : query.isError ? (
            <ErrorRow columns="6" label="расписания" query={query} />
          ) : schedules.length ? (
            schedules.map((item) => {
              const runbook = runbookById.get(item.runbook_id);
              const step = (runbook?.draft?.steps || []).find(
                (value) => value.type === "scanner_task_start",
              );
              const taskId = step?.config?.task_id;
              const task = taskById.get(taskId);
              return (
                <tr key={item.schedule_id}>
                  <td>{item.name}</td>
                  <td data-label="Задача">
                    <strong title={taskId || undefined}>
                      {task?.name || taskId || item.runbook_name || "—"}
                    </strong>
                  </td>
                  <td data-label="Расписание">
                    <span title={item.cron_expression}>
                      {describeCron(item.cron_expression)}
                    </span>
                    <small>{item.timezone}</small>
                  </td>
                  <td data-label="Следующий запуск">
                    {formatDate(item.next_run_at)}
                  </td>
                  <td data-label="Статус">
                    {item.enabled
                      ? runStatusLabel(item.last_status) || "Включено"
                      : "На паузе"}
                  </td>
                  <td>
                    <div className="row-actions">
                      <Button
                        variant="tiny"
                        busy={busy[`schedule:toggle:${item.schedule_id}`]}
                        onClick={() =>
                          perform(`schedule:toggle:${item.schedule_id}`, () =>
                            api(
                              `/api/automations/schedules/${item.schedule_id}`,
                              {
                                method: "PUT",
                                body: JSON.stringify({
                                  runbook_id: item.runbook_id,
                                  name: item.name,
                                  cron_expression: item.cron_expression,
                                  timezone: item.timezone,
                                  enabled: !item.enabled,
                                }),
                              },
                            ),
                          )
                        }
                      >
                        {item.enabled ? "Пауза" : "Включить"}
                      </Button>
                      <Button
                        variant="tiny-danger"
                        busy={busy[`schedule:delete:${item.schedule_id}`]}
                        onClick={() => setDeleting(item)}
                      >
                        Удалить
                      </Button>
                    </div>
                  </td>
                </tr>
              );
            })
          ) : (
            <EmptyRow columns="6" label="Расписаний нет." />
          )}
        </tbody>
      </table>
      <ConfirmDialog
        open={Boolean(deleting)}
        title={`Удалить расписание «${deleting?.name || ""}»?`}
        confirmLabel="Удалить"
        busy={busy[`schedule:delete:${deleting?.schedule_id}`]}
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          const item = deleting;
          await perform(
            `schedule:delete:${item.schedule_id}`,
            () =>
              api(`/api/automations/schedules/${item.schedule_id}`, {
                method: "DELETE",
              }),
            "Расписание удалено.",
          );
          setDeleting(null);
        }}
      />
    </div>
  );
}

function runStatusLabel(status) {
  if (!status) return "";
  return (
    {
      queued: "В очереди",
      running: "Выполняется",
      cancelling: "Останавливается",
      completed: "Завершён",
      succeeded: "Завершён",
      failed: "Ошибка",
      cancelled: "Отменён",
      skipped: "Пропущен",
    }[status] || status
  );
}

function RunsPanel({
  runs,
  query,
  selectedRun,
  setSelectedRun,
  busy,
  perform,
}) {
  return (
    <div
      id="automation-panel-runs"
      role="tabpanel"
      aria-labelledby="automation-tab-runs"
    >
      <Panel
        title="История запусков"
        action={
          <Button
            variant="secondary"
            busy={busy["refresh:all"]}
            onClick={() => perform("refresh:all", () => Promise.resolve())}
          >
            Обновить
          </Button>
        }
      >
        <div className="table-shell">
          <table className="action-table">
            <thead>
              <tr>
                <th>Расписание</th>
                <th>Триггер</th>
                <th>Статус</th>
                <th>Этап</th>
                <th>Создан</th>
                <th>Действия</th>
              </tr>
            </thead>
            <tbody>
              {query.isPending ? (
                <LoadingRow columns="6" label="Загрузка запусков…" />
              ) : query.isError ? (
                <ErrorRow columns="6" label="историю запусков" query={query} />
              ) : runs.length ? (
                runs.map((item) => (
                  <tr key={item.run_id}>
                    <td>{item.runbook_name || item.runbook_id}</td>
                    <td data-label="Триггер">{item.trigger_type}</td>
                    <td data-label="Статус">
                      <span
                        className={`operation-status operation-status--${item.status}`}
                      >
                        {item.status}
                      </span>
                    </td>
                    <td data-label="Этап">{item.current_step + 1}</td>
                    <td data-label="Создан">{formatDate(item.created_at)}</td>
                    <td>
                      <div className="row-actions">
                        <Button
                          variant="tiny"
                          busy={busy[`run:detail:${item.run_id}`]}
                          onClick={() =>
                            perform(`run:detail:${item.run_id}`, async () =>
                              setSelectedRun(
                                await api(
                                  `/api/automations/runs/${item.run_id}`,
                                ),
                              ),
                            )
                          }
                        >
                          Этапы
                        </Button>
                        <Button
                          variant="tiny"
                          disabled={
                            !["queued", "running", "cancelling"].includes(
                              item.status,
                            )
                          }
                          busy={busy[`run:cancel:${item.run_id}`]}
                          onClick={() =>
                            perform(
                              `run:cancel:${item.run_id}`,
                              () =>
                                api(
                                  `/api/automations/runs/${item.run_id}/cancel`,
                                  { method: "POST" },
                                ),
                              "Отмена запрошена.",
                            )
                          }
                        >
                          Отменить
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <EmptyRow columns="6" label="Запусков пока нет." />
              )}
            </tbody>
          </table>
        </div>
      </Panel>
      {selectedRun ? (
        <Panel
          title={`Этапы запуска ${selectedRun.run_id}`}
          action={
            <Button variant="ghost" onClick={() => setSelectedRun(null)}>
              Закрыть
            </Button>
          }
        >
          <div className="automation-run-steps">
            {(selectedRun.steps || []).map((step) => (
              <article key={step.step_index}>
                <strong>
                  {step.step_index + 1}. {step.step_id}
                </strong>
                <span>
                  {step.step_type} · {step.status} · попыток {step.attempts}
                </span>
                {step.error ? <p>{step.error}</p> : null}
                <details>
                  <summary>Вход и результат</summary>
                  <pre>
                    {JSON.stringify(
                      { input: step.input, output: step.output },
                      null,
                      2,
                    )}
                  </pre>
                </details>
              </article>
            ))}
          </div>
        </Panel>
      ) : null}
    </div>
  );
}

function NotificationsPanel({
  notifications,
  query,
  busy,
  perform,
  unreadOnly,
  setUnreadOnly,
}) {
  const queryClient = useQueryClient();
  const [readIds, setReadIds] = useState(() => new Set());
  const allRows = notifications.rows.map((item) =>
    readIds.has(item.notification_id) ? { ...item, is_read: true } : item,
  );
  const rows = unreadOnly ? allRows.filter((item) => !item.is_read) : allRows;
  const markRead = async (item) => {
    await api("/api/notifications/" + item.notification_id + "/read", {
      method: "POST",
    });
    setReadIds((current) => new Set([...current, item.notification_id]));
    await queryClient.invalidateQueries({
      queryKey: ["automations", "notifications"],
      refetchType: "none",
    });
  };
  return (
    <Panel
      id="automation-panel-notifications"
      role="tabpanel"
      aria-labelledby="automation-tab-notifications"
      title="Центр уведомлений"
    >
      <div className="operation-detail-actions" aria-label="Режим уведомлений">
        <Button
          variant="secondary"
          aria-pressed={unreadOnly}
          onClick={() => setUnreadOnly(true)}
        >
          Непрочитанные
        </Button>
        <Button
          variant="secondary"
          aria-pressed={!unreadOnly}
          onClick={() => setUnreadOnly(false)}
        >
          История
        </Button>
      </div>
      <div className="automation-notifications">
        {query.isPending ? (
          <div className="query-state" role="status">
            Загрузка уведомлений…
          </div>
        ) : null}
        {query.isError ? (
          <AutomationQueryError label="уведомления" query={query} />
        ) : null}
        {!query.isPending && !query.isError
          ? rows.map((item) => (
              <article
                key={item.notification_id}
                className={`automation-notification automation-notification--${item.level} ${item.is_read ? "is-read" : ""}`}
              >
                <div>
                  <strong>{item.title}</strong>
                  <p>{messageLabel(item.message)}</p>
                  <small>
                    {formatDate(item.created_at)} · {item.event_type}
                  </small>
                </div>
                {!item.is_read ? (
                  <Button
                    variant="tiny"
                    busy={busy[`notification:read:${item.notification_id}`]}
                    onClick={() =>
                      perform("notification:read:" + item.notification_id, () =>
                        markRead(item),
                      )
                    }
                  >
                    Прочитано
                  </Button>
                ) : null}
              </article>
            ))
          : null}
        {!query.isPending && !query.isError && !rows.length ? (
          <div className="query-state">Уведомлений пока нет.</div>
        ) : null}
      </div>
    </Panel>
  );
}

function LoadingRow({ columns, label }) {
  return (
    <tr>
      <td colSpan={columns} className="empty-cell" role="status">
        {label}
      </td>
    </tr>
  );
}

function EmptyRow({ columns, label }) {
  return (
    <tr>
      <td colSpan={columns} className="empty-cell">
        {label}
      </td>
    </tr>
  );
}

function ErrorRow({ columns, label, query }) {
  return (
    <tr>
      <td colSpan={columns} className="empty-cell">
        <AutomationQueryError label={label} query={query} />
      </td>
    </tr>
  );
}

function AutomationQueryError({ label, query }) {
  return (
    <div className="query-state query-state--error" role="alert">
      <span>
        Не удалось загрузить {label}:{" "}
        {query.error?.message || "сервис недоступен"}.
      </span>
      <Button variant="tiny" onClick={() => query.refetch()}>
        Повторить
      </Button>
    </div>
  );
}
