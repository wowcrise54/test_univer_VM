import { useState } from "react";
import { usePolling } from "../../shared/usePolling.ts";
import { api } from "../../api/client.js";
import { Button, ConfirmDialog } from "../../shared/ui.jsx";
import {
  operationKindLabel,
  operationStatusLabel,
} from "../../shared/labels.js";
import { RemovalChecks } from "./RemovalChecks.jsx";
import { alertScopes, canReadSource } from "./alertScopes.js";
import "./jobs.css";

const states = {
  running: "В работе",
  queued: "В очереди",
  failed: "С ошибкой",
  cancelled: "Отменены",
  done: "Завершены",
};
const kinds = {
  assessment: "Оценка актива",
  analytics: "Аналитика уязвимостей",
  risk_projection: "Пересчёт сводки риска",
  operations_projection: "Публикация операций",
  operations_repair: "Сверка реестра операций",
  sweep: "Поиск активов для оценки",
  audit_retention: "Очистка журнала аудита",
  backfill: "Обновление поискового индекса",
  remediation: "Сверка устранения уязвимостей",
  remediation_batch: "Пакет сверки",
};
const path = "/api/system/jobs";

const sources = {
  local: "Локальная очередь",
  operations: "Операции",
  automations: "Автоматизации",
};
const health = { ok: "На связи", delayed: "Задержка", down: "Нет связи" };

function activityStatus(status) {
  return (
    {
      succeeded: "Завершено",
      skipped: "Пропущено",
      completed_with_warnings: "С предупреждениями",
      warning: "Предупреждение",
    }[status] ?? operationStatusLabel(status)
  );
}

function Activity({ source, rows }) {
  const runs = source === "automations";
  return (
    <div className="jobs-scroll">
      <table className="action-table">
        <thead>
          <tr>
            <th>{runs ? "Сценарий" : "Операция"}</th>
            <th>Состояние</th>
            <th>{runs ? "Текущий шаг" : "Прогресс"}</th>
            <th>Обновлено</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>
              <td>
                {runs ? row.kind : operationKindLabel(row.kind)}
                {row.dry_run && " · Пробный запуск"}
                <small>
                  {runs ? (
                    row.id
                  ) : (
                    <a
                      href={
                        "/operations?operation=" + encodeURIComponent(row.id)
                      }
                    >
                      {row.id}
                    </a>
                  )}
                </small>
              </td>
              <td data-label="Состояние">{activityStatus(row.status)}</td>
              <td data-label={runs ? "Текущий шаг" : "Прогресс"}>
                {runs
                  ? row.status === "queued"
                    ? "—"
                    : row.current_step + 1
                  : row.progress + "%"}
              </td>
              <td data-label="Обновлено">
                {new Date(row.updated_at).toLocaleString("ru-RU")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function JobsPage({ currentUser, search = "", onNavigate }) {
  const location = new URLSearchParams(search);
  const category = location.get("alert");
  const scope = Object.hasOwn(alertScopes, category)
    ? alertScopes[category]
    : null;
  const initialSource = scope?.source || location.get("source") || "local";
  const [source, setSource] = useState(initialSource);
  const allowed = canReadSource(currentUser, source);
  const local = source === "local";
  const [state, setState] = useState("");
  const [pages, setPages] = useState([]);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [pending, setPending] = useState(null);
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  const manage = currentUser?.permissions?.includes("security.jobs.manage");
  const before = pages.at(-1);
  const refresh = () => setRevision((n) => n + 1);

  const params = new URLSearchParams();
  if (!local && !scope) params.set("source", source);
  if (state) params.set(local ? "state" : "status", state);
  if (before) params.set(local ? "before" : "offset", before);
  const url =
    path +
    (scope ? "/alerts/" + category : "") +
    (params.size ? "?" + params : "");
  const onFailure = (failure) => {
    setData(null);
    setError(failure.message);
  };
  usePolling(
    allowed ? `${url}:${revision}` : null,
    10000,
    async (signal) => {
      try {
        const result = await api(url, { signal });
        if (signal.aborted) return false;
        setData(result);
        setError("");
      } catch (failure) {
        if (signal.aborted) return false;
        onFailure(failure);
        return ![401, 403, 404].includes(failure.status);
      }
      return true;
    },
    onFailure,
    0,
  );

  async function submit() {
    const retry = pending.state === "failed";
    setBusy(true);
    try {
      await api(path + "/" + pending.id + (retry ? "/retry" : "/cancel"), {
        method: "POST",
        body: JSON.stringify({ expected_version: pending.version }),
      });
      setNotice(
        "Задание №" +
          pending.id +
          (retry ? " возвращено в очередь" : " отменено"),
      );
    } catch (e) {
      setNotice(e.message);
    } finally {
      setPending(null);
      setBusy(false);
      refresh();
    }
  }

  function navigate(filter, stack) {
    setState(filter);
    setPages(stack);
    setData(null);
    setNotice("");
    refresh();
  }

  const retry = pending?.state === "failed";
  const showSource = (key) => {
    if (onNavigate && (scope || key !== source)) {
      onNavigate(key === "local" ? "/jobs" : "/jobs?source=" + key);
      return;
    }
    setSource(key);
    navigate("", []);
  };
  if (!allowed)
    return (
      <section className="panel" role="alert">
        <p>Источник недоступен. Выберите локальную очередь.</p>
        <Button onClick={() => showSource("local")}>Локальная очередь</Button>
      </section>
    );
  return (
    <section className="panel jobs-panel" aria-label="Фоновые задания">
      <div className="jobs-bar">
        <h2>{scope?.label || "Очередь и исполнители"}</h2>
        <Button variant="secondary" onClick={refresh}>
          Обновить
        </Button>
      </div>
      {scope && (
        <div className="jobs-bar" role="status">
          <span>{scope.detail}</span>
          <Button variant="secondary" onClick={() => showSource(source)}>
            Снять фильтр
          </Button>
        </div>
      )}
      <div className="jobs-bar" role="group" aria-label="Источник">
        {Object.entries(sources).map(
          ([key, title]) =>
            canReadSource(currentUser, key) && (
              <Button
                key={key}
                aria-pressed={source === key}
                variant={source === key ? "primary" : "secondary"}
                onClick={() => showSource(key)}
              >
                {title}
              </Button>
            ),
        )}
      </div>
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      {!data && !error && <p>Загрузка…</p>}
      {data && (
        <>
          <div className="jobs-bar">
            <strong>
              Локальная очередь · <span>{data.nodes.message}</span>
            </strong>
            <span>Обработчики · {data.nodes.workers ?? "—"}</span>
            <span>Планировщики · {data.nodes.schedulers ?? "—"}</span>
            {data.outbox && (
              <>
                <span>Ожидают отправки · {data.outbox.pending}</span>
                <span>Старейшее событие · {data.outbox.oldest_seconds} с</span>
                <span>Сверить удаления · {data.outbox.manual_reviews}</span>
                <span>
                  Просроченные сканирования · {data.outbox.expired_scans ?? 0}
                </span>
              </>
            )}
            <span>Обновление каждые 10 с</span>
          </div>
          <div className="jobs-bar">
            {data.execution_mode === "embedded" ? (
              <span>Встроенное исполнение MP VM и автоматизаций</span>
            ) : (
              ["remote-worker", "automation-worker"].map((role) => {
                const node = data.executors?.[role];
                return (
                  <span key={role}>
                    <strong>{role}</strong> ·{" "}
                    {node ? health[node.state] : "Нет сигнала"}
                    {node &&
                      " · " + new Date(node.seen_at).toLocaleString("ru-RU")}
                  </span>
                );
              })
            )}
            {!local && (
              <a href={"/" + source}>Открыть раздел «{sources[source]}»</a>
            )}
          </div>
          {local && currentUser?.permissions?.includes("assets.read") && (
            <RemovalChecks rows={data.removals} />
          )}
          {!scope && (
            <div
              className="jobs-bar"
              role="group"
              aria-label="Состояние задания"
            >
              {Object.entries(
                local
                  ? { "": "Все", ...states }
                  : {
                      "": "Все",
                      ...Object.fromEntries(
                        [...new Set([...Object.keys(data.counts), state])]
                          .filter(Boolean)
                          .map((key) => [key, activityStatus(key)]),
                      ),
                    },
              ).map(([key, label]) => (
                <Button
                  key={key}
                  variant={state === key ? "primary" : "secondary"}
                  aria-pressed={state === key}
                  onClick={() => navigate(key, [])}
                >
                  {label}{" "}
                  {key
                    ? (data.counts[key] ?? 0)
                    : Object.values(data.counts).reduce((a, b) => a + b, 0)}
                </Button>
              ))}
            </div>
          )}
          {data.rows.length === 0 ? (
            <p>
              {scope
                ? "Сейчас нет записей по этому условию."
                : local
                  ? "Заданий нет"
                  : "Записей нет"}
            </p>
          ) : !local ? (
            <Activity source={source} rows={data.rows} />
          ) : (
            <div className="jobs-scroll">
              <table className="action-table">
                <thead>
                  <tr>
                    <th>Задание</th>
                    <th>Состояние</th>
                    <th>Прогресс</th>
                    <th>Попытки</th>
                    <th>Время</th>
                    {manage && <th>Действие</th>}
                  </tr>
                </thead>
                <tbody>
                  {data.rows.map((row) => {
                    const date = row.finished_at || row.available_at;
                    return (
                      <tr key={row.id}>
                        <td>
                          №{row.id} · {kinds[row.kind] ?? row.kind}
                          {row.parent_id && (
                            <small>Сверка №{row.parent_id}</small>
                          )}
                          {row.depends_on && (
                            <small>Зависит от №{row.depends_on}</small>
                          )}
                        </td>
                        <td data-label="Состояние">
                          {row.phase === "waiting_for_batches"
                            ? "Ожидает завершения пакетов"
                            : states[row.state]}
                          {row.expired && <small>Ожидает восстановления</small>}
                          {row.last_error && <small>{row.last_error}</small>}
                        </td>
                        <td data-label="Прогресс">
                          <progress
                            aria-label={"Прогресс №" + row.id}
                            max="100"
                            value={row.progress}
                          />{" "}
                          {row.progress}%
                        </td>
                        <td data-label="Попытки">{row.attempts}</td>
                        <td data-label="Время">
                          {date ? (
                            <>
                              {row.finished_at ? "Окончание" : "Запуск от"}
                              <small>
                                {new Date(date).toLocaleString("ru-RU")}
                              </small>
                            </>
                          ) : (
                            "—"
                          )}
                        </td>
                        {manage && (
                          <td>
                            {["queued", "running", "failed"].includes(
                              row.state,
                            ) && (
                              <Button
                                variant="secondary"
                                onClick={() => setPending(row)}
                              >
                                {row.state === "failed"
                                  ? "Повторить"
                                  : "Отменить"}
                              </Button>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="jobs-bar">
            {before && (
              <Button
                variant="secondary"
                onClick={() => navigate(state, pages.slice(0, -1))}
              >
                Назад
              </Button>
            )}
            {data.more && (
              <Button
                variant="secondary"
                onClick={() =>
                  navigate(state, [
                    ...pages,
                    local ? data.rows.at(-1).id : (before ?? 0) + 50,
                  ])
                }
              >
                Далее
              </Button>
            )}
          </div>
        </>
      )}
      <ConfirmDialog
        open={!!pending}
        busy={busy}
        title={
          (retry ? "Повторить" : "Отменить") + " задание №" + pending?.id + "?"
        }
        description={
          retry
            ? "Счётчик попыток будет сброшен. Задание снова попадёт в очередь."
            : "Обработчик остановится при следующей проверке. Уже выполненные изменения сохранятся."
        }
        confirmLabel={retry ? "Вернуть в очередь" : "Отменить задание"}
        onConfirm={submit}
        onClose={() => setPending(null)}
      />
    </section>
  );
}
