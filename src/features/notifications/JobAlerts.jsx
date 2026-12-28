import { useState } from "react";
import { usePolling } from "../../shared/usePolling.ts";
import { api } from "../../api/client.js";
import { alertScopes, canReadSource } from "../jobs/alertScopes.js";

export function JobAlerts({ onNavigate, currentUser }) {
  const [data, setData] = useState(null);
  const [stale, setStale] = useState(false);

  const clear = () => {
    setData(null);
    setStale(false);
  };
  usePolling(
    "job-alerts",
    10000,
    async (signal) => {
      try {
        const result = await api("/api/system/jobs/alerts", { signal });
        if (signal.aborted) return false;
        setData(result);
        setStale(false);
      } catch (error) {
        if (signal.aborted) return false;
        if ([401, 403, 404].includes(error.status)) throw error;
        setStale(true);
      }
      return true;
    },
    clear,
    0,
  );

  const counts = data?.counts ?? {};
  const nodes = Object.entries(data?.unavailable ?? {});
  const entries = Object.entries(alertScopes).filter(
    ([key, scope]) =>
      counts[key] > 0 && canReadSource(currentUser, scope.source),
  );
  const down = counts.stalled || nodes.some(([, state]) => state === "down");
  const messages = [
    ...(stale ? ["Не удалось обновить состояние фоновых заданий"] : []),
    ...nodes.map(
      ([role, state]) =>
        role + " — " + (state === "delayed" ? "задержка сигнала" : "нет связи"),
    ),
    ...entries.map(([key, scope]) => scope.label + " · " + counts[key]),
  ];
  return (
    <div aria-live="polite" aria-atomic="true">
      {messages.length > 0 && (
        <section
          aria-label="Уведомления о фоновых заданиях"
          className={
            "system-banner system-banner--" + (down ? "down" : "degraded")
          }
        >
          <div>
            <strong>Фоновые задания требуют внимания</strong>
            <span>{messages.join(" • ")}</span>
          </div>
          <div className="system-banner__actions">
            {entries.map(([key, scope]) => (
              <button
                type="button"
                key={key}
                onClick={() => onNavigate("/jobs?alert=" + key)}
              >
                {scope.action}
              </button>
            ))}
            {(nodes.length > 0 || stale) && (
              <button type="button" onClick={() => onNavigate("/jobs")}>
                Открыть задания
              </button>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
