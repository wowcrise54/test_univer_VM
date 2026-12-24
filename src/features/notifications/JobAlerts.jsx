import { useEffect, useState } from "react";
import { api } from "../../api/client.js";

const labels = {
  stalled: "Зависшие задания",
  recovering: "Восстанавливаются после потери связи",
  failed: "Сбои заданий за сутки",
  operations: "Проблемные операции за сутки",
  automations: "Запуски с ошибками и предупреждениями за сутки",
};

export function JobAlerts({ onNavigate }) {
  const [data, setData] = useState(null);
  const [stale, setStale] = useState(false);

  useEffect(() => {
    let active = true;
    let timer;
    async function refresh() {
      try {
        const result = await api("/api/system/jobs/alerts");
        if (!active) return;
        setData(result);
        setStale(false);
      } catch (error) {
        if (!active) return;
        if ([401, 403].includes(error.status)) {
          setData(null);
          setStale(false);
          return;
        }
        setStale(true);
      }
      timer = setTimeout(refresh, 10000);
    }
    refresh();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, []);

  const counts = data?.counts ?? {};
  const nodes = Object.entries(data?.unavailable ?? {});
  const entries = Object.entries(labels).filter(([key]) => counts[key] > 0);
  const down = counts.stalled || nodes.some(([, state]) => state === "down");
  const messages = [
    ...(stale ? ["Не удалось обновить состояние фоновых заданий"] : []),
    ...nodes.map(
      ([role, state]) =>
        role + " — " + (state === "delayed" ? "задержка сигнала" : "нет связи"),
    ),
    ...entries.map(([key, label]) => label + " · " + counts[key]),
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
            <button type="button" onClick={() => onNavigate("/jobs")}>
              Открыть задания
            </button>
            {counts.operations > 0 && (
              <button type="button" onClick={() => onNavigate("/operations")}>
                К операциям
              </button>
            )}
            {counts.automations > 0 && (
              <button type="button" onClick={() => onNavigate("/automations")}>
                К автоматизациям
              </button>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
