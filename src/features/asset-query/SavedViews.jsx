import { useMemo, useState } from "react";
import { api } from "../../api/client.js";
import { sameViewSettings } from "./model.js";
import { Button, Disclosure } from "../../shared/ui.jsx";

export function SavedViews({
  savedViews,
  viewsState,
  setSavedViews,
  filters,
  onApply,
  onReset,
  busy,
  runBusy,
  showAlert,
}) {
  const { query, sort, columns } = filters;
  const [activeViewId, setActiveViewId] = useState("");
  const [viewName, setViewName] = useState("");
  const activeView = useMemo(
    () => savedViews.find((item) => String(item.id) === activeViewId) || null,
    [activeViewId, savedViews],
  );
  const activeViewChanged = useMemo(
    () =>
      Boolean(activeView) &&
      !sameViewSettings(activeView.filters, { query, sort, columns }),
    [activeView, columns, query, sort],
  );
  function startNewView() {
    setActiveViewId("");
    setViewName("");
    onReset();
  }
  function applyView(id) {
    const view = savedViews.find((item) => String(item.id) === id);
    if (!view) return;
    setActiveViewId(String(view.id));
    setViewName(view.name);
    onApply(view);
  }
  const saveView = () =>
    runBusy("assetQuerySave", async () => {
      const name = viewName.trim();
      if (!name) throw new Error("Введите название выборки.");
      const saved = await api("/api/saved-views", {
        method: "POST",
        body: JSON.stringify({
          route: "asset-query",
          name,
          filters: { query, sort, columns },
        }),
      });
      setSavedViews((items) =>
        [...items.filter((item) => item.id !== saved.id), saved].sort((a, b) =>
          a.name.localeCompare(b.name, "ru"),
        ),
      );
      setActiveViewId(String(saved.id));
      setViewName(saved.name || name);
      showAlert(`Выборка «${saved.name || name}» сохранена.`, "success");
    });

  const deleteView = () => {
    if (!activeView) return;
    runBusy("assetQueryDelete", async () => {
      await api(`/api/saved-views/${encodeURIComponent(activeView.id)}`, {
        method: "DELETE",
      });
      setSavedViews((items) =>
        items.filter((item) => item.id !== activeView.id),
      );
      setActiveViewId("");
      setViewName("");
      showAlert(`Выборка «${activeView.name}» удалена.`, "success");
    });
  };

  return (
    <section className="asset-query-view" aria-label="Управление выборкой">
      <div className="asset-query-view__picker">
        <label>
          <span>Сохранённая выборка</span>
          <select
            aria-busy={viewsState.loading ? "true" : undefined}
            value={activeViewId}
            onChange={(event) => applyView(event.target.value)}
          >
            <option value="" disabled>
              Выберите выборку
            </option>
            {savedViews.map((view) => (
              <option key={view.id} value={view.id}>
                {view.name}
              </option>
            ))}
          </select>
          {viewsState.loading ? (
            <small role="status">Загрузка выборок…</small>
          ) : null}
          {viewsState.error ? (
            <small role="alert">Сохранённые выборки недоступны.</small>
          ) : null}
        </label>
        <div className="asset-query-view__actions">
          <Button variant="secondary" onClick={startNewView}>
            Новая выборка
          </Button>
        </div>
      </div>
      <Disclosure
        title="Сохранение выборки"
        meta={
          activeView
            ? activeViewChanged
              ? "Не сохранено"
              : activeView.name
            : "Новая"
        }
      >
        <div className="asset-query-view__save">
          <label>
            <span>Название выборки</span>
            <input
              value={viewName}
              onChange={(event) => setViewName(event.target.value)}
              placeholder="Например, Linux-серверы с портом 443"
            />
          </label>
          <Button
            variant="secondary"
            busy={busy.assetQuerySave}
            onClick={saveView}
          >
            {activeView ? "Сохранить изменения" : "Сохранить выборку"}
          </Button>
          <Button
            variant="tiny-danger"
            disabled={!activeView}
            busy={busy.assetQueryDelete}
            onClick={deleteView}
          >
            Удалить выборку
          </Button>
          <span
            className={`asset-query-view__state ${activeViewChanged ? "is-dirty" : ""}`}
            aria-live="polite"
          >
            {activeView
              ? activeViewChanged
                ? "Есть несохранённые изменения"
                : `Активна «${activeView.name}»`
              : "Выборка ещё не сохранена"}
          </span>
        </div>
      </Disclosure>
    </section>
  );
}
