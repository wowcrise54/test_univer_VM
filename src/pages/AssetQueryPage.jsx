import {
  EMPTY_GROUP,
  DEFAULT_SORT,
  PAGE_SIZE,
  RESULT_COLUMNS,
  normalizeQueryTree,
  normalizeSort,
  normalizeColumns,
  validQueryTree,
} from "../features/asset-query/model.js";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, downloadApiFile } from "../api/client.js";
import { useTableSort } from "../shared/table.jsx";
import { Button, Panel } from "../shared/ui.jsx";

import { useQueryCatalog } from "../features/asset-query/useQueryCatalog.ts";
import { PresetBrowser } from "../features/asset-query/PresetBrowser.jsx";
import { QueryBuilder } from "../features/asset-query/QueryBuilder.jsx";
import { SavedViews } from "../features/asset-query/SavedViews.jsx";
import { AssetQueryResults } from "../features/asset-query/AssetQueryResults.jsx";

export function AssetQueryPage({ runBusy, busy, showAlert, currentUser }) {
  const {
    catalog,
    catalogState,
    savedViews,
    setSavedViews,
    viewsState,
    presets,
    presetsState,
    coverage: initialCoverage,
  } = useQueryCatalog(
    String(currentUser?.id ?? currentUser?.username ?? ""),
    showAlert,
  );
  const [lastCoverage, setCoverage] = useState(null);
  const coverage = lastCoverage ??
    initialCoverage ?? { indexed_cards: 0, total_cards: 0 };
  const [query, setQuery] = useState(EMPTY_GROUP());
  const [result, setResult] = useState({ rows: [], total: 0, offset: 0 });
  const [sort, toggleSort, setSort] = useTableSort(
    DEFAULT_SORT.key,
    DEFAULT_SORT.direction,
  );
  const [resultState, setResultState] = useState({
    status: "idle",
    error: null,
  });
  const requestSequenceRef = useRef(0);

  const [columns, setColumns] = useState(RESULT_COLUMNS.map(([key]) => key));
  const fieldMap = useMemo(
    () => new Map(catalog.map((item) => [item.field_path, item])),
    [catalog],
  );

  const manualQueryReady = useMemo(() => validQueryTree(query), [query]);
  const activeRequest = useRef(null);
  useEffect(() => () => activeRequest.current?.abort(), []);
  const execute = async (offset = 0, nextSort = sort, nextQuery = query) => {
    activeRequest.current?.abort();
    const controller = new AbortController();
    activeRequest.current = controller;
    const request = ++requestSequenceRef.current;
    setResultState({ status: "loading", error: null });
    const payload = {
      query: nextQuery,
      sort_by: nextSort.key,
      sort_dir: nextSort.direction,
      limit: PAGE_SIZE,
      offset,
    };
    try {
      const response = await api("/api/asset-card-query", {
        method: "POST",
        signal: controller.signal,
        body: JSON.stringify(payload),
      });
      if (controller.signal.aborted) return null;
      if (request === requestSequenceRef.current) {
        setResult(response);
        setCoverage(response);
        setResultState({ status: "success", error: null });
      }
      return response;
    } catch (error) {
      if (controller.signal.aborted) return null;
      if (request === requestSequenceRef.current) {
        setResultState({ status: "error", error });
      }
      throw error;
    }
  };

  const runQuery = (offset = 0, nextSort = sort, nextQuery = query) =>
    runBusy("assetQuery", () => execute(offset, nextSort, nextQuery), {
      allowConcurrent: true,
    });

  const changeQuery = (nextQuery) => {
    activeRequest.current?.abort();
    requestSequenceRef.current += 1;
    setQuery(nextQuery);
    setResult({ rows: [], total: 0, offset: 0 });
    setResultState({ status: "idle", error: null });
  };

  const changeSort = (key, initialDirection = "asc") => {
    const next = {
      key,
      direction:
        sort.key === key
          ? sort.direction === "asc"
            ? "desc"
            : "asc"
          : initialDirection,
    };
    toggleSort(key, initialDirection);
    runQuery(0, next);
  };

  const startNewView = () => {
    activeRequest.current?.abort();
    requestSequenceRef.current += 1;
    setQuery(EMPTY_GROUP());
    setSort(DEFAULT_SORT);
    setColumns(RESULT_COLUMNS.map(([key]) => key));
    setResult({ rows: [], total: 0, offset: 0 });
    setResultState({ status: "idle", error: null });
  };

  const applyView = (view) => {
    const nextQuery = normalizeQueryTree(view.filters?.query, fieldMap);
    const nextSort = normalizeSort(view.filters?.sort);
    const nextColumns = normalizeColumns(view.filters?.columns);
    setQuery(nextQuery);
    setSort(nextSort);
    setColumns(nextColumns);
    setResult({ rows: [], total: 0, offset: 0 });
    runQuery(0, nextSort, nextQuery);
  };

  const exportCsv = () =>
    runBusy("assetQueryExport", async () => {
      await downloadApiFile(
        "/api/asset-card-query/export",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            query,
            sort_by: sort.key,
            sort_dir: sort.direction,
            limit: 50000,
            offset: 0,
          }),
        },
        "asset-query.csv",
      );
    });

  const incomplete = coverage.indexed_cards < coverage.total_cards;
  return (
    <Panel
      id="asset-query"
      action={
        <Button
          busy={busy.assetQuery}
          disabled={!manualQueryReady}
          title={
            manualQueryReady
              ? "Выполнить условия ручной выборки"
              : "Сначала заполните поле и значение условия"
          }
          onClick={() => runQuery(0)}
        >
          Показать активы
        </Button>
      }
    >
      <PresetBrowser
        presets={presets}
        presetsState={presetsState}
        runBusy={runBusy}
        busy={busy}
        onCoverage={setCoverage}
      />
      {incomplete ? (
        <div className="index-coverage index-coverage--warning">
          <strong>
            {coverage.indexed_cards || 0} из {coverage.total_cards || 0}
          </strong>
          <span>
            Карточки ещё индексируются — результат может быть неполным.
          </span>
        </div>
      ) : null}
      <SavedViews
        savedViews={savedViews}
        setSavedViews={setSavedViews}
        viewsState={viewsState}
        filters={{ query, sort, columns }}
        onApply={applyView}
        onReset={startNewView}
        busy={busy}
        runBusy={runBusy}
        showAlert={showAlert}
      />
      <QueryBuilder
        query={query}
        changeQuery={changeQuery}
        fieldMap={fieldMap}
        catalog={catalog}
        catalogState={catalogState}
      />
      <AssetQueryResults
        columns={columns}
        setColumns={setColumns}
        manualQueryReady={manualQueryReady}
        busy={busy}
        exportCsv={exportCsv}
        result={result}
        resultState={resultState}
        sort={sort}
        changeSort={changeSort}
        runQuery={runQuery}
      />
    </Panel>
  );
}
