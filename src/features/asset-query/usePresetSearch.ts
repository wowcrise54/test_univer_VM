import { useEffect, useReducer, useRef } from "react";
import { api } from "../../api/client.js";
import type { Coverage, Preset } from "./useQueryCatalog.ts";
import { PRESET_PAGE_SIZE } from "./model.js";

type Search = Record<string, string>;
type Selection = Record<string, string | null>;
type Row = Record<string, string | number | null>;
type Result = Partial<Coverage> & {
  rows: Row[];
  total: number;
  offset: number;
};
type Phase = "idle" | "loading" | "success" | "error";
type Report = { status: Phase; error: Error | null };
type Channel = "groups" | "assets";
type Page = { result: Result; report: Report };
type State = {
  id: string;
  search: Search;
  selection: Selection | null;
  groups: Page;
  assets: Page;
};
type Action =
  | { type: "select"; id: string; search: Search }
  | { type: "search"; value: Search }
  | { type: "inspect"; selection: Selection | null }
  | { type: "loading"; channel: Channel }
  | { type: "error"; channel: Channel; error: Error }
  | { type: "loaded"; channel: Channel; result: Result };

function empty(): Page {
  return {
    result: { rows: [], total: 0, offset: 0 },
    report: { status: "idle", error: null },
  };
}

function reduce(state: State, action: Action): State {
  switch (action.type) {
    case "select":
      return {
        id: action.id,
        search: action.search,
        groups: empty(),
        selection: null,
        assets: empty(),
      };
    case "search":
      return { ...state, search: action.value };
    case "inspect":
      return { ...state, selection: action.selection, assets: empty() };
    case "loading":
      return {
        ...state,
        [action.channel]: {
          ...state[action.channel],
          report: { status: "loading", error: null },
        },
      };
    case "error":
      return {
        ...state,
        [action.channel]: {
          ...state[action.channel],
          report: { status: "error", error: action.error },
        },
      };
    case "loaded":
      return {
        ...state,
        [action.channel]: {
          result: action.result,
          report: { status: "success", error: null },
        },
      };
  }
}

type Run = (
  key: string,
  task: () => Promise<Result | null>,
  opts: { allowConcurrent: boolean },
) => unknown;

export function usePresetSearch(
  presets: Preset[],
  catalog: { loading: boolean; error: Error | null },
  runBusy: Run,
  onCoverage: (coverage: Coverage) => void,
) {
  const [state, dispatch] = useReducer(reduce, {
    id: "",
    search: {},
    selection: null,
    groups: empty(),
    assets: empty(),
  });
  const requests = useRef<Partial<Record<Channel, AbortController>>>({});
  const activePreset = presets.find((item) => item.id === state.id);
  useEffect(() => {
    const current = requests.current;
    return () => {
      current.groups?.abort();
      current.assets?.abort();
    };
  }, []);

  function inspect(selection: Selection | null) {
    requests.current.assets?.abort();
    dispatch({ type: "inspect", selection });
  }

  async function load(
    channel: Channel,
    preset: Preset,
    filters: Search | Selection,
    offset: number,
  ) {
    requests.current[channel]?.abort();
    const controller = new AbortController();
    requests.current[channel] = controller;
    dispatch({ type: "loading", channel });
    const suffix = channel === "assets" ? "/assets" : "";
    try {
      const result: Result = await api(
        `/api/asset-card-query/presets/${encodeURIComponent(preset.id)}${suffix}`,
        {
          method: "POST",
          signal: controller.signal,
          body: JSON.stringify({ ...filters, limit: PRESET_PAGE_SIZE, offset }),
        },
      );
      if (controller.signal.aborted) return null;
      dispatch({ type: "loaded", channel, result });
      if (result.total_cards != null && result.indexed_cards != null) {
        onCoverage({
          total_cards: result.total_cards,
          indexed_cards: result.indexed_cards,
        });
      }
      return result;
    } catch (reason) {
      if (controller.signal.aborted) return null;
      const error =
        reason instanceof Error ? reason : new Error(String(reason));
      dispatch({ type: "error", channel, error });
      throw error;
    }
  }

  function executePreset(preset: Preset, offset = 0, search = state.search) {
    inspect(null);
    return load("groups", preset, search, offset);
  }

  function selectPreset(id: string) {
    const preset = presets.find((item) => item.id === id);
    if (!preset) return;
    const search = {
      software_name: preset.defaults?.software_name ?? "",
      software_version_like: preset.defaults?.software_version_like ?? "",
      vendor: "",
      os_name: "",
      os_version_like: "",
    };
    dispatch({ type: "select", id, search });
    runBusy("assetQueryPreset", () => executePreset(preset, 0, search), {
      allowConcurrent: true,
    });
  }

  function executePresetAssets(selection: Selection, offset = 0) {
    return activePreset
      ? load("assets", activePreset, selection, offset)
      : Promise.resolve(null);
  }

  function showPresetAssets(row: Selection) {
    if (!activePreset) return;
    const selection: Selection =
      activePreset.kind === "os"
        ? { os_name: row.os_name ?? null, os_version: row.os_version ?? null }
        : {
            software_name: row.soft_name || null,
            software_version: row.soft_version || null,
            vendor: row.vendor || null,
          };
    inspect(selection);
    runBusy("assetQueryPresetAssets", () => executePresetAssets(selection), {
      allowConcurrent: true,
    });
  }

  return {
    activePresetId: state.id,
    activePreset,
    presetSearch: state.search,
    setPresetSearch: (value: Search) => dispatch({ type: "search", value }),
    presetState:
      catalog.error || catalog.loading
        ? { status: catalog.error ? "error" : "loading", error: catalog.error }
        : state.groups.report,
    presetResult: state.groups.result,
    presetAssetSelection: state.selection,
    setPresetAssetSelection: inspect,
    presetAssets: state.assets.result,
    presetAssetsState: state.assets.report,
    selectPreset,
    executePreset,
    executePresetAssets,
    showPresetAssets,
  };
}
