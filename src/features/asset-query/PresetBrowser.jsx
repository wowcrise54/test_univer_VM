import { Button } from "../../shared/ui.jsx";

import { usePresetSearch } from "./usePresetSearch.ts";
import { PresetResult } from "./PresetResult.jsx";
import { PresetAssets } from "./PresetAssets.jsx";

export function PresetBrowser({
  presets,
  presetsState,
  runBusy,
  busy,
  onCoverage,
}) {
  const {
    activePresetId,
    presetSearch,
    presetResult,
    presetAssetSelection,
    presetAssets,
    presetAssetsState,
    presetState,
    activePreset,
    selectPreset,
    setPresetSearch,
    executePreset,
    showPresetAssets,
    setPresetAssetSelection,
    executePresetAssets,
  } = usePresetSearch(presets, presetsState, runBusy, onCoverage);
  return (
    <section className="asset-query-presets" aria-label="Готовые пресеты">
      <div className="asset-query-presets__picker">
        <label>
          <span>Готовый пресет</span>
          <select
            value={activePresetId}
            aria-busy={presetState.status === "loading" ? "true" : undefined}
            onChange={(event) => selectPreset(event.target.value)}
          >
            <option value="" disabled>
              Выберите пресет
            </option>
            {presets.map((preset) => (
              <option key={preset.id} value={preset.id}>
                {preset.name}
              </option>
            ))}
          </select>
        </label>
      </div>
      {activePreset ? (
        <div className="asset-query-preset-card">
          <div>
            <h3>{activePreset.name}</h3>
            <p>{activePreset.description}</p>
          </div>
          {activePreset ? (
            <div className="asset-query-preset-search">
              <label>
                <span>
                  {activePreset.kind === "os"
                    ? "Название ОС"
                    : activePreset.id === "software-vendors"
                      ? "Вендор ПО"
                      : "Название ПО (часть названия)"}
                </span>
                <input
                  aria-label={
                    activePreset.kind === "os"
                      ? "Название ОС в пресете"
                      : activePreset.id === "software-vendors"
                        ? "Вендор ПО в пресете"
                        : "Название ПО в пресете"
                  }
                  value={
                    presetSearch[
                      activePreset.kind === "os"
                        ? "os_name"
                        : activePreset.id === "software-vendors"
                          ? "vendor"
                          : "software_name"
                    ] || ""
                  }
                  onChange={(event) =>
                    setPresetSearch({
                      ...presetSearch,
                      [activePreset.kind === "os"
                        ? "os_name"
                        : activePreset.id === "software-vendors"
                          ? "vendor"
                          : "software_name"]: event.target.value,
                    })
                  }
                />
              </label>
              {activePreset.id !== "software-vendors" ? (
                <label>
                  <span>
                    {activePreset.kind === "os"
                      ? "Маска версии ОС"
                      : "Маска версии"}
                  </span>
                  <input
                    aria-label={
                      activePreset.kind === "os"
                        ? "Маска версии ОС в пресете"
                        : "Маска версии в пресете"
                    }
                    value={
                      presetSearch[
                        activePreset.kind === "os"
                          ? "os_version_like"
                          : "software_version_like"
                      ] || ""
                    }
                    onChange={(event) =>
                      setPresetSearch({
                        ...presetSearch,
                        [activePreset.kind === "os"
                          ? "os_version_like"
                          : "software_version_like"]: event.target.value,
                      })
                    }
                    placeholder="Например, 3.%"
                  />
                </label>
              ) : null}
              <Button
                busy={busy.assetQueryPreset}
                onClick={() =>
                  runBusy(
                    "assetQueryPreset",
                    () => executePreset(activePreset),
                    { allowConcurrent: true },
                  )
                }
              >
                Найти
              </Button>
            </div>
          ) : null}
          <PresetResult
            preset={activePreset}
            result={presetResult}
            state={presetState}
            onShowAssets={showPresetAssets}
            onRetry={() =>
              runBusy(
                "assetQueryPreset",
                () => executePreset(activePreset, presetResult.offset || 0),
                { allowConcurrent: true },
              )
            }
            onPage={(offset) =>
              runBusy(
                "assetQueryPreset",
                () => executePreset(activePreset, offset),
                { allowConcurrent: true },
              )
            }
          />
          {presetAssetSelection ? (
            <PresetAssets
              selection={presetAssetSelection}
              result={presetAssets}
              state={presetAssetsState}
              busy={busy.assetQueryPresetAssets}
              onClose={() => setPresetAssetSelection(null)}
              onRetry={() =>
                runBusy(
                  "assetQueryPresetAssets",
                  () =>
                    executePresetAssets(
                      presetAssetSelection,
                      presetAssets.offset || 0,
                    ),
                  { allowConcurrent: true },
                )
              }
              onPage={(offset) =>
                runBusy(
                  "assetQueryPresetAssets",
                  () => executePresetAssets(presetAssetSelection, offset),
                  { allowConcurrent: true },
                )
              }
            />
          ) : null}
        </div>
      ) : presetState.status === "error" ? (
        <div className="query-state query-state--error" role="alert">
          Пресеты недоступны:{" "}
          {presetState.error?.message || "сервис недоступен"}
        </div>
      ) : null}
    </section>
  );
}
