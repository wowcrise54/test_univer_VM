import { normalizeSearchText } from "../../shared/values.js";

export function filterAssetCandidates(rows, query) {
  const normalizedQuery = normalizeSearchText(query);
  if (!normalizedQuery) return rows;
  return rows.filter((row) =>
    buildAssetCandidateSearchText(row).includes(normalizedQuery),
  );
}

function buildAssetCandidateSearchText(row) {
  return normalizeSearchText(
    [
      row.asset_id,
      row.display_name,
      row.os_name,
      row.creation_time,
      row.update_time,
      JSON.stringify(row.raw_record || {}),
    ]
      .filter(Boolean)
      .join(" "),
  );
}

export function assetCardJobStatusLabel(status) {
  return (
    {
      queued: "в очереди",
      running: "выполняется",
      cancelling: "останавливается",
      cancelled: "остановлена",
      completed: "завершена",
      failed: "ошибка",
      interrupted: "прервана перезапуском",
      unavailable: "задание недоступно",
    }[status] ||
    status ||
    "неизвестно"
  );
}

export function assetCardJobStageLabel(stage) {
  return (
    {
      queued: "ожидание",
      starting: "подготовка",
      collecting: "сбор данных",
      timeline: "timeline token",
      root: "корневой объект",
      tree_and_vulnerabilities: "дерево и уязвимости",
      tree_ready: "дерево собрано, загружаются уязвимости",
      vulnerabilities_ready: "уязвимости собраны, загружается дерево",
      assembling: "сборка результата",
      saving: "сохранение",
      cancelling: "остановка",
      cancelled: "остановлено",
      completed: "готово",
      failed: "ошибка",
      interrupted: "прервано",
      unavailable: "нет данных",
    }[stage] ||
    stage ||
    "неизвестно"
  );
}
