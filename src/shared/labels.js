// Russian labels for values that arrive from the API as machine keys.
// Unknown keys fall back to the raw value so new statuses stay visible.

export const SEVERITY_LABELS = {
  critical: "Критическая",
  high: "Высокая",
  medium: "Средняя",
  low: "Низкая",
  none: "Не указана",
  empty: "Не указана",
  unknown: "Не указана",
  unrated: "Не указана",
};

export function severityLabel(value) {
  return (
    SEVERITY_LABELS[String(value || "none").toLowerCase()] ||
    value ||
    "Не указана"
  );
}

export function severityClass(value) {
  const normalized = String(value || "").toLowerCase();
  return ["critical", "high", "medium", "low"].includes(normalized)
    ? normalized
    : "none";
}

export const REMEDIATION_STATUS_LABELS = {
  open: "Открыта",
  in_progress: "В работе",
  risk_accepted: "Риск принят",
  false_positive: "Ложное срабатывание",
  resolved: "Устранена",
};

export function remediationStatusLabel(status) {
  if (!status || status === "missing") return "Не создана";
  return REMEDIATION_STATUS_LABELS[status] || status;
}

// Statuses of scanner tasks (the "Задачи" workspace and the "Сканирование" page).
export const TASK_STATUS_LABELS = {
  unknown: "Неизвестно",
  created: "Создана",
  updated: "Изменена",
  new: "Не запускалась",
  idle: "Не запускалась",
  preset_synced: "Готовится к запуску",
  updated_before_start: "Готовится к запуску",
  valid: "Проверена",
  queued: "В очереди",
  running: "Выполняется",
  in_progress: "Выполняется",
  started: "Выполняется",
  stop_requested: "Остановка",
  stopping: "Останавливается",
  stopped: "Остановлена",
  cancelled: "Остановлена",
  failed: "Ошибка",
  error: "Ошибка",
  invalid: "Ошибка проверки",
  validation_failed: "Ошибка проверки",
  precheck_finished: "Хосты доступны",
  precheck_updated_targets: "Хосты доступны",
  precheck_failed: "Хосты недоступны",
  precheck_validation_failed: "Ошибка проверки хостов",
};

export function taskStatusLabel(value, overrides) {
  const key = String(value ?? "").toLowerCase();
  return overrides?.[key] || TASK_STATUS_LABELS[key] || String(value ?? "");
}

export function operationStatusLabel(status) {
  return (
    {
      queued: "В очереди",
      running: "Выполняется",
      cancelling: "Останавливается",
      recovering: "Восстанавливается",
      succeeded: "Завершено",
      completed: "Завершено",
      completed_with_errors: "С ошибками",
      failed: "Ошибка",
      cancelled: "Отменено",
      interrupted: "Прервано",
      needs_attention: "Требует внимания",
    }[status] || status
  );
}

export function operationKindLabel(kind) {
  return (
    {
      automation_run: "Запуск по расписанию",
      scan_postprocess: "Обработка результатов сканирования",
      asset_card_build: "Карточка актива",
      asset_card_bulk_refresh: "Массовое обновление карточек",
      asset_search_reindex: "Индексация карточек",
      passport_detail_sync: "Детали паспортов",
      pdql_export: "PDQL-экспорт",
      asset_removal: "Удаление активов",
      task_delete: "Удаление задачи MP VM",
    }[kind] || kind
  );
}

export function searchTypeLabel(type) {
  return (
    {
      asset: "Актив",
      vulnerability: "Уязвимость",
      passport: "Паспорт",
      task: "Задача",
      case: "Кейс",
      operation: "Операция",
      automation: "Расписание",
      coverage: "Покрытие",
    }[type] || type
  );
}

export function campaignStatusLabel(status) {
  return (
    {
      draft: "Черновик",
      active: "Активна",
      completed: "Завершена",
      cancelled: "Отменена",
    }[status] || status
  );
}

// Service messages are stored in English by the backend; show them in Russian.
export const MESSAGE_LABELS = {
  "Asset card build completed.": "Сборка карточки актива завершена.",
  "Asset card saved locally.": "Карточка актива сохранена локально.",
  "Cancelled before start.": "Отменено до запуска.",
  "Runbook queued.": "Сценарий поставлен в очередь.",
  "Automation run removed before step execution.":
    "Запуск автоматизации удалён до выполнения шагов.",
  "Processing cancelled by operator.": "Обработка отменена оператором.",
  "Scanner task deletion failed.": "Не удалось удалить задачу сканирования.",
  "No asset IDs found in CSV or via IP resolution.":
    "В CSV и по IP-адресам не найдено идентификаторов активов.",
};

export function messageLabel(value) {
  if (typeof value !== "string") return value;
  return MESSAGE_LABELS[value.trim()] || value;
}
