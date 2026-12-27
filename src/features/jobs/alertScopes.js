// The same scope identifies the notification, its URL and the server-side list.
export const alertScopes = {
  stalled: {
    source: "local",
    label: "Зависшие задания",
    action: "Показать зависшие задания",
    detail: "Сейчас · время аренды истекло",
  },
  recovering: {
    source: "local",
    label: "Восстанавливаются после потери связи",
    action: "Показать восстанавливаемые задания",
    detail: "Сейчас · повторная попытка после потери связи",
  },
  failed: {
    source: "local",
    label: "Сбои заданий за сутки",
    action: "Показать сбои заданий",
    detail: "Последние 24 часа · завершились с ошибкой",
  },
  operations: {
    source: "operations",
    label: "Проблемные операции за сутки",
    action: "Показать проблемные операции",
    detail:
      "Последние 24 часа · ошибки, прерывания и операции, требующие внимания",
  },
  automations: {
    source: "automations",
    label: "Запуски с ошибками и предупреждениями за сутки",
    action: "Показать проблемные запуски",
    detail: "Последние 24 часа · ошибки и предупреждения автоматизаций",
  },
};

export function canReadSource(user, source) {
  return (
    source === "local" ||
    (["operations", "automations"].includes(source) &&
      user?.permissions?.includes(source + ".read"))
  );
}
