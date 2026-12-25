export const EMPTY_RULE = () => ({
  field_path: "",
  operator: "equals",
  value: "",
});
export const EMPTY_GROUP = (depth = 0) => ({
  combinator: "and",
  match_scope: depth ? "same_entity" : "host",
  rules: [EMPTY_RULE()],
});
export const DEFAULT_SORT = { key: "display_name", direction: "asc" };
export const PAGE_SIZE = 50;
export const PRESET_PAGE_SIZE = 100;
export const RESULT_COLUMNS = [
  ["display_name", "Хост"],
  ["ip_address", "IP-адрес"],
  ["fqdn", "FQDN"],
  ["os_name", "ОС"],
  ["last_seen", "Обновлено"],
];
const RESULT_COLUMN_KEYS = new Set(RESULT_COLUMNS.map(([key]) => key));

export function isRuleNode(node) {
  return Boolean(node) && Object.hasOwn(node, "field_path");
}

export function normalizeQueryTree(node, fieldMap, depth = 0, parentScope) {
  if (!node || typeof node !== "object") return EMPTY_GROUP(depth);
  if (isRuleNode(node)) {
    const field = fieldMap.get(node.field_path);
    const operators = operatorsFor(field?.value_type, parentScope);
    const operator = operators.some(([value]) => value === node.operator)
      ? node.operator
      : operators[0][0];
    return { ...EMPTY_RULE(), ...node, operator };
  }
  const matchScope =
    parentScope === "same_entity"
      ? "same_entity"
      : ["host", "same_entity"].includes(node.match_scope)
        ? node.match_scope
        : depth
          ? "same_entity"
          : "host";
  const rawRules =
    Array.isArray(node.rules) && node.rules.length
      ? node.rules
      : [EMPTY_RULE()];
  return {
    combinator: node.combinator === "or" ? "or" : "and",
    match_scope: matchScope,
    rules: rawRules.map((item) =>
      normalizeQueryTree(item, fieldMap, depth + 1, matchScope),
    ),
  };
}

export function sanitizeSameEntityGroup(group, fieldMap) {
  return {
    ...group,
    match_scope: "same_entity",
    rules: (group.rules || []).map((item) => {
      if (!isRuleNode(item)) return sanitizeSameEntityGroup(item, fieldMap);
      if (item.operator !== "not_exists") return item;
      const field = fieldMap.get(item.field_path);
      return {
        ...item,
        operator: operatorsFor(field?.value_type, "same_entity")[0][0],
      };
    }),
  };
}

export function normalizeSort(value) {
  if (!value || typeof value !== "object" || !value.key) return DEFAULT_SORT;
  return {
    key: value.key,
    direction: value.direction === "desc" ? "desc" : "asc",
  };
}

export function normalizeColumns(value) {
  if (!Array.isArray(value)) return RESULT_COLUMNS.map(([key]) => key);
  const allowed = value.filter((key) => RESULT_COLUMN_KEYS.has(key));
  return allowed.length ? allowed : RESULT_COLUMNS.map(([key]) => key);
}

export function sameViewSettings(saved = {}, current) {
  return (
    JSON.stringify({
      query: saved?.query || EMPTY_GROUP(),
      sort: normalizeSort(saved?.sort),
      columns: normalizeColumns(saved?.columns),
    }) === JSON.stringify(current)
  );
}

export function countRules(node) {
  return isRuleNode(node)
    ? 1
    : (node.rules || []).reduce((sum, item) => sum + countRules(item), 0);
}

export function validQueryTree(node) {
  if (isRuleNode(node)) {
    if (!String(node.field_path || "").trim() || !node.operator) return false;
    if (
      ["exists", "not_exists", "is_true", "is_false"].includes(node.operator)
    ) {
      return true;
    }
    return String(node.value ?? "").trim().length > 0;
  }
  return (
    Array.isArray(node?.rules) &&
    node.rules.length > 0 &&
    node.rules.every(validQueryTree)
  );
}

export function operatorsFor(type, matchScope = "host") {
  const existence = [
    ["exists", "заполнено"],
    ...(matchScope === "same_entity" ? [] : [["not_exists", "не заполнено"]]),
  ];
  if (type === "number") {
    return [
      ["equals", "равно"],
      ["not_equals", "не равно"],
      ["gt", "больше"],
      ["gte", "больше или равно"],
      ["lt", "меньше"],
      ["lte", "меньше или равно"],
      ...existence,
    ];
  }
  if (type === "boolean") {
    return [["is_true", "включено"], ["is_false", "выключено"], ...existence];
  }
  return [
    ["equals", "точно равно"],
    ["not_equals", "не равно"],
    ["contains", "содержит"],
    ["starts_with", "начинается с"],
    ["in", "одно из значений"],
    ...existence,
  ];
}

export function valueTypeLabel(type) {
  return (
    {
      boolean: "да / нет",
      number: "число",
      text: "текст",
    }[type] || "текст"
  );
}

export function valuePlaceholder(field, operator) {
  if (["exists", "not_exists", "is_true", "is_false"].includes(operator)) {
    return "Значение не требуется";
  }
  if (operator === "in") return "Перечислите значения через запятую";
  return String(field?.sample_value || "Введите значение");
}

export function friendlyFieldName(path) {
  const value = String(path || "");
  return value.split(".").filter(Boolean).at(-1) || "Параметр";
}

export function contentDispositionFilename(value) {
  return value?.match(/filename="?([^";]+)"?/i)?.[1] || "";
}
