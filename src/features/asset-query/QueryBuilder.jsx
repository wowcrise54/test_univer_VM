import {
  EMPTY_RULE,
  EMPTY_GROUP,
  isRuleNode,
  sanitizeSameEntityGroup,
  countRules,
  operatorsFor,
  valueTypeLabel,
  valuePlaceholder,
  friendlyFieldName,
} from "./model.js";
import { ActionMenu, Button, Disclosure } from "../../shared/ui.jsx";

export function QueryBuilder({
  query,
  changeQuery,
  fieldMap,
  catalog,
  catalogState,
}) {
  return (
    <>
      <QueryGroup
        group={query}
        depth={0}
        onChange={changeQuery}
        fieldMap={fieldMap}
      />
      {catalogState.loading ? (
        <div className="query-state" role="status">
          Загрузка каталога полей…
        </div>
      ) : null}
      {catalogState.error ? (
        <div className="query-state query-state--error" role="alert">
          Каталог полей недоступен. Можно повторить попытку, перезагрузив
          страницу.
        </div>
      ) : null}
      <datalist id="asset-query-fields">
        {catalog.map((item) => (
          <option
            key={`${item.field_path}-${item.value_type}`}
            value={item.field_path}
          >
            {item.field_name || friendlyFieldName(item.field_path)} ·{" "}
            {valueTypeLabel(item.value_type)} · {item.asset_count} активов
          </option>
        ))}
      </datalist>
    </>
  );
}

function QueryGroup({
  group,
  depth,
  onChange,
  onRemove,
  canRemove = false,
  parentScope,
  fieldMap,
}) {
  const rules = group.rules || [];
  const updateRule = (index, rule) =>
    onChange({
      ...group,
      rules: rules.map((item, itemIndex) =>
        itemIndex === index ? rule : item,
      ),
    });
  const remove = (index) => {
    if (rules.length <= 1) return;
    onChange({
      ...group,
      rules: rules.filter((_, itemIndex) => itemIndex !== index),
    });
  };
  const add = (item) => onChange({ ...group, rules: [...rules, item] });
  const changeScope = (matchScope) => {
    const next = { ...group, match_scope: matchScope };
    onChange(
      matchScope === "same_entity"
        ? sanitizeSameEntityGroup(next, fieldMap)
        : next,
    );
  };
  return (
    <fieldset className={`query-group ${depth ? "query-group--nested" : ""}`}>
      <legend>{depth ? `Группа условий ${depth}` : "Условия выборки"}</legend>
      <div className="query-group__controls">
        <label>
          <span>Логика условий</span>
          <select
            value={group.combinator}
            onChange={(event) =>
              onChange({ ...group, combinator: event.target.value })
            }
          >
            <option value="and">Должны выполняться все</option>
            <option value="or">Достаточно одного</option>
          </select>
        </label>
        <Disclosure
          className="query-scope-disclosure"
          title="Область совпадений"
          meta={
            group.match_scope === "same_entity" ? "Одна запись" : "Вся карточка"
          }
        >
          <label>
            <span>Где искать совпадения</span>
            <select
              value={group.match_scope}
              onChange={(event) => changeScope(event.target.value)}
            >
              <option value="host" disabled={parentScope === "same_entity"}>
                Во всей карточке актива
              </option>
              <option value="same_entity">В одной записи списка</option>
            </select>
          </label>
          <span className="query-group__hint">
            {group.match_scope === "same_entity"
              ? "Несколько условий относятся к одной записи, например к одному firewall-правилу."
              : "Условия могут находиться в разных разделах карточки одного актива."}
          </span>
        </Disclosure>
      </div>
      <div className="query-group__rules">
        {rules.map((item, index) =>
          isRuleNode(item) ? (
            <QueryRule
              key={index}
              position={index + 1}
              rule={item}
              onChange={(rule) => updateRule(index, rule)}
              onRemove={() => remove(index)}
              canRemove={rules.length > 1}
              matchScope={group.match_scope}
              fieldMap={fieldMap}
            />
          ) : (
            <QueryGroup
              key={index}
              group={item}
              depth={depth + 1}
              onChange={(next) => updateRule(index, next)}
              onRemove={() => remove(index)}
              canRemove={rules.length > 1}
              parentScope={group.match_scope}
              fieldMap={fieldMap}
            />
          ),
        )}
      </div>
      <div className="query-group__actions">
        <Button
          variant="tiny"
          disabled={countRules(group) >= 20}
          onClick={() => add(EMPTY_RULE())}
        >
          Добавить условие
        </Button>
        <ActionMenu label="Ещё">
          <Button
            variant="tiny"
            disabled={depth >= 2 || countRules(group) >= 20}
            onClick={() => add(EMPTY_GROUP(depth + 1))}
          >
            Добавить группу условий
          </Button>
          {depth ? (
            <Button
              variant="tiny-danger"
              disabled={!canRemove}
              title={
                canRemove
                  ? "Удалить эту группу"
                  : "В родительской группе должно остаться хотя бы одно условие"
              }
              onClick={onRemove}
            >
              Удалить группу
            </Button>
          ) : null}
        </ActionMenu>
      </div>
    </fieldset>
  );
}

function QueryRule({
  rule,
  position,
  onChange,
  onRemove,
  canRemove,
  matchScope,
  fieldMap,
}) {
  const field = fieldMap.get(rule.field_path);
  const operators = operatorsFor(field?.value_type, matchScope);
  const safeOperator = operators.some(([value]) => value === rule.operator)
    ? rule.operator
    : operators[0][0];
  const needsValue = !["exists", "not_exists", "is_true", "is_false"].includes(
    safeOperator,
  );
  const changeField = (fieldPath) => {
    const nextField = fieldMap.get(fieldPath);
    if (!nextField) {
      onChange({ ...rule, field_path: fieldPath });
      return;
    }
    const nextOperators = operatorsFor(nextField.value_type, matchScope);
    const operator = nextOperators.some(([value]) => value === rule.operator)
      ? rule.operator
      : nextOperators[0][0];
    onChange({
      ...rule,
      field_path: fieldPath,
      operator,
      value:
        field && field.value_type !== nextField.value_type ? "" : rule.value,
    });
  };
  return (
    <div className="query-rule">
      <label>
        <span>Параметр</span>
        <input
          aria-label={`Параметр актива ${position}`}
          list="asset-query-fields"
          value={rule.field_path}
          onChange={(event) => changeField(event.target.value)}
          placeholder="Начните вводить название или путь параметра"
        />
      </label>
      <label>
        <span>Сравнение</span>
        <select
          aria-label={`Сравнение ${position}`}
          value={safeOperator}
          onChange={(event) =>
            onChange({ ...rule, operator: event.target.value })
          }
        >
          {operators.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span>Значение</span>
        <input
          aria-label={`Значение ${position}`}
          disabled={!needsValue}
          type={field?.value_type === "number" ? "number" : "text"}
          value={needsValue ? rule.value : ""}
          onChange={(event) => onChange({ ...rule, value: event.target.value })}
          placeholder={valuePlaceholder(field, safeOperator)}
        />
      </label>
      <span className="query-rule__meta">
        {field
          ? `${field.field_name || friendlyFieldName(field.field_path)} · ${valueTypeLabel(field.value_type)} · в ${field.asset_count} активах`
          : "Выберите параметр из подсказок"}
      </span>
      <Button
        variant="tiny-danger"
        disabled={!canRemove}
        title={
          canRemove
            ? "Удалить условие"
            : "В группе должно остаться хотя бы одно условие"
        }
        aria-label={`Удалить условие ${position}`}
        onClick={onRemove}
      >
        Удалить
      </Button>
    </div>
  );
}
