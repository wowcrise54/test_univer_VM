import { useCallback, useEffect, useState } from "react";
import {
  REMEDIATION_STATUS_LABELS,
  severityLabel,
} from "../shared/labels.js";
import { formatDate } from "../shared/format.js";
import { api } from "../api/client.js";
import {
  ActionMenu,
  Button,
  ConfirmDialog,
  Disclosure,
} from "../shared/ui.jsx";

export function RemediationPage({ showAlert }) {
  const [rows, setRows] = useState([]);
  const [summary, setSummary] = useState({});
  const [policy, setPolicy] = useState(null);
  const [selected, setSelected] = useState(null);
  const [checked, setChecked] = useState([]);
  const [filters, setFilters] = useState({
    q: "",
    status: "",
    severity: "",
    overdue: false,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [riskEnabled, setRiskEnabled] = useState(false);
  const [search, setSearch] = useState("");
  const [revision, setRevision] = useState(0);
  const [overviewError, setOverviewError] = useState("");
  const load = useCallback(() => setRevision((value) => value + 1), []);

  useEffect(() => {
    if (search === filters.q) return;
    const timer = setTimeout(() => {
      setFilters((current) => ({ ...current, q: search }));
    }, search ? 250 : 0);
    return () => clearTimeout(timer);
  }, [search, filters.q]);

  useEffect(() => {
    let active = true;
    setOverviewError("");
    Promise.all([
      api("/api/remediation/summary"),
      api("/api/remediation/policy"),
    ]).then(([totals, nextPolicy]) => {
      if (!active) return;
      setSummary(totals || {});
      setPolicy(nextPolicy);
    }).catch((failure) => {
      if (active) setOverviewError(failure.operatorMessage || failure.message);
    });
    return () => { active = false; };
  }, [revision]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => {
      if (value) params.set(key, String(value));
    });
    api(`/api/remediation/cases?${params}`).then((cases) => {
      if (!active) return;
      setRows(cases.rows || []);
      setChecked((value) =>
        value.filter((id) =>
          (cases.rows || []).some((item) => item.case_id === id),
        ),
      );
    }).catch((nextError) => {
      if (active) setError(nextError.operatorMessage || nextError.message);
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [filters, revision]);

  const openCase = async (caseId) => {
    try {
      setSelected(await api(`/api/remediation/cases/${caseId}`));
    } catch (nextError) {
      showAlert(nextError.operatorMessage || nextError.message, "error");
    }
  };

  useEffect(() => {
    const caseId =
      typeof window === "undefined"
        ? null
        : new URLSearchParams(window.location.search).get("case");
    if (!caseId) return;
    api(`/api/remediation/cases/${encodeURIComponent(caseId)}`)
      .then(setSelected)
      .catch((nextError) =>
        showAlert(nextError.operatorMessage || nextError.message, "error"),
      );
  }, [showAlert]);

  const updateCase = async (values) => {
    try {
      const next = await api(`/api/remediation/cases/${selected.case_id}`, {
        method: "PATCH",
        body: JSON.stringify({ ...values, expected_version: selected.version }),
      });
      setSelected(next);
      showAlert("Кейс обновлён.", "success");
      await load();
    } catch (nextError) {
      showAlert(nextError.operatorMessage || nextError.message, "error");
    }
  };

  const bulkUpdate = async (status) => {
    if (!checked.length) return;
    try {
      const result = await api("/api/remediation/cases/bulk-update", {
        method: "POST",
        body: JSON.stringify({
          case_ids: checked,
          status,
          comment: "Массовое обновление",
        }),
      });
      showAlert(`Обновлено кейсов: ${result.updated_count}.`, "success");
      setChecked([]);
      await load();
    } catch (nextError) {
      showAlert(nextError.operatorMessage || nextError.message, "error");
    }
  };

  return (
    <section
      className="panel remediation-page"
      aria-labelledby="workspace-title"
    >
      <div className="panel__header panel__header--actions">
        <Button variant="secondary" onClick={load}>
          Обновить
        </Button>
      </div>
      <div className="metric-grid remediation-metrics">
        <Metric label="Открыто" value={summary.open} />
        <Metric label="Просрочено" value={summary.overdue} danger />
        <Metric label="Скоро срок" value={summary.near_due} />
        <Metric label="Риск принят" value={summary.risk_accepted} />
        <Metric label="Устранено за 30 дней" value={summary.resolved_30d} />
        <Metric
          label="Средний срок, дней"
          value={summary.mean_time_to_resolve_days ?? "—"}
        />
      </div>
      <div className="remediation-toolbar">
        <input
          aria-label="Поиск кейсов"
          placeholder="CVE, уязвимость или актив"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="Статус"
          value={filters.status}
          onChange={(e) => setFilters({ ...filters, status: e.target.value })}
        >
          <option value="">Все статусы</option>
          {Object.entries(REMEDIATION_STATUS_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <select
          aria-label="Критичность"
          value={filters.severity}
          onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
        >
          <option value="">Любая критичность</option>
          {["critical", "high", "medium", "low", "unknown"].map((value) => (
            <option key={value} value={value}>
              {severityLabel(value)}
            </option>
          ))}
        </select>
        <label>
          <input
            type="checkbox"
            checked={filters.overdue}
            onChange={(e) =>
              setFilters({ ...filters, overdue: e.target.checked })
            }
          />{" "}
          Только просроченные
        </label>
      </div>
      {checked.length ? (
        <div className="selection-bar" role="region" aria-label="Выбранные кейсы">
          <span className="selection-count">Выбрано: {checked.length}</span>
          <Button onClick={() => bulkUpdate("in_progress")}>
            Взять в работу
          </Button>
          <Button variant="ghost" onClick={() => setChecked([])}>
            Снять выбор
          </Button>
        </div>
      ) : null}
      {overviewError ? <div className="inline-error">{overviewError}</div> : null}
      {error ? <div className="inline-error">{error}</div> : null}
      <div className="table-shell">
        <table className="action-table remediation-cases">
          <thead>
            <tr>
              <th></th>
              <th>Уязвимость</th>
              <th>Актив</th>
              <th>Критичность</th>
              <th>Статус</th>
              <th>Ответственный</th>
              <th>Срок</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan="7" className="empty-cell">
                  Загрузка…
                </td>
              </tr>
            ) : rows.length ? (
              rows.map((item) => (
                <tr
                  key={item.case_id}
                  className={item.overdue ? "row--danger" : ""}
                >
                  <td>
                    <input
                      aria-label={`Выбрать ${item.title || item.cve}`}
                      type="checkbox"
                      checked={checked.includes(item.case_id)}
                      onChange={(e) =>
                        setChecked(
                          e.target.checked
                            ? [...checked, item.case_id]
                            : checked.filter((id) => id !== item.case_id),
                        )
                      }
                    />
                  </td>
                  <td>
                    <button
                      className="link-button"
                      onClick={() => openCase(item.case_id)}
                    >
                      {item.cve || item.title || item.vulnerability_key}
                    </button>
                    <small>{item.title}</small>
                  </td>
                  <td data-label="Актив">
                    {item.display_name || item.asset_id}
                    <small>{item.ip_address || item.fqdn}</small>
                  </td>
                  <td>
                    <span className={`severity severity--${item.severity}`}>
                      {severityLabel(item.severity)}
                    </span>
                  </td>
                  <td data-label="Статус">{REMEDIATION_STATUS_LABELS[item.status]}</td>
                  <td data-label="Ответственный">{item.assignee || "—"}</td>
                  <td data-label="Срок">
                    {formatDate(item.due_at)}
                    {item.overdue ? (
                      <small className="danger-text">Просрочено</small>
                    ) : null}
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan="7" className="empty-cell">
                  Кейсы не найдены.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {selected ? (
        <CaseEditor
          item={selected}
          onClose={() => setSelected(null)}
          onSave={updateCase}
        />
      ) : null}
      <Disclosure
        title="Приоритизация и кампании"
        onToggle={(event) => {
          if (event.currentTarget.open) setRiskEnabled(true);
        }}
      >
        <RiskWorkspace enabled={riskEnabled} showAlert={showAlert} onRefresh={load} />
      </Disclosure>
      {policy ? (
        <PolicyEditor
          policy={policy}
          setPolicy={setPolicy}
          onSaved={load}
          showAlert={showAlert}
        />
      ) : null}
    </section>
  );
}

function RiskWorkspace({ enabled, showAlert, onRefresh }) {
  const [data, setData] = useState({ rows: [], total: 0 });
  const [summary, setSummary] = useState({});
  const [campaigns, setCampaigns] = useState([]);
  const [assetGroups, setAssetGroups] = useState([]);
  const [assetGroupId, setAssetGroupId] = useState("");
  const [level, setLevel] = useState("");
  const [checked, setChecked] = useState([]);
  const [contextConflict, setContextConflict] = useState(false);
  const [contextVersions, setContextVersions] = useState({});
  const [context, setContext] = useState({
    criticality: "medium",
    environment: "production",
    exposure: "internal",
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const suffix = level ? `?level=${level}` : "";
      const [queue, totals, campaignData, groupData] = await Promise.all([
        api(`/api/risk/queue${suffix}`),
        api("/api/risk/summary"),
        api("/api/remediation/campaigns"),
        api("/api/asset-groups/tree").catch(() => ({ rows: [] })),
      ]);
      setData(queue);
      setSummary(totals);
      setCampaigns(campaignData.rows || []);
      setAssetGroups(flattenGroups(groupData.rows || []));
      setChecked((value) =>
        value.filter((id) =>
          (queue.rows || []).some((row) => row.case_id === id),
        ),
      );
    } catch (error) {
      setError(
        error.code === "DATABASE_UNAVAILABLE"
          ? "Приоритизация недоступна — обратитесь к администратору."
          : error.operatorMessage || error.message,
      );
    } finally {
      setLoading(false);
    }
  }, [level]);
  useEffect(() => {
    if (enabled) load();
  }, [enabled, load]);
  const createCampaign = async () => {
    const name = window.prompt("Название кампании");
    if (!name) return;
    try {
      await api("/api/remediation/campaigns", {
        method: "POST",
        body: JSON.stringify({
          name,
          case_ids: checked,
          asset_group_id: assetGroupId || null,
        }),
      });
      setChecked([]);
      showAlert("Кампания создана.", "success");
      await load();
      await onRefresh();
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    }
  };
  const updateContext = async () => {
    const assetIds = [
      ...new Set(
        (data.rows || [])
          .filter((row) => checked.includes(row.case_id))
          .map((row) => row.asset_id),
      ),
    ];
    if (!assetIds.length) return;
    try {
      await api("/api/assets/context", {
        method: "PATCH",
        body: JSON.stringify({ asset_ids: assetIds, values: context,
          expected_versions: Object.fromEntries(assetIds.map((id) => [id, contextVersions[id]])),
        }),
      });
      showAlert(
        `Контекст обновлён для активов: ${assetIds.length}.`,
        "success",
      );
      setChecked([]);
      setContextVersions({});
      await load();
    } catch (error) {
      if (error.code === "VERSION_CONFLICT") setContextConflict(true);
      showAlert(error.operatorMessage || error.message, "error");
    }
  };
  const importContext = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const result = await api("/api/assets/context/import", {
        method: "POST",
        body: JSON.stringify({ csv_text: await file.text() }),
      });
      showAlert(
        `CSV обработан: сопоставлено ${result.matched}, не найдено ${result.unmatched?.length || 0}.`,
        result.errors?.length ? "warning" : "success",
      );
      await load();
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    } finally {
      event.target.value = "";
    }
  };
  return (
    <section className="risk-workspace" aria-label="Приоритет риска">
      <div className="risk-workspace__header">
        <div>
          <h3 title={summary.risk_model_version || undefined}>
            Приоритетная очередь
          </h3>
        </div>
        <select
          aria-label="Уровень риска"
          value={level}
          onChange={(event) => setLevel(event.target.value)}
        >
          <option value="">Все уровни</option>
          <option value="urgent">Срочный</option>
          <option value="high">Высокий</option>
          <option value="medium">Средний</option>
          <option value="low">Низкий</option>
        </select>
      </div>
      {error ? (
        <div className="inline-error" role="alert">
          {error} <button onClick={load}>Повторить</button>
        </div>
      ) : null}
      <div className="metric-grid risk-metrics">
        <Metric label="Срочно" value={summary.urgent} danger />
        <Metric label="Высокий" value={summary.high} />
        <Metric label="Средний" value={summary.medium} />
        <Metric label="Низкий" value={summary.low} />
      </div>
      <div className="risk-context-controls">
        <select
          aria-label="Критичность актива"
          value={context.criticality}
          onChange={(event) =>
            setContext({ ...context, criticality: event.target.value })
          }
        >
          <option value="critical">Критичный</option>
          <option value="high">Высокий</option>
          <option value="medium">Средний</option>
          <option value="low">Низкий</option>
        </select>
        <select
          aria-label="Среда"
          value={context.environment}
          onChange={(event) =>
            setContext({ ...context, environment: event.target.value })
          }
        >
          <option value="production">Продуктив</option>
          <option value="test">Тест</option>
          <option value="development">Разработка</option>
        </select>
        <select
          aria-label="Доступность"
          value={context.exposure}
          onChange={(event) =>
            setContext({ ...context, exposure: event.target.value })
          }
        >
          <option value="external">Внешний</option>
          <option value="internal">Внутренний</option>
          <option value="isolated">Изолированный</option>
        </select>
        <button disabled={!checked.length || contextConflict || loading} onClick={updateContext}>
          Применить к активам
        </button>
        <label className="button button--secondary">
          Импорт контекста CSV
          <input
            hidden
            type="file"
            accept=".csv,text/csv"
            onChange={importContext}
          />
        </label>
      </div>
      {contextConflict ? <div role="alert" className="inline-error">Контекст изменён другим оператором. Перечитайте данные и выберите активы заново.
        <Button variant="secondary" onClick={async () => { await load(); setChecked([]); setContextVersions({}); setContextConflict(false); }}>Перечитать контекст</Button>
      </div> : null}
      <div className="action-row">
        <select
          aria-label="Группа активов кампании"
          value={assetGroupId}
          onChange={(event) => setAssetGroupId(event.target.value)}
        >
          <option value="">Без группы активов</option>
          {assetGroups.map((group) => (
            <option key={group.group_id} value={group.group_id}>
              {group.name}
            </option>
          ))}
        </select>
        <button disabled={!checked.length} onClick={createCampaign}>
          Создать кампанию ({checked.length})
        </button>
        <span>Найдено: {data.total || 0}</span>
      </div>
      <div className="table-shell">
        <table>
          <thead>
            <tr>
              <th></th>
              <th>Риск</th>
              <th>Уязвимость</th>
              <th>Актив</th>
              <th>Контекст</th>
              <th>Почему</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan="6" className="empty-cell">
                  Расчёт приоритета…
                </td>
              </tr>
            ) : (
              (data.rows || []).map((row) => (
                <tr key={row.case_id}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Выбрать ${row.cve || row.title}`}
                      checked={checked.includes(row.case_id)}
                      onChange={(event) => {
                        if (event.target.checked && !data.rows.some((item) => item.asset_id === row.asset_id && checked.includes(item.case_id))) {
                          setContextVersions((value) => ({ ...value, [row.asset_id]: row.context_version ?? 0 }));
                        }
                        setChecked(
                          event.target.checked
                            ? [...checked, row.case_id]
                            : checked.filter((id) => id !== row.case_id),
                        );
                      }}
                    />
                  </td>
                  <td>
                    <strong
                      className={`risk-score risk-score--${row.risk_level}`}
                    >
                      {row.risk_score}
                    </strong>
                    <small>{RISK_LEVEL_LABELS[row.risk_level] || row.risk_level}</small>
                  </td>
                  <td>
                    {row.cve || row.title}
                    <small>
                      {severityLabel(row.severity)} · CVSS{" "}
                      {row.cvss_score ?? "—"}
                    </small>
                  </td>
                  <td>
                    {row.display_name || row.asset_id}
                    <small>{row.ip_address || row.fqdn}</small>
                  </td>
                  <td>
                    {contextLabel(row.criticality)} ·{" "}
                    {contextLabel(row.environment)}
                    <small>
                      {contextLabel(row.exposure)} ·{" "}
                      {row.owner || "владелец не указан"}
                    </small>
                  </td>
                  <td>
                    <small>{explainRisk(row.risk_factors, row.risk_explanation)}</small>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      {campaigns.length ? (
        <details className="settings-card">
          <summary>Кампании устранения ({campaigns.length})</summary>
          <div className="campaign-grid">
            {campaigns.map((item) => (
              <article key={item.campaign_id}>
                <strong>{item.name}</strong>
                <span>
                  {item.resolved}/{item.total} подтверждено
                </span>
                <small>
                  В работе: {item.in_progress} · просрочено: {item.overdue} ·
                  риск принят: {item.risk_accepted}
                </small>
                {item.asset_group_id ? (
                  <a
                    href={`/asset-groups?group=${encodeURIComponent(item.asset_group_id)}`}
                  >
                    {item.asset_group_name || "Группа активов"}
                  </a>
                ) : null}
              </article>
            ))}
          </div>
        </details>
      ) : null}
    </section>
  );
}

function Metric({ label, value, danger }) {
  return (
    <article className={`metric-card${danger ? " metric-card--danger" : ""}`}>
      <span>{label}</span>
      <strong>{value ?? "—"}</strong>
    </article>
  );
}

function CaseEditor({ item, onClose, onSave }) {
  const [draft, setDraft] = useState({
    status: item.status,
    assignee: item.assignee || "",
    due_at: toInputDate(item.due_at),
    exception_reason: item.exception_reason || item.risk_reason || "",
    exception_expires_at: toInputDate(
      item.exception_expires_at || item.risk_expires_at,
    ),
    comment: "",
  });
  return (
    <div className="detail-card remediation-detail">
      <header>
        <div>
          <h3>{item.cve || item.title}</h3>
          <p>{item.display_name || item.asset_id}</p>
        </div>
        <button onClick={onClose}>Закрыть</button>
      </header>
      <div className="form-grid">
        <label>
          Статус
          <select
            value={draft.status}
            onChange={(e) => setDraft({ ...draft, status: e.target.value })}
          >
            {Object.entries(REMEDIATION_STATUS_LABELS)
              .filter(([value]) => value !== "resolved")
              .map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
          </select>
        </label>
        <label>
          Ответственный
          <input
            value={draft.assignee}
            onChange={(e) => setDraft({ ...draft, assignee: e.target.value })}
          />
        </label>
        <label>
          Срок
          <input
            type="datetime-local"
            value={draft.due_at}
            onChange={(e) => setDraft({ ...draft, due_at: e.target.value })}
          />
        </label>
        {["risk_accepted", "false_positive"].includes(draft.status) ? (
          <>
            <label>
              Исключение действует до
              <input
                required
                type="datetime-local"
                value={draft.exception_expires_at}
                onChange={(e) =>
                  setDraft({ ...draft, exception_expires_at: e.target.value })
                }
              />
            </label>
            <label className="span-2">
              Обоснование исключения
              <textarea
                required
                value={draft.exception_reason}
                onChange={(e) =>
                  setDraft({ ...draft, exception_reason: e.target.value })
                }
              />
            </label>
          </>
        ) : null}
        <label className="span-2">
          Комментарий
          <textarea
            value={draft.comment}
            onChange={(e) => setDraft({ ...draft, comment: e.target.value })}
          />
        </label>
      </div>
      <div className="action-row">
        <button
          className="button button--primary"
          onClick={() =>
            onSave(
              Object.fromEntries(
                Object.entries(draft).map(([key, value]) => [
                  key,
                  value || null,
                ]),
              ),
            )
          }
        >
          Сохранить
        </button>
        <ActionMenu label="Связанные данные">
          <a href={`/asset-cards?asset=${encodeURIComponent(item.asset_id)}`}>
            Карточка актива
          </a>
          {item.passport_internal_id ? (
            <a
              href={`/passports?passport=${encodeURIComponent(item.passport_internal_id)}`}
            >
              Паспорт
            </a>
          ) : null}
          {item.verification_workflow_id ? (
            <a
              href={`/vm?workflow=${encodeURIComponent(item.verification_workflow_id)}`}
            >
              Проверка
            </a>
          ) : null}
        </ActionMenu>
      </div>
      <Disclosure
        title="История"
        meta={`${(item.events || []).length} событий`}
      >
        <ul className="audit-list">
          {(item.events || []).map((event) => (
            <li key={event.event_id}>
              <strong>{EVENT_LABELS[event.event_type] || event.event_type}</strong>{" "}
              ·{" "}
              {formatDate(event.created_at)}
              {event.comment ? <p>{event.comment}</p> : null}
            </li>
          ))}
        </ul>
      </Disclosure>
    </div>
  );
}

function PolicyEditor({ policy, setPolicy, onSaved, showAlert }) {
  const [confirmApply, setConfirmApply] = useState(false);
  const save = async (apply) => {
    try {
      await api("/api/remediation/policy", {
        method: "PUT",
        body: JSON.stringify({ ...policy, apply_to_open: apply }),
      });
      showAlert("SLA-политика сохранена.", "success");
      onSaved();
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    }
  };
  return (
    <details className="settings-card">
      <summary>Сроки устранения</summary>
      <div className="policy-grid">
        {["critical", "high", "medium", "low"].map((severity) => (
          <label key={severity}>
            {severityLabel(severity)}
            <input
              type="number"
              min="1"
              value={policy[`${severity}_days`]}
              onChange={(e) =>
                setPolicy({
                  ...policy,
                  [`${severity}_days`]: Number(e.target.value),
                })
              }
            />{" "}
            дней
          </label>
        ))}
        <label>
          Скоро срок
          <input
            type="number"
            min="0"
            value={policy.near_due_days}
            onChange={(e) =>
              setPolicy({ ...policy, near_due_days: Number(e.target.value) })
            }
          />{" "}
          дней
        </label>
      </div>
      <div className="action-row">
        <Button variant="secondary" onClick={() => save(false)}>
          Сохранить для новых
        </Button>
        <Button variant="danger" onClick={() => setConfirmApply(true)}>
          Сохранить и пересчитать открытые
        </Button>
      </div>
      <ConfirmDialog
        open={confirmApply}
        title="Пересчитать сроки открытых кейсов?"
        description="Сроки всех открытых кейсов изменятся по новой политике."
        confirmLabel="Пересчитать"
        onClose={() => setConfirmApply(false)}
        onConfirm={async () => {
          setConfirmApply(false);
          await save(true);
        }}
      />
    </details>
  );
}

const RISK_LEVEL_LABELS = {
  urgent: "Срочно",
  high: "Высокий",
  medium: "Средний",
  low: "Низкий",
};

const CONTEXT_LABELS = {
  critical: "критичный",
  high: "высокая критичность",
  medium: "средняя критичность",
  low: "низкая критичность",
  production: "продуктив",
  test: "тест",
  development: "разработка",
  external: "внешний",
  internal: "внутренний",
  isolated: "изолированный",
};

const EVENT_LABELS = {
  finding_created: "Находка обнаружена",
  finding_absent: "Не обнаружена при сканировании",
  finding_reappeared: "Обнаружена повторно",
  operator_update: "Изменено оператором",
  exception_expired: "Исключение истекло",
};

function contextLabel(value) {
  return CONTEXT_LABELS[value] || value || "—";
}

/** Turns risk factors such as `exposure:internal` into a short Russian line. */
function explainRisk(factors, fallback) {
  const items = Array.isArray(factors)
    ? factors
    : String(fallback || "")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
  return items
    .map((item) => {
      const [key, value] = item.split(":");
      if (key === "criticality") return `критичность: ${contextLabel(value)}`;
      if (key === "exposure") return `доступ: ${contextLabel(value)}`;
      if (key === "severity") return `уязвимость: ${severityLabel(value)}`;
      if (key === "exploitation") return "есть эксплойт";
      if (key === "affected_hosts") return `хостов: ${value}`;
      if (key === "sla") return "есть срок";
      return item;
    })
    .join(", ");
}

function toInputDate(value) {
  if (!value) return "";
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
function flattenGroups(groups) {
  return groups.flatMap((group) => [
    group,
    ...flattenGroups(group.children || []),
  ]);
}
