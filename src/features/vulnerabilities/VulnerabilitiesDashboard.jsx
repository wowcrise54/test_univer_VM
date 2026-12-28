import { RiskTrendSection } from "./RiskTrendSection.jsx";
import { EmptyState, LoadingState, QueryError } from "./QueryState.jsx";
import { useEffect, useRef, useState } from "react";
import { api } from "../../api/client.js";
import { useQueryClient } from "@tanstack/react-query";
import { invalidateRemediation } from "./queryKeys.js";
import { PassportCard, PassportModal } from "../passports/PassportCard.jsx";
import { nextTableSort } from "../../shared/table.jsx";
import { Button, Disclosure, Panel } from "../../shared/ui.jsx";
import { useVulnerabilityDashboard } from "./useVulnerabilityDashboard.js";
import { ComplianceDashboard } from "./ComplianceDashboard.jsx";
import { ResolutionStats } from "./ResolutionStats.jsx";
import {
  AppliedFilters,
  VulnerabilityFilters,
} from "./VulnerabilityFilters.jsx";
import {
  DashboardContext,
  KpiGrid,
  SeverityBreakdown,
  TopVulnerabilities,
  TopHosts,
} from "./VulnerabilityMetrics.jsx";
import { TrendingVulnerabilities } from "./TrendingVulnerabilities.jsx";
import { VulnerabilityTable } from "./VulnerabilityTable.jsx";
import { HostDrilldown, HostFindingModal } from "./HostDrilldown.jsx";
import {
  resultRows,
  resultTotal,
  filterSeverity,
  vulnerabilityLabel,
  hostLabel,
  cardLabel,
} from "./vulnerabilityPresentation.js";

const EMPTY_FILTERS = {
  q: "",
  host_q: "",
  os: "",
  asset_type: "",
  asset_id: "",
  severity: "",
  source: "",
  has_fix: "",
  fix_q: "",
};
const DEFAULT_VULNERABILITY_SORT = {
  key: "affected_hosts",
  direction: "desc",
};
const DEFAULT_HOST_SORT = { key: "severity", direction: "asc" };

export function VulnerabilitiesDashboard({
  currentUser,
  mode = "vulnerabilities",
  onNavigate = (path, options) =>
    options?.preservePage
      ? window.history.pushState({}, "", path)
      : window.location.assign(path),
  showAlert = () => {},
}) {
  const queryClient = useQueryClient();
  const isDashboards = mode === "dashboards";
  const permissions = new Set(currentUser?.permissions || []);
  const canReadRemediation = permissions.has("remediation.read");
  const canManageRemediation =
    permissions.has("assets.read") &&
    canReadRemediation &&
    permissions.has("remediation.manage");
  const canManageAssetGroups = permissions.has("asset_groups.manage");
  const [workspace, setWorkspace] = useState("current");
  const [draftFilters, setDraftFilters] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return Object.fromEntries(
      Object.entries(EMPTY_FILTERS).map(([key, value]) => [
        key,
        isDashboards ? value : params.get(key) || value,
      ]),
    );
  });
  const [target] = useState(() =>
    isDashboards
      ? null
      : new URLSearchParams(window.location.search).get("finding"),
  );
  const [applied, setApplied] = useState(
    () =>
      Boolean(target && draftFilters.asset_id) ||
      (!isDashboards &&
        new URLSearchParams(window.location.search).get("applied") === "1"),
  );
  const [selectionRevision, setSelectionRevision] = useState(0);
  const [filters, setFilters] = useState(
    applied ? draftFilters : EMPTY_FILTERS,
  );
  const [trendDays, setTrendDays] = useState(30);
  const [trendingContext, setTrendingContext] = useState("all");
  const [vulnerabilityOffset, setVulnerabilityOffset] = useState(0);
  const [vulnerabilitySort, setVulnerabilitySort] = useState(
    DEFAULT_VULNERABILITY_SORT,
  );
  const [selected, setSelected] = useState(null);
  const [hostOffset, setHostOffset] = useState(0);
  const [hostSort, setHostSort] = useState(DEFAULT_HOST_SORT);
  const [passport, setPassport] = useState(null);
  const [passportDetail, setPassportDetail] = useState(null);
  const [passportLoading, setPassportLoading] = useState(false);
  const [passportError, setPassportError] = useState(null);
  const passportRequest = useRef(0);
  const [hostFinding, setHostFinding] = useState(null);
  const [targetError, setTargetError] = useState("");
  useEffect(() => {
    if (!target || selectionRevision) return;
    if (!filters.asset_id) {
      setTargetError("Не указан актив для находки.");
      return;
    }
    const controller = new AbortController();
    const params = new URLSearchParams({
      asset_id: filters.asset_id,
      finding: target,
    });
    api(`/api/vulnerabilities/finding?${params}`, { signal: controller.signal })
      .then((row) => {
        if (!controller.signal.aborted) setHostFinding(row);
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setTargetError(
            "Не удалось открыть выбранную находку на этом активе.",
          );
      });
    return () => controller.abort();
  }, [target, filters.asset_id, selectionRevision]);
  const [remediationBusyAssetId, setRemediationBusyAssetId] = useState(null);
  const [assetGroupBusy, setAssetGroupBusy] = useState(false);
  const [resolutionDays, setResolutionDays] = useState(30);
  const hostHeadingRef = useRef(null);
  const drilldownTriggerRef = useRef(null);
  const restoreDrilldownFocusRef = useRef(false);
  const {
    primarySummary,
    trendsQuery,
    trendingPassportsQuery,
    summaryQuery,
    assetFilterOptionsQuery,
    vulnerabilitiesQuery,
    hostsQuery,
    resolutionQuery,
  } = useVulnerabilityDashboard({
    currentUser,
    filters,
    mode,
    applied,
    selectionRevision,
    trendDays,
    trendingContext,
    vulnerabilityOffset,
    vulnerabilitySort,
    selectedSelector: selected?.selector || "",
    hostOffset,
    hostSort,
    resolutionDays,
    resolutionEnabled: canReadRemediation && workspace === "resolved",
  });

  useEffect(() => {
    if (selected?.selector) hostHeadingRef.current?.focus();
  }, [selected?.selector]);

  useEffect(() => {
    if (selected || !restoreDrilldownFocusRef.current) return;
    restoreDrilldownFocusRef.current = false;
    drilldownTriggerRef.current?.focus();
  }, [selected]);

  useEffect(() => {
    if (!canReadRemediation && workspace === "resolved") {
      setWorkspace("current");
    }
  }, [canReadRemediation, workspace]);

  const resetResultState = () => {
    setVulnerabilityOffset(0);
    setSelected(null);
    setHostOffset(0);
    setHostSort(DEFAULT_HOST_SORT);
    setHostFinding(null);
  };

  const applyFilters = (nextFilters) => {
    const normalized = {
      q: String(nextFilters.q || "").trim(),
      host_q: String(nextFilters.host_q || "").trim(),
      os: String(nextFilters.os || "").trim(),
      asset_type: String(nextFilters.asset_type || "").trim(),
      asset_id: String(nextFilters.asset_id || "").trim(),
      severity: nextFilters.severity || "",
      source: nextFilters.source || "",
      has_fix: nextFilters.has_fix || "",
      fix_q: nextFilters.has_fix ? String(nextFilters.fix_q || "").trim() : "",
    };
    setTargetError("");
    setDraftFilters(normalized);
    setFilters(normalized);
    setApplied(true);
    setSelectionRevision((current) => current + 1);
    resetResultState();
    const params = new URLSearchParams({ applied: "1" });
    for (const [key, value] of Object.entries(normalized)) {
      if (value) params.set(key, value);
    }
    onNavigate("/vulnerabilities?" + params, { preservePage: true });
  };

  const submitFilters = (event) => {
    event.preventDefault();
    applyFilters(draftFilters);
  };

  const selectVulnerability = (row, trigger) => {
    if (!row?.selector) return;
    if (isDashboards) {
      onNavigate(
        "/vulnerabilities?" +
          new URLSearchParams({
            q: row.cve || row.vulnerability_id || row.name,
          }),
      );
      return;
    }
    drilldownTriggerRef.current = trigger || null;
    setSelected(row);
    setHostOffset(0);
    setHostSort(DEFAULT_HOST_SORT);
    setHostFinding(null);
  };

  const changeVulnerabilitySort = (key, initialDirection = "asc") => {
    setVulnerabilitySort((current) =>
      nextTableSort(current, key, initialDirection),
    );
    setVulnerabilityOffset(0);
  };

  const changeHostSort = (key, initialDirection = "asc") => {
    setHostSort((current) => nextTableSort(current, key, initialDirection));
    setHostOffset(0);
  };

  const refresh = () => {
    if (workspace === "compliance") return;
    if (workspace === "resolved") {
      resolutionQuery.refetch();
      return;
    }
    if (isDashboards) {
      trendsQuery.refetch();
      trendingPassportsQuery.refetch();
    }
    if (isDashboards || applied) summaryQuery.refetch();
    if (!isDashboards && applied) vulnerabilitiesQuery.refetch();
    if (selected?.selector) hostsQuery.refetch();
  };

  const closeDrilldown = () => {
    restoreDrilldownFocusRef.current = true;
    setSelected(null);
  };

  const openPassport = async (row) => {
    const mappedPassport =
      row?.passport || row?.passports?.[0] || (row?.internal_id ? row : null);
    if (!mappedPassport?.internal_id) {
      return;
    }
    const request = ++passportRequest.current;
    setPassport(mappedPassport);
    setPassportDetail(mappedPassport.raw_detail || null);
    setPassportError(null);
    setPassportLoading(true);
    try {
      const result = await api(
        `/api/vulnerability-passports/${encodeURIComponent(mappedPassport.internal_id)}`,
      );
      if (request !== passportRequest.current) return;
      setPassport(result.passport || mappedPassport);
      setPassportDetail(result.raw || result.passport?.raw_detail || {});
    } catch (error) {
      if (request === passportRequest.current) setPassportError(error);
    } finally {
      if (request === passportRequest.current) setPassportLoading(false);
    }
  };

  const closePassport = () => {
    passportRequest.current++;
    setPassport(null);
    setPassportDetail(null);
    setPassportError(null);
  };

  const startRemediation = async (row) => {
    if (!row?.asset_id || !selected?.selector) return;
    const resumesException = ["risk_accepted", "false_positive"].includes(
      row.remediation?.status,
    );
    if (
      resumesException &&
      !window.confirm(
        "Для этой находки действует исключение. Снять его и возобновить устранение?",
      )
    ) {
      return;
    }
    setRemediationBusyAssetId(row.asset_id);
    try {
      const remediation = await api("/api/remediation/cases/start", {
        method: "POST",
        body: JSON.stringify({
          asset_id: row.asset_id,
          vulnerability_selector: selected.selector,
          comment: "Задача запущена из вкладки «Уязвимости».",
          resume_exception: resumesException,
        }),
      });
      const nextRow = { ...row, remediation };
      setHostFinding((current) =>
        current?.asset_id === row.asset_id ? nextRow : current,
      );
      showAlert(
        `Задача на устранение запущена для ${hostLabel(row)}.`,
        "success",
      );
      await invalidateRemediation(queryClient);
    } catch (error) {
      showAlert(
        error.operatorMessage || error.message || String(error),
        "error",
      );
    } finally {
      setRemediationBusyAssetId(null);
    }
  };

  const createAssetGroup = async () => {
    if (!selected?.selector) return;
    setAssetGroupBusy(true);
    try {
      const label = vulnerabilityLabel(selected);
      const group = await api("/api/asset-groups/from-vulnerability", {
        method: "POST",
        body: JSON.stringify({
          selector: selected.selector,
          name: `Уязвимость: ${label}`,
          description: `Активы с уязвимостью ${label}`,
        }),
      });
      showAlert(
        `Группа «${group.name}» создана: ${group.member_count || 0} активов.`,
        "success",
      );
    } catch (error) {
      showAlert(error.operatorMessage || error.message, "error");
    } finally {
      setAssetGroupBusy(false);
    }
  };

  const summary = summaryQuery.data || {};
  const assetFilterOptions = (assetFilterOptionsQuery.data?.rows || []).map(
    (card) => ({
      value: card.asset_id,
      label: cardLabel(card),
    }),
  );
  const vulnerabilityRows = resultRows(vulnerabilitiesQuery.data);
  const vulnerabilityTotal = resultTotal(
    vulnerabilitiesQuery.data,
    vulnerabilityRows,
  );
  const hostRows = resultRows(hostsQuery.data);
  const hostTotal = resultTotal(hostsQuery.data, hostRows);
  const refreshing =
    trendsQuery.isFetching ||
    trendingPassportsQuery.isFetching ||
    summaryQuery.isFetching ||
    vulnerabilitiesQuery.isFetching ||
    hostsQuery.isFetching ||
    resolutionQuery.isFetching;

  return (
    <Panel
      id={isDashboards ? "dashboards" : "vulnerabilities"}
      className="vulnerability-dashboard"
      action={
        isDashboards || applied ? (
          <Button variant="secondary" busy={refreshing} onClick={refresh}>
            Обновить
          </Button>
        ) : null
      }
    >
      {isDashboards ? (
        <VulnerabilityWorkspaceTabs
          value={workspace}
          canReadRemediation={canReadRemediation}
          onChange={(value) => {
            setWorkspace(value);
            setHostFinding(null);
          }}
        />
      ) : null}

      {workspace === "compliance" ? (
        <ComplianceDashboard enabled showAlert={showAlert} />
      ) : workspace === "resolved" ? (
        <ResolutionStats
          query={resolutionQuery}
          periodDays={resolutionDays}
          onPeriodChange={setResolutionDays}
        />
      ) : (
        <>
          {!isDashboards ? (
            <VulnerabilityFilters
              filters={draftFilters}
              assetOptions={assetFilterOptions}
              onChange={setDraftFilters}
              onSubmit={submitFilters}
              onReset={() => setDraftFilters(EMPTY_FILTERS)}
              busy={refreshing}
            />
          ) : null}
          {!isDashboards && applied && (
            <AppliedFilters filters={filters} draft={draftFilters} />
          )}
          {isDashboards || applied ? (
            <>
              {summaryQuery.isPending && primarySummary ? (
                <>
                  {primarySummary.coverage?.complete === false ? (
                    <div className="vulnerability-coverage-warning" role="note">
                      <strong>Данные неполные</strong>{" "}
                      <span>— значения занижены.</span>
                    </div>
                  ) : null}
                  <KpiGrid totals={primarySummary.totals} primaryOnly />
                  <p role="status">
                    {primarySummary.snapshot.stale
                      ? `Сохранённые показатели на ${new Date(primarySummary.snapshot.generated_at).toLocaleString("ru-RU")}. Обновляем сводку…`
                      : "Загружаем распределение по критичности и приоритеты…"}
                  </p>
                </>
              ) : summaryQuery.isPending ? (
                <LoadingState label="Загрузка…" />
              ) : summaryQuery.isError ? (
                <QueryError
                  title="Не удалось загрузить сводку"
                  error={summaryQuery.error}
                  retryLabel="Повторить загрузку сводки"
                  onRetry={summaryQuery.refetch}
                />
              ) : (
                <>
                  {summary.coverage?.complete === false ? (
                    <div className="vulnerability-coverage-warning" role="note">
                      <strong>Данные неполные</strong>{" "}
                      <span>— значения занижены.</span>
                    </div>
                  ) : null}
                  <KpiGrid totals={summary.totals || {}} />
                  <div className="vulnerability-primary-insight">
                    <SeverityBreakdown
                      rows={summary.by_severity || []}
                      selectedSeverity={filters.severity}
                      onSelect={(severity) =>
                        isDashboards
                          ? onNavigate(
                              "/vulnerabilities?" +
                                new URLSearchParams({
                                  severity: filterSeverity(severity),
                                }),
                            )
                          : applyFilters({
                              ...filters,
                              severity: filterSeverity(severity),
                            })
                      }
                    />
                  </div>
                  <Disclosure
                    title="Охват и приоритеты"
                    meta={
                      summary.coverage?.complete === false
                        ? "Неполный охват"
                        : null
                    }
                  >
                    <DashboardContext summary={summary} />
                    <div className="vulnerability-insights-grid">
                      <TopVulnerabilities
                        rows={summary.top_vulnerabilities || []}
                        selectedSelector={selected?.selector}
                        onSelect={selectVulnerability}
                      />
                      <TopHosts
                        rows={summary.top_hosts || []}
                        onSelect={
                          isDashboards
                            ? (row) =>
                                onNavigate(
                                  "/vulnerabilities?" +
                                    new URLSearchParams({
                                      asset_id: row.asset_id,
                                    }),
                                )
                            : undefined
                        }
                      />
                    </div>
                  </Disclosure>
                </>
              )}

              {!isDashboards ? (
                <VulnerabilityTable
                  rows={vulnerabilityRows}
                  total={vulnerabilityTotal}
                  offset={vulnerabilityOffset}
                  sort={vulnerabilitySort}
                  selectedSelector={selected?.selector}
                  pending={vulnerabilitiesQuery.isPending}
                  fetching={vulnerabilitiesQuery.isFetching}
                  error={vulnerabilitiesQuery.error}
                  onRetry={vulnerabilitiesQuery.refetch}
                  onSort={changeVulnerabilitySort}
                  onSelect={selectVulnerability}
                  onOpenPassport={openPassport}
                  onPage={setVulnerabilityOffset}
                />
              ) : null}

              {selected?.selector ? (
                <HostDrilldown
                  selected={selected}
                  rows={hostRows}
                  total={hostTotal}
                  offset={hostOffset}
                  sort={hostSort}
                  pending={hostsQuery.isPending}
                  fetching={hostsQuery.isFetching}
                  error={hostsQuery.error}
                  headingRef={hostHeadingRef}
                  canReadRemediation={canReadRemediation}
                  canManageRemediation={
                    canManageRemediation &&
                    !selected.sources?.some((source) =>
                      ["wazuh", "circl"].includes(source),
                    )
                  }
                  canManageAssetGroups={canManageAssetGroups}
                  assetGroupBusy={assetGroupBusy}
                  remediationBusyAssetId={remediationBusyAssetId}
                  onRetry={hostsQuery.refetch}
                  onSort={changeHostSort}
                  onPage={setHostOffset}
                  onClose={closeDrilldown}
                  onOpenPassport={openPassport}
                  onOpenFinding={setHostFinding}
                  onStartRemediation={startRemediation}
                  onCreateAssetGroup={createAssetGroup}
                />
              ) : null}
              {isDashboards ? (
                <>
                  <Disclosure title="Трендовые уязвимости">
                    <TrendingVulnerabilities
                      query={trendingPassportsQuery}
                      context={trendingContext}
                      onContextChange={setTrendingContext}
                      onOpenPassport={openPassport}
                    />
                  </Disclosure>
                  <Disclosure title="История риска" meta={`${trendDays} дней`}>
                    <RiskTrendSection
                      query={trendsQuery}
                      periodDays={trendDays}
                      onPeriodChange={setTrendDays}
                    />
                  </Disclosure>
                </>
              ) : null}
            </>
          ) : (
            <EmptyState>
              Задайте условия и нажмите «Применить фильтры».
            </EmptyState>
          )}
          {targetError ? <p role="alert">{targetError}</p> : null}
          {hostFinding ? (
            <HostFindingModal
              selected={hostFinding.finding_id ? hostFinding : selected}
              row={hostFinding}
              canReadRemediation={canReadRemediation && !hostFinding.finding_id}
              canManageRemediation={
                !hostFinding.finding_id &&
                canManageRemediation &&
                !hostFinding.sources?.some((source) =>
                  ["wazuh", "circl"].includes(source),
                )
              }
              busy={remediationBusyAssetId === hostFinding.asset_id}
              onStartRemediation={startRemediation}
              onClose={() => setHostFinding(null)}
            />
          ) : null}
          {passport ? (
            <PassportModal
              title="Паспорт уязвимости"
              className="asset-modal"
              overlayClassName="asset-modal-overlay"
              closeLabel="Назад"
              onClose={closePassport}
            >
              <PassportCard
                row={passport}
                detail={passportDetail}
                currentUser={currentUser}
                error={passportError}
                onRetry={() => openPassport(passport)}
                loading={passportLoading}
              />
            </PassportModal>
          ) : null}
        </>
      )}
    </Panel>
  );
}

function VulnerabilityWorkspaceTabs({ value, canReadRemediation, onChange }) {
  return (
    <nav
      className="vulnerability-workspace-tabs"
      aria-label="Разделы уязвимостей"
    >
      <button
        type="button"
        className={value === "current" ? "is-active" : ""}
        aria-current={value === "current" ? "page" : undefined}
        onClick={() => onChange("current")}
      >
        Обзор риска
      </button>
      <button
        type="button"
        className={value === "compliance" ? "is-active" : ""}
        aria-current={value === "compliance" ? "page" : undefined}
        onClick={() => onChange("compliance")}
      >
        Контроль и отчёты
      </button>
      {canReadRemediation ? (
        <button
          type="button"
          className={value === "resolved" ? "is-active" : ""}
          aria-current={value === "resolved" ? "page" : undefined}
          onClick={() => onChange("resolved")}
        >
          Статистика устранений
        </button>
      ) : null}
    </nav>
  );
}
