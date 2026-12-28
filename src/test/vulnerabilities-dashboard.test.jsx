import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client.js";
import {
  initialSummary,
  startDashboardSession,
} from "../features/vulnerabilities/dashboardStartup.js";
import { VulnerabilitiesDashboard } from "../features/vulnerabilities/index.jsx";

vi.mock("../api/client.js", () => ({ api: vi.fn() }));

const VULNERABILITY = {
  selector: "vulnerability:id:vuln-1",
  vulnerability_id: "vuln-1",
  cve: "CVE-2026-1001",
  name: "Удалённое выполнение кода",
  severity: "critical",
  max_cvss: 9.8,
  affected_hosts: 8,
  findings: 11,
  affected_objects: ["kernel"],
  components: ["Linux kernel"],
  short_description:
    "Ошибка проверки границ памяти позволяет выполнить произвольный код.",
  sources: ["os"],
  how_to_fix: "Обновить OpenSSL до версии 3.0.14",
  has_fix: true,
  last_seen: "2026-07-11T08:00:00Z",
};

const SUMMARY = {
  source: "asset_cards",
  totals: {
    hosts_total: 201,
    affected_hosts: 143,
    findings: 4201,
    unique_vulnerabilities: 812,
    unique_cves: 640,
    high_risk_hosts: 57,
    unrated_vulnerabilities: 9,
  },
  by_severity: [
    {
      severity: "critical",
      findings: 128,
      affected_hosts: 22,
      unique_vulnerabilities: 31,
    },
  ],
  coverage: {
    cards_total: 201,
    cards_with_findings: 184,
    truncated_groups: 0,
    complete: true,
    freshest_at: "2026-07-11T08:00:00Z",
    oldest_at: "2026-07-10T08:00:00Z",
  },
  top_vulnerabilities: [VULNERABILITY],
  top_hosts: [
    {
      asset_id: "asset-1",
      display_name: "server-01",
      ip_address: "10.0.0.1",
      findings: 17,
      unique_vulnerabilities: 12,
    },
  ],
};

const HOST = {
  asset_id: "asset-1",
  display_name: "server-01",
  hostname: "server-01",
  fqdn: "server-01.example.test",
  ip_address: "10.0.0.1",
  os_name: "Linux",
  os_version: "9",
  severity: "critical",
  max_cvss: 9.8,
  finding_count: 2,
  objects: ["kernel"],
  sources: ["os"],
  last_seen: "2026-07-11T08:00:00Z",
  remediation: {
    case_id: "case-1",
    status: "open",
    assignee: null,
    due_at: "2026-07-18T08:00:00Z",
    overdue: false,
  },
};

const TRENDS = {
  scope: "all_asset_cards",
  from: "2026-06-12T00:00:00Z",
  to: "2026-07-12T00:00:00Z",
  bucket: "day",
  retention_days: 90,
  rows: [
    {
      bucket_start: "2026-07-10T00:00:00Z",
      snapshot_at: "2026-07-10T08:00:00Z",
      carried_forward: false,
      totals: {
        hosts_total: 200,
        affected_hosts: 138,
        findings: 4100,
        unique_vulnerabilities: 800,
        unique_cves: 630,
        high_risk_hosts: 54,
        unrated_vulnerabilities: 8,
      },
      by_severity: {
        critical: {
          findings: 120,
          affected_hosts: 20,
          unique_vulnerabilities: 30,
        },
        high: { findings: 240, affected_hosts: 42, unique_vulnerabilities: 80 },
      },
      coverage: {
        cards_total: 200,
        cards_with_findings: 180,
        truncated_groups: 0,
        complete: true,
      },
    },
    {
      bucket_start: "2026-07-11T00:00:00Z",
      snapshot_at: "2026-07-11T08:00:00Z",
      carried_forward: false,
      totals: SUMMARY.totals,
      by_severity: {
        critical: {
          findings: 128,
          affected_hosts: 22,
          unique_vulnerabilities: 31,
        },
        high: { findings: 250, affected_hosts: 45, unique_vulnerabilities: 84 },
      },
      coverage: SUMMARY.coverage,
    },
  ],
};

const TRENDING_VULNERABILITIES = {
  total: 2,
  limit: 20,
  rows: [
    {
      internal_id: "trend-passport-1",
      external_id: "CVE-2026-58644",
      cve: "CVE-2026-58644",
      name: "Удалённое выполнение кода в Microsoft SharePoint Server",
      severity: "critical",
      score: 9.8,
      description:
        "Ошибка десериализации позволяет неаутентифицированному злоумышленнику удалённо выполнить код.",
      issue_time: "2026-07-14T08:00:00Z",
      is_trend_since: "2026-07-16T08:00:00Z",
      vendors: ["Microsoft"],
      affected_components: ["Microsoft SharePoint Server"],
      affected_hosts: 0,
      sources: ["docker"],
      contexts: ["docker"],
      docker_affected_hosts: 0,
      software_os_affected_hosts: 0,
      docker_containers: ["sharepoint-api"],
      docker_images: ["registry.example/sharepoint:latest"],
    },
    {
      internal_id: "trend-passport-2",
      external_id: "CVE-2026-42980",
      cve: "CVE-2026-42980",
      name: "Повышение привилегий в ядре Microsoft Windows",
      severity: "medium",
      score: 6.7,
      description: "Некорректная обработка значений в подсистеме WMI.",
      issue_time: "2026-07-13T08:00:00Z",
      is_trend_since: "2026-07-15T08:00:00Z",
      vendors: ["Microsoft"],
      affected_components: ["Windows"],
      affected_hosts: 2,
      sources: ["os", "software"],
      contexts: ["software_os"],
      docker_affected_hosts: 0,
      software_os_affected_hosts: 2,
      docker_containers: [],
      docker_images: [],
    },
  ],
};

const RESOLUTION_STATS = {
  period_days: 30,
  confirmed_resolutions: 7,
  resolved_vulnerabilities: 4,
  resolved_hosts: 5,
  currently_resolved: 6,
  mean_time_to_resolve_days: 2.5,
  by_severity: [
    { severity: "critical", confirmed_resolutions: 3 },
    { severity: "high", confirmed_resolutions: 4 },
  ],
  trend: [
    { bucket_start: "2026-07-10T00:00:00Z", resolved_cases: 2 },
    { bucket_start: "2026-07-11T00:00:00Z", resolved_cases: 5 },
  ],
  recent: [
    {
      case_id: "case-resolved-1",
      cve: "CVE-2026-2001",
      title: "Исправленная уязвимость",
      asset_id: "asset-2",
      display_name: "server-02",
      ip_address: "10.0.0.2",
      severity: "critical",
      status: "resolved",
      resolution_confirmed_at: "2026-07-11T09:00:00Z",
    },
  ],
};

function responseFor(path, { total = 75, empty = false } = {}) {
  const url = new URL(path, "http://localhost");
  if (url.pathname === "/api/remediation/resolution-stats") {
    return RESOLUTION_STATS;
  }
  if (url.pathname === "/api/vulnerabilities/trends") {
    return empty ? { ...TRENDS, rows: [] } : TRENDS;
  }
  if (url.pathname === "/api/vulnerabilities/trending") {
    const context = url.searchParams.get("context") || "all";
    const rows =
      context === "all"
        ? TRENDING_VULNERABILITIES.rows
        : TRENDING_VULNERABILITIES.rows.filter((row) =>
            context === "docker"
              ? row.contexts.includes("docker")
              : row.contexts.includes("software_os"),
          );
    return empty
      ? { ...TRENDING_VULNERABILITIES, context, total: 0, rows: [] }
      : {
          ...TRENDING_VULNERABILITIES,
          context,
          total: rows.length,
          rows,
        };
  }
  if (url.pathname === "/api/vulnerabilities/summary") return SUMMARY;
  if (url.pathname === "/api/vulnerabilities/hosts") {
    return {
      rows: empty ? [] : [HOST],
      total: empty ? 0 : 1,
      limit: 50,
      offset: 0,
    };
  }
  if (url.pathname === "/api/vulnerabilities") {
    return {
      rows: empty ? [] : [VULNERABILITY],
      total: empty ? 0 : total,
      limit: 50,
      offset: Number(url.searchParams.get("offset") || 0),
    };
  }
  return {};
}

function renderDashboard(
  currentUser = {
    permissions: ["assets.read", "remediation.read", "remediation.manage"],
  },
  mode = "vulnerabilities",
) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  });
  const view = render(
    <QueryClientProvider client={queryClient}>
      <VulnerabilitiesDashboard
        mode={mode}
        currentUser={currentUser}
        showAlert={vi.fn()}
      />
    </QueryClientProvider>,
  );
  if (mode === "vulnerabilities")
    fireEvent.click(screen.getByRole("button", { name: "Применить фильтры" }));
  return view;
}

describe("vulnerability dashboard", () => {
  it("starts the dashboard request only for permitted sessions and consumes it once", async () => {
    const user = { permissions: ["assets.read"] };
    api.mockResolvedValueOnce({ user: { permissions: [] } });
    await startDashboardSession();
    expect(api).toHaveBeenCalledTimes(1);
    api.mockResolvedValueOnce({ user }).mockResolvedValueOnce(SUMMARY);
    await startDashboardSession();
    expect(api).toHaveBeenCalledTimes(3);
    await initialSummary({ ...user });
    expect(api).toHaveBeenCalledTimes(4);
    expect(await initialSummary(user)).toBe(SUMMARY);
    expect(api).toHaveBeenCalledTimes(4);
    await initialSummary(user);
    expect(api).toHaveBeenCalledTimes(5);
  });

  beforeEach(() => {
    window.history.replaceState({}, "", "/vulnerabilities");
    api.mockReset();
    api.mockImplementation((path) => Promise.resolve(responseFor(path)));
  });

  it("shows real primary counts while the complete dashboard is being prepared", async () => {
    let resolveDetails;
    const details = new Promise((resolve) => {
      resolveDetails = resolve;
    });
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname !== "/api/vulnerabilities/summary")
        return Promise.resolve(responseFor(path));
      if (!url.searchParams.has("initial")) return details;
      return Promise.resolve({
        details_pending: true,
        totals: {
          affected_hosts: 142,
          hosts_total: 201,
          high_risk_hosts: 45,
          findings: 512,
        },
        coverage: { complete: false },
        snapshot: { stale: true, generated_at: "2026-12-20T08:00:00Z" },
      });
    });
    renderDashboard(undefined, "dashboards");
    const hosts = await screen.findByText("Хосты с уязвимостями");
    expect(hosts.closest("article")).toHaveTextContent("142");
    expect(screen.getByText(/Сохранённые показатели на/)).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("Данные неполные");
    expect(screen.queryByText("Дополнительные показатели")).toBeNull();
    expect(api.mock.calls[0][0]).toBe(
      "/api/vulnerabilities/summary?initial=true",
    );
    resolveDetails(SUMMARY);
    await waitFor(() =>
      expect(
        screen.getByText("Хосты с уязвимостями").closest("article"),
      ).toHaveTextContent("143"),
    );
    expect(screen.queryByText(/Сохранённые показатели на/)).toBeNull();
    expect(screen.getByText("Дополнительные показатели")).toBeInTheDocument();
  });

  it("renders source-backed KPIs and opens the host drill-down", async () => {
    renderDashboard();

    const affectedHosts = await screen.findByText("Хосты с уязвимостями");
    expect(affectedHosts.closest("article")).toHaveTextContent("143");
    expect(screen.getByText("Карточки активов")).toBeInTheDocument();
    expect(screen.getByText("184 из 201 · 92%")).toBeInTheDocument();
    expect(screen.queryByText(/Как читать показатели/)).not.toBeInTheDocument();
    expect(
      screen.getByText(
        "Ошибка проверки границ памяти позволяет выполнить произвольный код.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Компонент: Linux kernel")).toBeInTheDocument();

    const selectors = await screen.findAllByRole("button", {
      name: "Показать хосты с уязвимостью Удалённое выполнение кода",
    });
    fireEvent.click(selectors[0]);

    const heading = await screen.findByRole("heading", {
      name: "Хосты с уязвимостью «Удалённое выполнение кода»",
    });
    await waitFor(() => expect(heading).toHaveFocus());
    expect(
      await screen.findByText("server-01.example.test"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", {
        name: "Открыть задачу на хосте server-01",
      }),
    ).toHaveTextContent("Открыть задачу");
    expect(
      api.mock.calls.some(([path]) => {
        const url = new URL(path, "http://localhost");
        return (
          url.pathname === "/api/vulnerabilities/hosts" &&
          url.searchParams.get("selector") === VULNERABILITY.selector
        );
      }),
    ).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Закрыть" }));
    await waitFor(() => expect(selectors[0]).toHaveFocus());
  });

  it("renders trending vulnerability details and opens its passport", async () => {
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerability-passports/trend-passport-1") {
        return Promise.resolve({
          passport: TRENDING_VULNERABILITIES.rows[0],
          raw: {
            name: TRENDING_VULNERABILITIES.rows[0].name,
            severity: "critical",
          },
          source: "db",
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard(undefined, "dashboards");
    fireEvent.click(
      screen.getByText("Трендовые уязвимости").closest("summary"),
    );

    // The disclosure names the section; no heading repeats it inside.
    const section = await screen.findByRole("region", {
      name: "Трендовые уязвимости",
    });
    expect(
      await within(section).findByText("CVE-2026-58644"),
    ).toBeInTheDocument();
    expect(
      within(section).getByText(/Ошибка десериализации позволяет/),
    ).toBeInTheDocument();
    expect(within(section).getAllByText("Microsoft").length).toBeGreaterThan(0);
    expect(
      within(section).getByText("Microsoft SharePoint Server"),
    ).toBeInTheDocument();
    expect(within(section).getByText("CVSS 9,8")).toBeInTheDocument();
    expect(within(section).getByText("16.07.2026")).toBeInTheDocument();
    expect(within(section).getByText("Docker")).toBeInTheDocument();
    expect(within(section).getByText("ПО / ОС")).toBeInTheDocument();
    expect(within(section).getByText("sharepoint-api")).toBeInTheDocument();
    expect(
      within(section).getByText("registry.example/sharepoint:latest"),
    ).toBeInTheDocument();
    expect(
      within(section).getByLabelText("Затронутых активов: 0"),
    ).toHaveTextContent("0");
    expect(
      within(section).getByLabelText("Затронутых активов: 2"),
    ).toHaveTextContent("2");
    expect(
      api.mock.calls.some(([path]) => {
        const url = new URL(path, "http://localhost");
        return (
          url.pathname === "/api/vulnerabilities/trending" &&
          url.searchParams.get("limit") === "20" &&
          url.searchParams.get("context") === "all"
        );
      }),
    ).toBe(true);

    fireEvent.click(within(section).getByRole("button", { name: "ПО и ОС" }));
    await waitFor(() => {
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities/trending" &&
            url.searchParams.get("context") === "host"
          );
        }),
      ).toBe(true);
    });
    expect(
      await within(section).findByText("CVE-2026-42980"),
    ).toBeInTheDocument();
    expect(
      within(section).queryByText("CVE-2026-58644"),
    ).not.toBeInTheDocument();

    fireEvent.click(within(section).getByRole("button", { name: "Все" }));
    expect(
      await within(section).findByText("CVE-2026-58644"),
    ).toBeInTheDocument();

    const trendingCallsBeforeRefresh = api.mock.calls.filter(([path]) => {
      const url = new URL(path, "http://localhost");
      return url.pathname === "/api/vulnerabilities/trending";
    }).length;
    const refreshButton = await screen.findByRole("button", {
      name: "Обновить",
    });
    await waitFor(() => expect(refreshButton).toBeEnabled());
    fireEvent.click(refreshButton);
    await waitFor(() => {
      const calls = api.mock.calls.filter(([path]) => {
        const url = new URL(path, "http://localhost");
        return url.pathname === "/api/vulnerabilities/trending";
      });
      expect(calls.length).toBeGreaterThan(trendingCallsBeforeRefresh);
    });

    fireEvent.click(
      within(section).getByRole("button", {
        name: "Открыть паспорт уязвимости CVE-2026-58644",
      }),
    );

    expect(await screen.findByRole("dialog")).toHaveTextContent(
      "trend-passport-1",
    );
    expect(api).toHaveBeenCalledWith(
      "/api/vulnerability-passports/trend-passport-1",
    );
  });

  it("retries and renders an empty state for trending vulnerabilities independently", async () => {
    let trendingFails = true;
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerabilities/trending") {
        if (trendingFails) {
          return Promise.reject(
            new Error("Трендовые паспорта временно недоступны"),
          );
        }
        return Promise.resolve({
          ...TRENDING_VULNERABILITIES,
          total: 0,
          rows: [],
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard(undefined, "dashboards");
    fireEvent.click(
      screen.getByText("Трендовые уязвимости").closest("summary"),
    );

    expect(
      await screen.findByText("Трендовые паспорта временно недоступны"),
    ).toBeInTheDocument();
    expect(screen.getByText("Хосты с уязвимостями")).toBeInTheDocument();

    trendingFails = false;
    fireEvent.click(
      screen.getByRole("button", {
        name: "Повторить загрузку трендовых уязвимостей",
      }),
    );
    expect(
      await screen.findByText(
        "Трендовые уязвимости в выбранной категории не найдены.",
      ),
    ).toBeInTheDocument();
  });

  it("opens a host finding and starts its remediation task", async () => {
    let currentHost = HOST;
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/remediation/cases/start") {
        currentHost = {
          ...HOST,
          remediation: {
            ...HOST.remediation,
            status: "in_progress",
            assignee: "operator",
          },
        };
        return Promise.resolve(currentHost.remediation);
      }
      if (url.pathname === "/api/vulnerabilities/hosts") {
        return Promise.resolve({
          rows: [currentHost],
          total: 1,
          limit: 50,
          offset: 0,
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard();

    const selectors = await screen.findAllByRole("button", {
      name: "Показать хосты с уязвимостью Удалённое выполнение кода",
    });
    fireEvent.click(selectors[0]);
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Открыть находку на хосте server-01",
      }),
    );

    const finding = await screen.findByRole("dialog");
    expect(
      within(finding).getByRole("heading", {
        name: "Удалённое выполнение кода",
      }),
    ).toBeInTheDocument();
    fireEvent.click(
      within(finding).getByRole("button", { name: "Взять в устранение" }),
    );

    await waitFor(() => {
      const call = api.mock.calls.find(
        ([path]) => path === "/api/remediation/cases/start",
      );
      expect(call).toBeDefined();
      expect(call[1].method).toBe("POST");
      expect(JSON.parse(call[1].body)).toEqual({
        asset_id: HOST.asset_id,
        vulnerability_selector: VULNERABILITY.selector,
        comment: "Задача запущена из вкладки «Уязвимости».",
        resume_exception: false,
      });
    });
    expect(await within(finding).findByText("В работе")).toBeInTheDocument();
  });

  it("opens resolution statistics and renders its KPIs", async () => {
    renderDashboard(undefined, "dashboards");

    fireEvent.click(
      await screen.findByRole("button", { name: "Статистика устранений" }),
    );

    expect(
      await screen.findByRole("heading", {
        name: "Подтверждённые устранения",
      }),
    ).toBeInTheDocument();
    const metrics = await screen.findByLabelText("Показатели устранения");
    expect(
      within(metrics).getByText("Подтверждений").closest("article"),
    ).toHaveTextContent("7");
    expect(
      within(metrics).getByText("Уязвимостей").closest("article"),
    ).toHaveTextContent("4");
    expect(
      within(metrics).getByText("Хостов").closest("article"),
    ).toHaveTextContent("5");
    expect(
      within(metrics).getByText("Остаются устранёнными").closest("article"),
    ).toHaveTextContent("6");
    expect(await screen.findByText("CVE-2026-2001")).toBeInTheDocument();
    expect(
      api.mock.calls.some(([path]) => {
        const url = new URL(path, "http://localhost");
        return (
          url.pathname === "/api/remediation/resolution-stats" &&
          url.searchParams.get("days") === "30" &&
          url.searchParams.get("recent_limit") === "20"
        );
      }),
    ).toBe(true);
  });

  it("creates an asset group from the selected vulnerability", async () => {
    api.mockImplementation((path, options) => {
      if (
        path === "/api/asset-groups/from-vulnerability" &&
        options?.method === "POST"
      ) {
        return Promise.resolve({
          group_id: "group-1",
          name: "Уязвимость: CVE-2026-1001",
          member_count: 1,
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard({ permissions: ["assets.read", "asset_groups.manage"] });
    const selectors = await screen.findAllByRole("button", {
      name: "Показать хосты с уязвимостью Удалённое выполнение кода",
    });
    fireEvent.click(selectors[0]);
    fireEvent.click(
      await screen.findByRole("button", { name: "Создать группу" }),
    );

    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        "/api/asset-groups/from-vulnerability",
        expect.objectContaining({
          method: "POST",
          body: expect.stringContaining(VULNERABILITY.selector),
        }),
      ),
    );
  });

  it("hides remediation data and actions without remediation permissions", async () => {
    renderDashboard({ permissions: ["assets.read"] });

    expect(
      screen.queryByRole("button", { name: "Статистика устранений" }),
    ).not.toBeInTheDocument();
    const selectors = await screen.findAllByRole("button", {
      name: "Показать хосты с уязвимостью Удалённое выполнение кода",
    });
    fireEvent.click(selectors[0]);

    expect(
      await screen.findByRole("button", {
        name: "Открыть находку на хосте server-01",
      }),
    ).toBeInTheDocument();
    expect(screen.queryByText("Открыта")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Взять в устранение/ }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: /Открыть задачу/ }),
    ).not.toBeInTheDocument();
  });

  it("opens a mapped vulnerability passport from the vulnerability table", async () => {
    const mapped = {
      ...VULNERABILITY,
      passports: [
        {
          internal_id: "passport-1",
          external_id: "CVE-2026-1001",
          name: "Mapped passport",
          severity: "critical",
          score: "9.8",
        },
      ],
    };
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerabilities") {
        return Promise.resolve({
          rows: [mapped],
          total: 1,
          limit: 50,
          offset: 0,
        });
      }
      if (url.pathname === "/api/vulnerability-passports/passport-1") {
        return Promise.resolve({
          passport: mapped.passports[0],
          raw: { name: "Mapped passport", severity: "critical" },
          source: "db",
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard();

    const hostButtons = await screen.findAllByRole("button", {
      name: `Показать хосты с уязвимостью ${VULNERABILITY.name}`,
    });
    fireEvent.click(hostButtons.at(-1));
    expect(
      await screen.findByRole("heading", {
        name: `Хосты с уязвимостью «${VULNERABILITY.name}»`,
      }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("server-01.example.test"),
    ).toBeInTheDocument();

    const passportButtons = await screen.findAllByRole("button", {
      name: `Открыть паспорт уязвимости ${VULNERABILITY.name}`,
    });
    fireEvent.click(passportButtons.at(-1));

    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toHaveTextContent("passport-1");
    expect(screen.getByRole("dialog")).toHaveTextContent("CVE-2026-1001");
    expect(api).toHaveBeenCalledWith("/api/vulnerability-passports/passport-1");
  });

  it("shows Docker findings separately with their container and image", async () => {
    const dockerVulnerability = {
      ...VULNERABILITY,
      selector: "id:vuln-1|source:docker",
      sources: ["docker"],
      docker_containers: ["payments-api"],
      docker_images: ["registry.example.test/payments/api:2.4.1"],
    };
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerabilities") {
        return Promise.resolve({
          rows: [dockerVulnerability],
          total: 1,
          limit: 50,
          offset: 0,
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard();

    const heading = await screen.findByRole("heading", {
      name: "Все уязвимости",
    });
    const section = heading.closest("section");
    expect(
      await within(section).findByText("Docker-контейнеры"),
    ).toBeInTheDocument();
    expect(
      await within(section).findByText("payments-api"),
    ).toBeInTheDocument();
    expect(
      within(section).getByText(
        "Образ: registry.example.test/payments/api:2.4.1",
      ),
    ).toBeInTheDocument();

    fireEvent.click(
      within(section).getByRole("button", {
        name: `Показать хосты с уязвимостью ${VULNERABILITY.name}`,
      }),
    );
    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities/hosts" &&
            url.searchParams.get("selector") === "id:vuln-1|source:docker"
          );
        }),
      ).toBe(true),
    );
  });

  it("moves the risk history window forward on manual refresh", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const first = new Date("2026-12-01T10:00:00Z");
      const later = new Date("2026-12-01T11:00:00Z");
      vi.setSystemTime(first);
      renderDashboard(undefined, "dashboards");
      const ranges = () =>
        api.mock.calls
          .map(([path]) => new URL(path, "http://localhost"))
          .filter((url) => url.pathname === "/api/vulnerabilities/trends")
          .map((url) => url.searchParams.get("to"));
      await waitFor(() => expect(ranges()).toContain(first.toISOString()));
      const refresh = await screen.findByRole("button", { name: "Обновить" });
      await waitFor(() => expect(refresh).toBeEnabled());
      vi.setSystemTime(later);
      fireEvent.click(refresh);
      await waitFor(() => expect(ranges()).toContain(later.toISOString()));
    } finally {
      vi.useRealTimers();
    }
  });

  it("renders historical risk deltas and switches the aggregation period", async () => {
    renderDashboard(undefined, "dashboards");
    fireEvent.click(screen.getByText("История риска").closest("summary"));

    const heading = await screen.findByRole("heading", {
      name: "Динамика риска",
    });
    const section = heading.closest("section");
    expect(await within(section).findByText("+5")).toBeInTheDocument();
    expect(
      within(section).getByText("Критичность последнего снимка"),
    ).toBeInTheDocument();

    fireEvent.click(within(section).getByRole("button", { name: "90 дней" }));
    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities/trends" &&
            url.searchParams.get("bucket") === "week"
          );
        }),
      ).toBe(true),
    );
  });

  it("shows explicit empty and retryable error states for risk history", async () => {
    let trendsFail = true;
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerabilities/trends") {
        if (trendsFail)
          return Promise.reject(new Error("История временно недоступна"));
        return Promise.resolve({ ...TRENDS, rows: [] });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard(undefined, "dashboards");
    fireEvent.click(screen.getByText("История риска").closest("summary"));

    expect(
      await screen.findByText("История временно недоступна"),
    ).toBeInTheDocument();
    trendsFail = false;
    fireEvent.click(
      screen.getByRole("button", { name: "Повторить загрузку истории" }),
    );
    expect(
      await screen.findByText(/История начнёт формироваться/),
    ).toBeInTheDocument();
  });

  it("applies global filters and keeps sorting and pagination server-side", async () => {
    renderDashboard();
    await screen.findAllByText("Удалённое выполнение кода");

    fireEvent.change(screen.getByRole("textbox", { name: "Уязвимость" }), {
      target: { value: "CVE-2026" },
    });
    fireEvent.change(screen.getByRole("textbox", { name: "Хост" }), {
      target: { value: "server" },
    });
    fireEvent.change(screen.getByRole("textbox", { name: "ОС" }), {
      target: { value: "Windows" },
    });
    fireEvent.change(screen.getByRole("textbox", { name: "Тип актива" }), {
      target: { value: "host" },
    });
    fireEvent.change(screen.getByRole("combobox", { name: "Критичность" }), {
      target: { value: "critical" },
    });
    fireEvent.change(screen.getByRole("combobox", { name: "Источник" }), {
      target: { value: "os" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Применить фильтры" }));

    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities/summary" &&
            url.searchParams.get("q") === "CVE-2026" &&
            url.searchParams.get("host_q") === "server" &&
            url.searchParams.get("os") === "Windows" &&
            url.searchParams.get("asset_type") === "host" &&
            url.searchParams.get("severity") === "critical" &&
            url.searchParams.get("source") === "os"
          );
        }),
      ).toBe(true),
    );

    fireEvent.click(
      screen.getByRole("button", {
        name: "Сортировать «Хостов» по возрастанию",
      }),
    );
    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities" &&
            url.searchParams.get("sort_by") === "affected_hosts" &&
            url.searchParams.get("sort_dir") === "asc"
          );
        }),
      ).toBe(true),
    );

    const nextPage = screen.getByRole("button", {
      name: "Уязвимости: следующая страница",
    });
    await waitFor(() => expect(nextPage).toBeEnabled());
    fireEvent.click(nextPage);
    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities" &&
            url.searchParams.get("offset") === "50"
          );
        }),
      ).toBe(true),
    );
  });

  it("renders fix columns and filters vulnerabilities by asset and fix state", async () => {
    renderDashboard();
    await screen.findAllByText("Удалённое выполнение кода");

    // the summary table exposes the two new columns
    const headers = screen.getAllByText("Как исправить");
    expect(headers.length).toBeGreaterThan(0);
    expect(screen.getAllByText("Исправление").length).toBeGreaterThan(0);
    expect(
      screen.getAllByText("Обновить OpenSSL до версии 3.0.14").length,
    ).toBeGreaterThan(0);

    // asset filter uses the local asset cards as suggestions
    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) =>
          path.startsWith("/api/asset-cards/local"),
        ),
      ).toBe(true),
    );
    fireEvent.click(screen.getByText("Ещё фильтры", { exact: true }));
    await waitFor(() =>
      expect(screen.queryByRole("combobox", { name: "Актив" })).toBeVisible(),
    );

    fireEvent.change(screen.getByRole("combobox", { name: "Актив" }), {
      target: { value: "asset-1" },
    });
    fireEvent.change(
      screen.getByRole("combobox", { name: "Наличие исправления" }),
      {
        target: { value: "yes" },
      },
    );
    fireEvent.change(
      screen.getByRole("textbox", { name: "Текст исправления" }),
      {
        target: { value: "обновить" },
      },
    );
    fireEvent.click(screen.getByRole("button", { name: "Применить фильтры" }));

    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities" &&
            url.searchParams.get("asset_id") === "asset-1" &&
            url.searchParams.get("has_fix") === "yes" &&
            url.searchParams.get("fix_q") === "обновить"
          );
        }),
      ).toBe(true),
    );
    await waitFor(() =>
      expect(
        api.mock.calls.some(([path]) => {
          const url = new URL(path, "http://localhost");
          return (
            url.pathname === "/api/vulnerabilities/summary" &&
            url.searchParams.get("asset_id") === "asset-1" &&
            url.searchParams.get("has_fix") === "yes"
          );
        }),
      ).toBe(true),
    );
  });

  it("shows an actionable summary error and an empty list state", async () => {
    let summaryFails = true;
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerabilities/summary" && summaryFails) {
        return Promise.reject(new Error("Сводка временно недоступна"));
      }
      return Promise.resolve(responseFor(path, { empty: true }));
    });
    renderDashboard();

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Сводка временно недоступна",
    );
    expect(
      await screen.findByText("Уязвимости с такими фильтрами не найдены."),
    ).toBeInTheDocument();

    summaryFails = false;
    fireEvent.click(
      screen.getByRole("button", { name: "Повторить загрузку сводки" }),
    );
    expect(await screen.findByText("Хосты с уязвимостями")).toBeInTheDocument();
  });

  it("renders an absent CVSS as unknown and localizes finding sources", async () => {
    const unrated = {
      ...VULNERABILITY,
      selector: "name:unsupported",
      vulnerability_id: null,
      cve: null,
      name: "Неподдерживаемая версия",
      severity: "unknown",
      max_cvss: null,
      sources: ["os", "software"],
    };
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerabilities") {
        return Promise.resolve({
          rows: [unrated],
          total: 1,
          limit: 50,
          offset: 0,
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard();

    const button = await screen.findByRole("button", {
      name: "Показать хосты с уязвимостью Неподдерживаемая версия",
    });
    const cells = within(button.closest("tr")).getAllByRole("cell");
    expect(cells[2]).toHaveTextContent("—");
    fireEvent.click(within(button.closest("tr")).getByText("Подробнее"));
    expect(screen.getByText("Операционная система")).toBeInTheDocument();
    expect(screen.getAllByText("Установленное ПО")[0]).toBeInTheDocument();
  });

  it("marks incomplete aggregates as a lower estimate", async () => {
    api.mockImplementation((path) => {
      const url = new URL(path, "http://localhost");
      if (url.pathname === "/api/vulnerabilities/summary") {
        return Promise.resolve({
          ...SUMMARY,
          coverage: {
            ...SUMMARY.coverage,
            complete: false,
            truncated_groups: 2,
          },
        });
      }
      return Promise.resolve(responseFor(path));
    });
    renderDashboard();

    expect(await screen.findByRole("note")).toHaveTextContent(
      "Данные неполные",
    );
    expect(screen.getByRole("note")).toHaveTextContent("значения занижены");
  });
});
