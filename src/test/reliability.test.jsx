import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SystemBanner } from "../app/layout.jsx";
import { api, normalizeApiError } from "../api/client.js";
import { ActionMenu, Button, ConfirmDialog } from "../shared/ui.jsx";
import { OperationsPage } from "../pages/OperationsPage.jsx";
import { AssetVulnerabilitiesTabPaged } from "../features/asset-cards/AssetVulnerabilitiesTab.jsx";
import { AssetWazuhMatches } from "../features/asset-cards/AssetWazuhMatches.jsx";
import {
  AssetCard,
  AssetCardsPanel,
  FreshnessBadge,
  buildAssetPropertyRows,
  formatAssetCell,
} from "../panels.jsx";
import { sortRows } from "../shared/table.jsx";

vi.mock("../api/client.js", async (importOriginal) => {
  const original = await importOriginal();
  return { ...original, api: vi.fn(() => Promise.resolve({ rows: [] })) };
});

describe("reliability UI", () => {
  beforeEach(() => {
    api.mockReset();
    api.mockResolvedValue({ rows: [] });
  });

  it.each(["circl", "wazuh-cti"])(
    "reports missing %s rules",
    async (source) => {
      api.mockResolvedValue({
        platform: ["debian", "bookworm"],
        rules_available: false,
        inventory_complete: true,
        packages: 20,
        evaluated_packages: 0,
        matches: [],
      });
      render(<AssetWazuhMatches assetId="asset-1" source={source} />);
      expect(await screen.findByText(/Индекс правил .* пуст/)).toBeVisible();
      expect(screen.getByText(/Недостаточно данных для оценки/)).toBeVisible();
      expect(screen.queryByText(/не найдено/i)).toBeNull();
    },
  );

  it("shows CIRCL coverage, exclusions and independent catalog dates", async () => {
    api.mockResolvedValue({
      platform: ["canonical", "noble"],
      inventory_complete: true,
      packages: 8,
      evaluated_packages: 1,
      matches: [],
      skip_reasons: { no_rule: 5, version_not_listed: 2 },
      checked_at: "2026-01-01T10:00:00Z",
      catalogs: [
        { source: "cvelistv5", updated_at: null },
        {
          source: "osv_ubuntu",
          updated_at: "2026-01-02T10:00:00Z",
          age_hours: 5,
        },
      ],
    });
    render(<AssetWazuhMatches assetId="example" source="circl" />);
    expect(await screen.findByText(/Оценено 12,5 %/)).toBeVisible();
    expect(screen.getByText(/Нет правила для этого выпуска — 5/)).toBeVisible();
    expect(screen.getByText(/статус неизвестен — 2/)).toBeVisible();
    fireEvent.click(screen.getByText("Свежесть справочников CIRCL"));
    expect(screen.getByText(/CVE List V5 — дата неизвестна/)).toBeVisible();
    expect(
      screen.getByText(/Ubuntu OSV .*5 ч назад .*обновлён после сверки/),
    ).toBeVisible();
  });

  it("distinguishes unresolved versions from a missing CIRCL index", async () => {
    api.mockResolvedValue({
      platform: ["canonical", "noble"],
      rules_available: true,
      inventory_complete: true,
      packages: 20,
      evaluated_packages: 0,
      unknown_assessments: 1,
      matches: [],
    });
    render(<AssetWazuhMatches assetId="asset-1" source="circl" />);
    expect(await screen.findByText(/Правила найдены/)).toBeVisible();
    expect(screen.queryByText(/Индекс правил .* пуст/)).toBeNull();
  });

  it("explains incomplete Windows coverage without counting OS builds as Linux packages", async () => {
    api.mockResolvedValue({
      platform: ["microsoft", "10.0.20348"],
      inventory_complete: false,
      evaluated_packages: 0,
      matches: [],
    });
    render(<AssetWazuhMatches assetId="win" source="circl" />);
    expect(
      await screen.findByText(/точная сборка и архитектура Windows/),
    ).toBeVisible();
    expect(screen.queryByText(/Инвентарь пакетов неполный/)).toBeNull();
  });

  it("counts package matches with no version constraints separately", async () => {
    api.mockResolvedValue({
      platform: ["redhat", "cpe:/o:redhat:enterprise_linux:7"],
      inventory_complete: true,
      packages: 3,
      evaluated_packages: 3,
      matches: [[[]], [[], [{ version: "1" }]], undefined].map((rules, i) => ({
        cve: "CVE-2099-1111",
        package: "example",
        version: String(i),
        rules,
      })),
    });
    render(<AssetWazuhMatches assetId="asset-1" />);
    const note = await screen.findByRole("note");
    expect(note).toHaveTextContent(/1 из 3/);
    expect(note).toHaveTextContent(/CentOS 7/);
  });

  it("expands and collapses Wazuh findings by package and version", async () => {
    const path =
      "/api/asset-cards/asset-1/vulnerabilities/wazuh-cti?additional_only=true";
    const cve = "CVE-2025-49796";
    const passportId = `wazuh-cti:${cve}`;
    const openPassport = vi.fn();
    api.mockImplementation(async (url) =>
      url === path
        ? {
            platform: ["debian", "bookworm"],
            inventory_complete: true,
            evaluated_packages: 2,
            packages: 2,
            pending: false,
            passports: {
              [passportId]: { name: "Уязвимость пакета", cvss_score: "9.1" },
            },
            matches: ["lib-a", "lib-b"].map((name) => ({
              cve,
              passport_id: passportId,
              package: name,
              version: "1.0",
            })),
          }
        : { header: {}, sources: [] },
    );
    render(
      <AssetVulnerabilitiesTabPaged
        assetId="asset-1"
        onOpenPassport={openPassport}
      />,
    );

    fireEvent.click(
      screen.getByRole("tab", { name: "Уязвимости, найденные Wazuh" }),
    );
    const firstPackage = await screen.findByRole("button", {
      name: /lib-a 1.0/,
    });
    const secondPackage = screen.getByRole("button", { name: /lib-b 1.0/ });
    expect(firstPackage).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("button", { name: cve })).toBeNull();
    fireEvent.click(firstPackage);
    expect(firstPackage).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(screen.getByRole("button", { name: cve }));
    expect(api).toHaveBeenCalledWith(path);
    expect(screen.getAllByRole("columnheader")).toHaveLength(3);
    expect(screen.getByRole("cell", { name: "9,1" })).toBeVisible();
    expect(screen.getByText("Уязвимость пакета")).toBeVisible();
    expect(openPassport).toHaveBeenCalledWith({ internal_id: passportId });
    fireEvent.click(secondPackage);
    expect(screen.getAllByRole("button", { name: cve })).toHaveLength(2);
    expect(screen.getByRole("status")).toHaveTextContent(
      "Дополнительных CVE: 1",
    );
    fireEvent.click(firstPackage);
    expect(firstPackage).toHaveAttribute("aria-expanded", "false");
    expect(screen.getAllByRole("button", { name: cve })).toHaveLength(1);
  });

  it("keeps a two-day-old asset card fresh with a fourteen-day window", () => {
    const twoDaysAgo = new Date(
      Date.now() - 2 * 24 * 60 * 60 * 1000,
    ).toISOString();
    render(
      <FreshnessBadge
        value={twoDaysAgo}
        freshForHours={14 * 24}
        staleAfterHours={14 * 24}
      />,
    );

    const badge = screen.getByText("свежие").closest(".freshness");
    expect(badge).toHaveClass("freshness--fresh");
    // The badge shows when the data was updated, not where it is stored.
    expect(badge).not.toHaveTextContent("PostgreSQL");
  });

  it("normalizes a network failure into an operator-facing error", () => {
    const error = normalizeApiError(new TypeError("fetch failed"), {
      path: "/api/system/status",
      requestId: "request-1",
    });
    expect(error.code).toBe("NETWORK_UNAVAILABLE");
    expect(error.retryable).toBe(true);
    expect(error.context.path).toBe("/api/system/status");
  });

  it("renders one persistent degraded-state banner", () => {
    render(
      <SystemBanner
        status={{
          state: "degraded",
          components: {
            database: {
              state: "down",
              message: "PostgreSQL недоступен.",
              trace_id: "trace-1",
            },
          },
        }}
        stale
        onRetry={vi.fn()}
        onNavigate={vi.fn()}
      />,
    );
    expect(screen.getByText("Часть системы недоступна")).toBeInTheDocument();
    expect(screen.getByText("PostgreSQL недоступен.")).toBeInTheDocument();
    expect(screen.getByText("trace: trace-1")).toBeInTheDocument();
  });

  it("requires the remote object id before destructive confirmation", () => {
    const confirm = vi.fn();
    render(
      <ConfirmDialog
        open
        title="Удалить задачу?"
        description="Изменение MP VM"
        requireText="task-42"
        onConfirm={confirm}
        onClose={vi.fn()}
      />,
    );
    const button = screen.getByRole("button", { name: "Подтвердить" });
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox"), {
      target: { value: "task-42" },
    });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    expect(confirm).toHaveBeenCalledOnce();
  });

  it("shows normalized operations and keeps subject sorting available", async () => {
    const operations = [
      {
        operation_id: "one",
        kind: "asset_card_build",
        status: "running",
        stage: "tree",
        progress_percent: 42,
        subject: { label: "host-1" },
        updated_at: "2026-07-04T10:00:00Z",
      },
      {
        operation_id: "two",
        kind: "passport_detail_sync",
        status: "failed",
        stage: "failed",
        progress_percent: 73,
        subject: { label: "Passports" },
        updated_at: "2026-07-04T10:01:00Z",
        can_retry: true,
      },
    ];
    const refreshOperations = vi.fn();
    render(
      <OperationsPage
        operations={operations}
        total={2}
        updatedAt="2026-07-04T10:02:00Z"
        stale={false}
        refreshOperations={refreshOperations}
        runBusy={(_key, fn) => fn()}
        busy={{}}
        showAlert={vi.fn()}
      />,
    );
    expect(screen.getByText("host-1")).toBeInTheDocument();
    expect(screen.getByText("Passports")).toBeInTheDocument();
    expect(
      screen.getByText(/требуют внимания/i).previousSibling,
    ).toHaveTextContent("1");
    fireEvent.click(
      screen.getByRole("button", {
        name: /Сортировать «Объект» по возрастанию/,
      }),
    );
    await waitFor(() =>
      expect(refreshOperations).toHaveBeenLastCalledWith(
        expect.objectContaining({ sort_by: "subject", sort_dir: "asc" }),
      ),
    );
  });

  it("closes action menus on Escape and outside pointer events", async () => {
    render(
      <>
        <ActionMenu>
          <button>Выбор</button>
        </ActionMenu>
        <button>Снаружи</button>
      </>,
    );
    const toggle = screen.getByText("Ещё");
    fireEvent.click(toggle);
    const item = screen.getByText("Выбор");
    item.focus();
    fireEvent.keyDown(item, { key: "Escape" });
    expect(toggle).toHaveFocus();
    expect(toggle.closest("details").open).toBe(false);
    fireEvent.click(toggle);
    await waitFor(() => expect(toggle.closest("details").open).toBe(true));
    fireEvent.pointerDown(screen.getByText("Снаружи"));
    expect(toggle.closest("details").open).toBe(false);
  });

  it("restores focus to an action menu after choosing an item", async () => {
    render(
      <ActionMenu>
        <Button>Повторить</Button>
      </ActionMenu>,
    );
    const summary = screen.getByText("Ещё");
    fireEvent.click(summary);
    const action = screen.getByRole("button", { name: "Повторить" });
    action.focus();
    fireEvent.click(action);
    expect(summary).toHaveFocus();
    await waitFor(() =>
      expect(summary.closest("details")).not.toHaveAttribute("open"),
    );
  });

  it("blocks busy buttons and deduplicates promise-backed clicks", async () => {
    let resolveAction;
    const action = new Promise((resolve) => {
      resolveAction = resolve;
    });
    const onClick = vi.fn(() => action);
    const { rerender } = render(<Button onClick={onClick}>Run</Button>);
    const button = screen.getByRole("button", { name: "Run" });

    expect(button).toHaveAttribute("type", "button");
    fireEvent.click(button);
    fireEvent.click(button);
    expect(onClick).toHaveBeenCalledOnce();

    resolveAction();
    await action;
    await waitFor(() => fireEvent.click(button));
    expect(onClick).toHaveBeenCalledTimes(2);

    rerender(
      <Button busy onClick={onClick}>
        Run
      </Button>,
    );
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute("aria-busy", "true");
    fireEvent.click(button);
    expect(onClick).toHaveBeenCalledTimes(2);
  });

  it.each(["failed", "missing", "empty"])(
    "prevents bulk rescan with %s scope data",
    async (reason) => {
      api.mockImplementation(async (path) => {
        if (path === "/api/asset-cards/refresh-scan/templates")
          return { rows: [{ mp_task_id: "tpl", name: "Test template" }] };
        if (path === "/api/asset-cards/local?limit=1") {
          if (reason === "failed") throw new Error("offline");
          return reason === "missing" ? { rows: [] } : { rows: [], total: 0 };
        }
        return { job: null, rows: [], total: 0 };
      });
      render(
        <AssetCardsPanel
          defaults={{}}
          busy={{}}
          runBusy={(_, action) => action()}
          currentUser={{
            permissions: ["asset_cards.read", "asset_cards.build"],
          }}
          showAlert={vi.fn()}
        />,
      );
      const request = await screen.findByRole("button", {
        name: "Пересканировать все сохранённые активы…",
      });
      await waitFor(() => expect(request).toBeEnabled());
      fireEvent.click(request);
      await screen.findByText(
        reason === "empty"
          ? /Все сохранённые активы · 0/
          : /Не удалось определить количество/,
      );
      const confirm = screen.getByRole("button", {
        name: "Начать пересканирование",
      });
      expect(confirm).toBeDisabled();
      fireEvent.click(confirm);
      expect(api.mock.calls.some(([, opts]) => opts?.method === "POST")).toBe(
        false,
      );
    },
  );

  it("queues refreshes for every saved asset card from the dedicated button", async () => {
    api.mockImplementation((path) => {
      if (path === "/api/asset-cards/local?limit=1") {
        return Promise.resolve({ rows: [{ asset_id: "one" }], total: 42 });
      }
      if (path === "/api/asset-cards/build-jobs/active") {
        return Promise.resolve({ job: null });
      }
      if (path === "/api/asset-cards/refresh-scan/templates") {
        return Promise.resolve({
          rows: [{ mp_task_id: "template-task-1", name: "Production" }],
          recommended_task_id: "template-task-1",
        });
      }
      if (path === "/api/asset-cards/refresh-scan/bulk") {
        return Promise.resolve({
          operation_id: "bulk-operation-1",
          operation: {
            operation_id: "bulk-operation-1",
            kind: "asset_card_bulk_refresh",
            status: "queued",
            progress_percent: 0,
          },
        });
      }
      return Promise.resolve({ rows: [], total: 0 });
    });
    render(
      <AssetCardsPanel
        defaults={{}}
        busy={{}}
        runBusy={(_key, action) => action()}
        currentUser={{
          permissions: [
            "asset_cards.read",
            "asset_cards.build",
            "asset_cards.manage",
          ],
        }}
        showAlert={vi.fn()}
      />,
    );

    const refreshAll = await screen.findByRole("button", {
      name: "Пересканировать все сохранённые активы…",
    });
    await waitFor(() => expect(refreshAll).toBeEnabled());
    fireEvent.change(screen.getByLabelText("Параллельных обновлений"), {
      target: { value: "2" },
    });
    fireEvent.click(refreshAll);
    const dialog = await screen.findByRole("dialog", {
      name: /Пересканировать все/,
    });
    await waitFor(() => expect(dialog).toHaveTextContent("42"));
    expect(dialog).toHaveTextContent("Production");
    expect(
      api.mock.calls.some(([path]) => path.endsWith("/refresh-scan/bulk")),
    ).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Отмена" }));
    expect(
      api.mock.calls.some(([path]) => path.endsWith("/refresh-scan/bulk")),
    ).toBe(false);
    fireEvent.click(refreshAll);
    const confirm = await screen.findByRole("button", {
      name: "Начать пересканирование",
    });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    fireEvent.click(confirm);

    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        "/api/asset-cards/refresh-scan/bulk",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({
            selection: "all",
            template_task_id: "template-task-1",
            parallelism: 2,
          }),
        }),
      ),
    );
    expect(
      api.mock.calls.filter(([path]) => path.endsWith("/refresh-scan/bulk")),
    ).toHaveLength(1);
  });

  it("sorts typed values stably and always leaves empty cells last", () => {
    const rows = [
      { id: "empty", value: null },
      { id: "ten", value: 10 },
      { id: "two", value: 2 },
    ];
    expect(
      sortRows(rows, { key: "value", direction: "asc" }).map((row) => row.id),
    ).toEqual(["two", "ten", "empty"]);
    expect(
      sortRows(rows, { key: "value", direction: "desc" }).map((row) => row.id),
    ).toEqual(["ten", "two", "empty"]);
  });

  it("removes raw containers while preserving nested asset-card leaves", () => {
    const rows = buildAssetPropertyRows({
      name: "firewall",
      title: "Firewall",
      path: "asset.firewall",
      value: {
        rawDetail: { debug: true },
        rules: [{ port: 443, action: "allow", objectId: "hidden" }],
      },
    });
    expect(rows.map((row) => row.path)).toEqual([
      "asset.firewall.rules[0].port",
      "asset.firewall.rules[0].action",
    ]);
    expect(rows.map((row) => row.value)).toEqual([443, "allow"]);
    expect(formatAssetCell({ arbitrary: "container" })).toBe("—");
  });

  it("opens asset cards through paged endpoints instead of the full legacy card", async () => {
    api.mockImplementation((path) => {
      if (path.includes("/configuration/tree")) {
        return Promise.resolve({
          rows: [
            {
              path: "asset",
              label: "Host",
              kind: "root",
              has_children: true,
              depth: 0,
            },
            {
              path: "asset.software",
              parent_path: "asset",
              label: "Software",
              kind: "collection",
              has_children: false,
              depth: 1,
            },
          ],
          total: 2,
          limit: 200,
          offset: 0,
          has_more: false,
        });
      }
      if (path.includes("/configuration/detail")) {
        return Promise.resolve({
          columns: [{ key: "value", title: "Value" }],
          rows: [{ key: "row-1", value: "nginx" }],
          total: 1,
          limit: 200,
          offset: 0,
          has_more: false,
        });
      }
      if (path.includes("/vulnerabilities/groups")) {
        return Promise.resolve({
          vulnerabilities: {
            header: { os_soft_vulnerabilities_count: 1 },
            sources: [
              {
                source: "os",
                title: "OS vulnerabilities",
                groups: [
                  {
                    source: "os",
                    collection_id: "group-1",
                    name: "OS group",
                    vulnerabilities_count: 1,
                  },
                ],
              },
              {
                source: "docker",
                title: "Docker images",
                status: "imageset",
                groups: [
                  {
                    source: "docker",
                    collection_id: "container-1",
                    name: "registry.local/team/api:1.0",
                    container_name: "agent-server.EDR-Application.EDR",
                    container_id: "container-id-1",
                    docker_engine: "Docker Engine 28.5.2",
                    image_id: "sha256:image-id",
                    digest: "sha256:container-digest",
                    vulnerabilities_count: 1,
                  },
                  {
                    source: "docker",
                    collection_id: "legacy-image-1",
                    name: "registry.local/team/legacy:1.0",
                    image_os_name: "Ubuntu",
                    image_os_version: "22.04",
                    digest: "sha256:abc",
                    vulnerabilities_count: 0,
                  },
                ],
              },
            ],
          },
        });
      }
      if (path.includes("/vulnerabilities/findings")) {
        if (path.includes("source=docker")) {
          return Promise.resolve({
            rows: [
              {
                vulnerability_instance_id: "docker-finding-1",
                name: "Docker finding",
                cve_name: "CVE-DOCKER-1",
                package_name: "openssl",
                package_version: "3.0",
                fixed_version: "3.0.1",
                status: "new",
                how_to_fix: "Обновить пакет openssl в контейнерном образе.",
                passports: [],
              },
            ],
            total: 1,
            limit: 100,
            offset: 0,
            has_more: false,
          });
        }
        return Promise.resolve({
          rows: [
            {
              vulnerability_instance_id: "finding-1",
              name: "Finding",
              cve_name: "CVE-1",
              passport_ids: ["generic-passport", "os-passport"],
              passports: [
                {
                  internal_id: "generic-passport",
                  name: "Generic passport",
                  match_method: "cve_generic",
                },
                {
                  internal_id: "os-passport",
                  name: "OS passport",
                  match_method: "cve_os",
                },
              ],
            },
          ],
          total: 1,
          limit: 100,
          offset: 0,
          has_more: false,
        });
      }
      return Promise.resolve({});
    });

    const onOpenPassport = vi.fn();
    render(
      <AssetCard
        card={{
          asset_id: "asset-1",
          display_name: "Host",
          loaded_sections: ["summary"],
          stats: {},
        }}
        loading={false}
        onOpenPassport={onOpenPassport}
      />,
    );
    const tabButtons = document.querySelectorAll(".asset-tabs button");

    fireEvent.click(tabButtons[2]);
    expect(screen.getByRole("tabpanel")).toHaveClass("asset-tabpanel");
    expect(
      screen.getByRole("tabpanel").querySelector(".asset-config-layout"),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        expect.stringContaining("/api/asset-cards/asset-1/configuration/tree?"),
      ),
    );
    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        expect.stringContaining(
          "/api/asset-cards/asset-1/configuration/detail?",
        ),
      ),
    );
    fireEvent.click(await screen.findByText("Software"));
    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        expect.stringContaining("path=asset.software"),
      ),
    );

    fireEvent.click(tabButtons[1]);
    expect(screen.getByRole("tabpanel")).toHaveClass("asset-tabpanel");
    expect(
      screen.getByRole("tabpanel").querySelector(".asset-vulnerability-pane"),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        expect.stringContaining(
          "/api/asset-cards/asset-1/vulnerabilities/groups",
        ),
      ),
    );
    fireEvent.click((await screen.findByText(/OS group/)).closest("button"));
    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        expect.stringContaining(
          "/api/asset-cards/asset-1/vulnerabilities/findings?",
        ),
      ),
    );
    expect(screen.queryByText("Паспорта: 2")).not.toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "CVE-1" }));
    expect(onOpenPassport).toHaveBeenCalledWith(
      expect.objectContaining({ internal_id: "os-passport" }),
    );

    fireEvent.click(screen.getByRole("tab", { name: "Docker-контейнеры · 1" }));
    expect(
      screen.getByText("Уязвимости Docker-контейнеров"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Docker Engine 28.5.2 · Container ID: container-id-1 · Image ID: sha256:image-id · Digest: sha256:container-digest",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Ubuntu 22.04 · sha256:abc")).toBeInTheDocument();
    fireEvent.click(
      (await screen.findByText(/agent-server\.EDR-Application\.EDR/)).closest(
        "button",
      ),
    );
    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        expect.stringContaining("source=docker"),
      ),
    );
    expect(
      await screen.findByText(
        (_content, node) =>
          node?.classList?.contains("asset-docker-package") &&
          node.textContent.includes("openssl 3.0 → 3.0.1"),
      ),
    ).toBeInTheDocument();
    expect(await screen.findByText("Статус: new")).toBeInTheDocument();
    expect(screen.getByText("Как исправить")).toBeInTheDocument();
    expect(
      screen.getByText("Обновить пакет openssl в контейнерном образе."),
    ).toBeInTheDocument();

    const paths = api.mock.calls.map(([path]) => path);
    expect(
      paths.some((path) => /^\/api\/asset-cards\/asset-1(?:\?|$)/.test(path)),
    ).toBe(false);
  });
});
