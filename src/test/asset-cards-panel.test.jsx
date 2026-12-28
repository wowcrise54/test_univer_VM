import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client.js";
import { AssetCardsPanel } from "../panels.jsx";

vi.mock("../api/client.js", () => ({
  api: vi.fn(),
  createIdempotencyKey: vi.fn(() => "batch-test-key"),
}));

function job(assetId, status = "queued", progressPercent = 0) {
  return {
    job_id: `job-${assetId}`,
    asset_id: assetId,
    status,
    stage: status === "completed" ? "completed" : "tree_and_vulnerabilities",
    progress_percent: progressPercent,
    completed_requests: progressPercent,
    discovered_requests: 100,
    node_count: 1,
    collection_count: 1,
    finding_count: 0,
    warning_count: 0,
  };
}

function renderPanel() {
  return render(
    <AssetCardsPanel
      defaults={{}}
      busy={{}}
      runBusy={(_key, action) => action()}
      currentUser={{ permissions: ["asset_cards.read", "asset_cards.build"] }}
      showAlert={vi.fn()}
    />,
  );
}

describe("AssetCardsPanel batch builds", () => {
  beforeEach(() => {
    api.mockReset();
    api.mockImplementation((path) => {
      if (path === "/api/asset-cards/build-jobs/active")
        return Promise.resolve({ job: null });
      if (path === "/api/asset-cards/refresh-scan/templates") {
        return Promise.resolve({ rows: [], recommended_task_id: null });
      }
      return Promise.resolve({ rows: [], total: 0 });
    });
  });

  it("requires confirmation for the selected asset before requesting a rescan", async () => {
    api.mockImplementation(async (path) => {
      if (path.startsWith("/api/asset-cards/local?"))
        return {
          rows: [
            {
              asset_id: "one",
              display_name: "demo-host",
              ip_address: "192.0.2.1",
            },
          ],
          total: 1,
        };
      if (path.endsWith("/one/refresh-scan"))
        return {
          status: "started",
          postprocess_run_id: "run",
          postprocess: { status: "completed" },
        };
      return { job: null, rows: [] };
    });
    renderPanel();
    const open = await screen.findByRole("button", {
      name: "Пересканировать актив…",
    });
    fireEvent.click(open);
    expect(screen.getByRole("dialog")).toHaveTextContent("demo-host");
    expect(screen.getByRole("dialog")).toHaveTextContent("192.0.2.1");
    fireEvent.click(screen.getByRole("button", { name: "Отмена" }));
    const writes = () =>
      api.mock.calls.filter(([, opts]) => opts?.method === "POST");
    expect(writes()).toHaveLength(0);
    fireEvent.click(open);
    fireEvent.click(
      screen.getByRole("button", { name: "Начать пересканирование" }),
    );
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0]).toEqual([
      "/api/asset-cards/one/refresh-scan",
      expect.objectContaining({
        headers: { "X-Idempotency-Key": "batch-test-key" },
      }),
    ]);
  });

  it("distinguishes loading, failed, empty and filtered asset lists and retries", async () => {
    let reject;
    const pending = new Promise((_, fail) => {
      reject = fail;
    });
    let reads = 0;
    api.mockImplementation(async (path) => {
      if (!path.startsWith("/api/asset-cards/local?"))
        return { rows: [], job: null };
      reads++;
      if (reads === 1) return pending;
      if (reads === 2 || path.includes("q=missing"))
        return { rows: [], total: 0 };
      return {
        rows: [{ asset_id: "one", display_name: "вернувшийся актив" }],
        total: 1,
      };
    });
    renderPanel();
    expect(await screen.findByText("Загружаем карточки…")).toBeVisible();
    reject(new Error("Недоступен список"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Недоступен список",
    );
    fireEvent.click(screen.getByRole("button", { name: "Повторить" }));
    expect(
      await screen.findByText("Сохранённых карточек пока нет."),
    ).toBeVisible();
    const filter = screen.getByLabelText("Поиск по карточкам");
    fireEvent.change(filter, { target: { value: "missing" } });
    fireEvent.keyDown(filter, { key: "Enter" });
    fireEvent.click(
      await screen.findByRole("button", { name: "Сбросить поиск" }),
    );
    expect(await screen.findByText("вернувшийся актив")).toBeVisible();
    expect(filter).toHaveValue("");
    expect(api.mock.calls.at(-1)[0]).not.toContain("q=missing");
  });

  it("aborts pending deep-link lookups when the panel is closed", async () => {
    const before = window.location.href;
    try {
      window.history.replaceState({}, "", "?asset=late");
      const { unmount } = renderPanel();
      const call = api.mock.calls.find(([path]) =>
        path.endsWith("/late/summary"),
      );
      expect(call).toBeDefined();
      unmount();
      expect(call[1]?.signal?.aborted).toBe(true);
    } finally {
      window.history.replaceState({}, "", before);
    }
  });

  it("submits up to two deduplicated asset IDs as one batch", async () => {
    const jobs = [job("asset-1"), job("asset-2")];
    api.mockImplementation((path) => {
      if (path === "/api/asset-cards/build-jobs/active")
        return Promise.resolve({ job: null });
      if (path === "/api/asset-cards/refresh-scan/templates")
        return Promise.resolve({ rows: [] });
      if (path === "/api/asset-cards/build-jobs/batch")
        return Promise.resolve({ jobs });
      return Promise.resolve({ rows: [], total: 0 });
    });
    renderPanel();
    fireEvent.click(screen.getByText("Пакетная сборка").closest("summary"));

    fireEvent.change(
      await screen.findByLabelText("ID активов для пакетной сборки"),
      {
        target: { value: "asset-1\nasset-2, asset-1" },
      },
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Собрать выбранные карточки" }),
    );

    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        "/api/asset-cards/build-jobs/batch",
        expect.objectContaining({
          method: "POST",
          headers: { "X-Idempotency-Key": "batch-test-key" },
          body: JSON.stringify({
            asset_ids: ["asset-1", "asset-2"],
            timeline_timestamp: null,
            limit_per_collection: 5000,
            max_items_per_collection: 5000,
            max_depth: 64,
            docker_vulnerability_pdql: "",
          }),
        }),
      ),
    );
  });

  it("includes the visible common build options in a batch request", async () => {
    api.mockImplementation((path) => {
      if (path === "/api/asset-cards/build-jobs/active")
        return Promise.resolve({ job: null });
      if (path === "/api/asset-cards/refresh-scan/templates")
        return Promise.resolve({ rows: [] });
      if (path === "/api/asset-cards/build-jobs/batch")
        return Promise.resolve({ jobs: [job("asset-1")] });
      return Promise.resolve({ rows: [], total: 0 });
    });
    renderPanel();
    fireEvent.click(screen.getByText("Пакетная сборка").closest("summary"));
    fireEvent.click(screen.getByText("Параметры сборки").closest("summary"));

    fireEvent.change(
      await screen.findByLabelText("ID активов для пакетной сборки"),
      {
        target: { value: "asset-1" },
      },
    );
    fireEvent.change(screen.getByLabelText("Момент времени (Unix)"), {
      target: { value: "1712345678" },
    });
    fireEvent.change(screen.getByLabelText("Лимит запроса коллекции"), {
      target: { value: "123" },
    });
    fireEvent.change(screen.getByLabelText("Максимум элементов коллекции"), {
      target: { value: "456" },
    });
    fireEvent.change(screen.getByLabelText("Глубина обхода"), {
      target: { value: "4" },
    });
    fireEvent.change(
      screen.getByLabelText("PDQL уязвимостей Docker-контейнеров"),
      {
        target: { value: "from Docker | group(@Host)" },
      },
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Собрать выбранные карточки" }),
    );

    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        "/api/asset-cards/build-jobs/batch",
        expect.objectContaining({
          body: JSON.stringify({
            asset_ids: ["asset-1"],
            timeline_timestamp: 1712345678,
            limit_per_collection: 123,
            max_items_per_collection: 456,
            max_depth: 4,
            docker_vulnerability_pdql: "from Docker | group(@Host)",
          }),
        }),
      ),
    );
  });

  it("renders independent progress for every returned card job", async () => {
    const jobs = [job("asset-1", "running", 25), job("asset-2", "running", 70)];
    api.mockImplementation((path) => {
      if (path === "/api/asset-cards/build-jobs/active")
        return Promise.resolve({ job: null });
      if (path === "/api/asset-cards/refresh-scan/templates")
        return Promise.resolve({ rows: [] });
      if (path === "/api/asset-cards/build-jobs/batch")
        return Promise.resolve({ jobs });
      if (path === "/api/asset-cards/build-jobs/job-asset-1")
        return Promise.resolve(jobs[0]);
      if (path === "/api/asset-cards/build-jobs/job-asset-2")
        return Promise.resolve(jobs[1]);
      return Promise.resolve({ rows: [], total: 0 });
    });
    renderPanel();
    fireEvent.click(screen.getByText("Пакетная сборка").closest("summary"));

    fireEvent.change(
      await screen.findByLabelText("ID активов для пакетной сборки"),
      {
        target: { value: "asset-1\nasset-2" },
      },
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Собрать выбранные карточки" }),
    );

    expect(
      await screen.findByRole("progressbar", {
        name: "Прогресс сборки карточки asset-1",
      }),
    ).toHaveAttribute("aria-valuenow", "25");
    expect(
      screen.getByRole("progressbar", {
        name: "Прогресс сборки карточки asset-2",
      }),
    ).toHaveAttribute("aria-valuenow", "70");
  });

  it("summarizes completed, failed, and active batch jobs", async () => {
    const jobs = [
      job("asset-1", "completed", 100),
      job("asset-2", "failed", 40),
      job("asset-3", "running", 25),
    ];
    api.mockImplementation((path) => {
      if (path === "/api/asset-cards/build-jobs/active")
        return Promise.resolve({ job: null });
      if (path === "/api/asset-cards/refresh-scan/templates")
        return Promise.resolve({ rows: [] });
      if (path === "/api/asset-cards/build-jobs/batch")
        return Promise.resolve({ jobs });
      if (path === "/api/asset-cards/build-jobs/job-asset-3")
        return Promise.resolve(jobs[2]);
      return Promise.resolve({ rows: [], total: 0 });
    });
    renderPanel();
    fireEvent.click(screen.getByText("Пакетная сборка").closest("summary"));

    fireEvent.change(
      await screen.findByLabelText("ID активов для пакетной сборки"),
      {
        target: { value: "asset-1\nasset-2" },
      },
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Собрать выбранные карточки" }),
    );

    expect(
      await screen.findByText("Готово: 1 · Ошибки: 1 · В работе: 1"),
    ).toBeInTheDocument();
    expect(screen.getByText("ошибка")).toBeInTheDocument();
  });

  it("hides asset query and build controls without build permission", async () => {
    render(
      <AssetCardsPanel
        defaults={{}}
        busy={{}}
        runBusy={(_key, action) => action()}
        currentUser={{
          permissions: [
            "asset_cards.read",
            "assets.read",
            "imports_exports.read",
            "passports.read",
            "saved_views.manage",
            "saved_views.read",
            "system.read",
          ],
        }}
        showAlert={vi.fn()}
      />,
    );

    expect(screen.queryByText("PDQL-запрос активов")).not.toBeInTheDocument();
    expect(screen.queryByText("Параметры поиска")).not.toBeInTheDocument();
    expect(screen.queryByText("Параметры сборки")).not.toBeInTheDocument();
    expect(screen.queryByText("Пакетная сборка")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Найти активы" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Собрать карточку" }),
    ).not.toBeInTheDocument();
    expect(
      await screen.findByRole("button", { name: "Показать сохранённые" }),
    ).toBeInTheDocument();
  });
});
