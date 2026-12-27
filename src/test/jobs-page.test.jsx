import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { api } from "../api/client.js";
import { JobsPage } from "../features/jobs/JobsPage.jsx";

vi.mock("../api/client.js", () => ({ api: vi.fn() }));
const data = {
  nodes: { workers: 0, schedulers: 1, message: "Нет обработчиков" },
  counts: { failed: 1 },
  rows: [
    {
      id: 8,
      state: "failed",
      kind: "assessment",
      version: "v1",
      attempts: 5,
      progress: 10,
    },
  ],
};

it("connects a waiting reconciliation to its batches and names the projection jobs", async () => {
  api.mockResolvedValue({
    ...data,
    rows: [
      {
        ...data.rows[0],
        kind: "remediation",
        state: "queued",
        phase: "waiting_for_batches",
        progress: 50,
      },
      { ...data.rows[0], kind: "remediation_batch", id: 9, parent_id: 8 },
      { ...data.rows[0], kind: "operations_projection", id: 10 },
      { ...data.rows[0], kind: "operations_repair", id: 11 },
    ],
  });
  render(<JobsPage currentUser={{ permissions: ["security.jobs.read"] }} />);
  expect(await screen.findByText("Ожидает завершения пакетов")).toBeTruthy();
  expect(screen.getByText("Сверка №8")).toBeTruthy();
  expect(screen.getByText(/Пакет сверки/)).toBeTruthy();
  expect(screen.getByText(/Публикация операций/)).toBeTruthy();
  expect(screen.getByText(/Сверка реестра операций/)).toBeTruthy();
});

it("shows unknown removals for review without a repeat action", async () => {
  api.mockResolvedValue({
    ...data,
    removals: [
      {
        request_key: "scan:review:1",
        asset_ids: ["review-host"],
        state: "unknown",
        created_at: "2026-12-24T11:00:00Z",
        checks: 0,
        manual_review: true,
      },
    ],
  });
  render(
    <JobsPage
      currentUser={{ permissions: ["security.jobs.read", "assets.read"] }}
    />,
  );
  fireEvent.click(await screen.findByText("Сверка удалений в MP VM"));
  expect(screen.getByText("review-host")).toBeTruthy();
  expect(screen.getByText("Требуется ручная сверка")).toBeTruthy();
  expect(screen.queryByText("Повторить")).toBeNull();
});

it("filters jobs without granting control to readers", async () => {
  api.mockResolvedValue(data);
  render(<JobsPage currentUser={{ permissions: ["security.jobs.read"] }} />);
  expect(await screen.findByText("Нет обработчиков")).toBeTruthy();
  expect(screen.queryByText("Повторить")).toBeNull();
  fireEvent.click(screen.getByText("С ошибкой 1"));
  expect(await screen.findByText(/Оценка актива/)).toBeTruthy();
  expect(api).toHaveBeenLastCalledWith("/api/system/jobs?state=failed", {
    signal: expect.any(AbortSignal),
  });
});

it.each([
  ["failed", "Повторить", "Вернуть в очередь", "retry"],
  ["running", "Отменить", "Отменить задание", "cancel"],
])(
  "confirms %s with the displayed version",
  async (state, label, confirm, action) => {
    api.mockResolvedValue({ ...data, rows: [{ ...data.rows[0], state }] });
    render(
      <JobsPage currentUser={{ permissions: ["security.jobs.manage"] }} />,
    );
    fireEvent.click(await screen.findByText(label));
    api.mockRejectedValueOnce(new Error("Задание изменилось"));
    fireEvent.click(within(screen.getByRole("dialog")).getByText(confirm));
    expect(await screen.findByText("Задание изменилось")).toBeTruthy();
    expect(api).toHaveBeenCalledWith("/api/system/jobs/8/" + action, {
      method: "POST",
      body: JSON.stringify({ expected_version: "v1" }),
    });
  },
);

it("shows only permitted sources and keeps execution monitoring read-only", async () => {
  api.mockResolvedValue({
    ...data,
    executors: {
      "remote-worker": { state: "delayed", seen_at: "2026-01-01T00:00:00Z" },
    },
  });
  render(
    <JobsPage
      currentUser={{
        permissions: ["security.jobs.manage", "automations.read"],
      }}
    />,
  );
  expect(await screen.findByText("remote-worker")).toBeTruthy();
  expect(screen.getByText(/Задержка/)).toBeTruthy();
  expect(screen.queryByText("Операции")).toBeNull();
  api.mockResolvedValue({
    ...data,
    rows: [
      {
        id: "run1",
        kind: "Сверка",
        dry_run: true,
        status: "failed",
        current_step: 2,
        updated_at: "2026-01-01T00:00:00Z",
      },
    ],
  });
  fireEvent.click(screen.getByText("Автоматизации"));
  expect(await screen.findByText(/Сверка · Пробный запуск/)).toBeTruthy();
  expect(screen.queryByText("Повторить")).toBeNull();
  expect(screen.getByText("3")).toBeTruthy();
  fireEvent.click(screen.getByText("Ошибка 1"));
  expect(await screen.findByText("run1")).toBeTruthy();
  expect(api).toHaveBeenLastCalledWith(
    "/api/system/jobs?source=automations&status=failed",
    { signal: expect.any(AbortSignal) },
  );
});

it("keeps a restricted alert out of the list and avoids loading it", () => {
  api.mockClear();
  render(
    <JobsPage
      currentUser={{ permissions: ["security.jobs.read"] }}
      search="?alert=automations"
    />,
  );
  expect(screen.getByRole("alert")).toHaveTextContent("Источник недоступен");
  expect(api).not.toHaveBeenCalled();
});

it("opens the exact alert scope and keeps it through pagination", async () => {
  api.mockResolvedValue({
    ...data,
    more: true,
    rows: [{ id: "failed-1", status: "failed", kind: "import", progress: 5 }],
  });
  const navigate = vi.fn();
  render(
    <JobsPage
      currentUser={{ permissions: ["security.jobs.read", "operations.read"] }}
      search="?alert=operations"
      onNavigate={navigate}
    />,
  );
  expect(await screen.findByText("failed-1")).toBeTruthy();
  expect(api).toHaveBeenLastCalledWith("/api/system/jobs/alerts/operations", {
    signal: expect.any(AbortSignal),
  });
  expect(screen.getByText(/Проблемные операции за сутки/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Далее" }));
  await screen.findByText("Назад");
  expect(api).toHaveBeenLastCalledWith(
    "/api/system/jobs/alerts/operations?offset=50",
    { signal: expect.any(AbortSignal) },
  );
  fireEvent.click(screen.getByRole("button", { name: "Снять фильтр" }));
  expect(navigate).toHaveBeenCalledWith("/jobs?source=operations");
});

it("pages operations independently from local jobs", async () => {
  api.mockResolvedValue(data);
  render(<JobsPage currentUser={{ permissions: ["operations.read"] }} />);
  await screen.findByText(/Оценка актива/);
  api.mockResolvedValue({
    ...data,
    more: true,
    rows: [
      {
        id: "op1",
        kind: "import",
        status: "failed",
        progress: 38,
        updated_at: "2026-01-01T00:00:00Z",
      },
    ],
  });
  fireEvent.click(screen.getByText("Операции"));
  expect(await screen.findByText("38%")).toBeTruthy();
  fireEvent.click(screen.getByText("Далее"));
  await screen.findByText("Назад");
  expect(api).toHaveBeenLastCalledWith(
    "/api/system/jobs?source=operations&offset=50",
    { signal: expect.any(AbortSignal) },
  );
  fireEvent.click(screen.getByText("Локальная очередь"));
  expect(api).toHaveBeenLastCalledWith("/api/system/jobs", {
    signal: expect.any(AbortSignal),
  });
});

it("labels an embedded executor without reporting missing external processes", async () => {
  api.mockResolvedValue({ ...data, execution_mode: "embedded", executors: {} });
  render(<JobsPage currentUser={{ permissions: ["security.jobs.read"] }} />);
  expect(
    await screen.findByText("Встроенное исполнение MP VM и автоматизаций"),
  ).toBeTruthy();
  expect(screen.queryByText("Нет сигнала")).toBeNull();
});
