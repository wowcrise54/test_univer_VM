import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../api/client.js";
import { JobAlerts } from "../features/notifications/JobAlerts.jsx";

vi.mock("../api/client.js", () => ({ api: vi.fn() }));
afterEach(() => {
  vi.useRealTimers();
  api.mockReset();
});
const problem = {
  counts: { stalled: 2, failed: 1, operations: 3 },
  unavailable: { "remote-worker": "down", "automation-worker": "delayed" },
};
const tick = () =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(10000);
  });

it("groups ongoing incidents and removes them after recovery", async () => {
  vi.useFakeTimers();
  api.mockResolvedValue(problem);
  const go = vi.fn();
  await act(async () => {
    render(
      <JobAlerts
        onNavigate={go}
        currentUser={{ permissions: ["security.jobs.read", "operations.read"] }}
      />,
    );
  });
  await tick();
  expect(screen.getAllByText(/Зависшие задания · 2/)).toHaveLength(1);
  expect(screen.getByText(/remote-worker — нет связи/)).toBeTruthy();
  expect(screen.getByText(/automation-worker — задержка сигнала/)).toBeTruthy();
  expect(screen.queryByText("Показать проблемные запуски")).toBeNull();
  fireEvent.click(screen.getByText("Показать проблемные операции"));
  expect(go).toHaveBeenCalledWith("/jobs?alert=operations");
  fireEvent.click(screen.getByText("Показать зависшие задания"));
  expect(go).toHaveBeenCalledWith("/jobs?alert=stalled");
  api.mockResolvedValue({ counts: {}, unavailable: {} });
  await tick();
  expect(screen.queryByText(/требуют внимания/)).toBeNull();
});

it("offers only the matching permitted source in a single-incident notification", async () => {
  const go = vi.fn();
  api.mockResolvedValue({ counts: { operations: 1, automations: 4 } });
  render(
    <JobAlerts
      onNavigate={go}
      currentUser={{ permissions: ["security.jobs.read", "operations.read"] }}
    />,
  );
  const action = await screen.findByText("Показать проблемные операции");
  expect(screen.getAllByRole("button")).toHaveLength(1);
  expect(screen.queryByText(/запуски с ошибками/i)).toBeNull();
  fireEvent.click(action);
  expect(go).toHaveBeenCalledWith("/jobs?alert=operations");
});

it("preserves stale alerts on network failure and clears restricted data on 403", async () => {
  vi.useFakeTimers();
  api
    .mockResolvedValueOnce(problem)
    .mockRejectedValueOnce(new Error())
    .mockRejectedValueOnce({ status: 403 });
  await act(async () => {
    render(<JobAlerts />);
  });
  await tick();
  expect(
    screen.getByText(/Не удалось обновить.*Зависшие задания/),
  ).toBeTruthy();
  await tick();
  expect(screen.queryByText(/Зависшие задания/)).toBeNull();
  await tick();
  expect(api).toHaveBeenCalledTimes(3);
});
