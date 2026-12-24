import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../api/client.js";
import { useAssetCardProgress } from "../features/asset-cards/useAssetCardProgress.js";

vi.mock("../api/client.js", () => ({ api: vi.fn() }));

afterEach(() => {
  vi.useRealTimers();
  api.mockReset();
});

function observer() {
  const handlers = {
    refreshLocalCards: vi.fn().mockResolvedValue({ rows: [] }),
    openCard: vi.fn(),
    showAlert: vi.fn(),
  };
  return { ...renderHook(() => useAssetCardProgress(handlers)), ...handlers };
}

it("keeps polling healthy batch members when one job disappears", async () => {
  vi.useFakeTimers();
  api
    .mockRejectedValueOnce({ status: 404 })
    .mockResolvedValueOnce({ job_id: "b", status: "running" })
    .mockResolvedValueOnce({ job_id: "b", status: "completed" });
  const { result, showAlert, refreshLocalCards, unmount } = observer();
  act(() =>
    result.current.setAssetCardBatchJobs([
      { job_id: "a", status: "running" },
      { job_id: "b", status: "queued" },
    ]),
  );
  await act(async () => vi.advanceTimersByTimeAsync(500));
  expect(result.current.assetCardBatchJobs.map((job) => job.status)).toEqual([
    "unavailable",
    "running",
  ]);
  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(api).toHaveBeenCalledTimes(3);
  expect(refreshLocalCards).toHaveBeenCalledOnce();
  expect(showAlert).toHaveBeenCalledWith(
    expect.stringContaining("1 из 2"),
    "error",
  );
  unmount();
});

it("tracks the pinned scan and stops watching a revoked operation", async () => {
  vi.useFakeTimers();
  api.mockRejectedValue({ status: 403, message: "нет доступа" });
  const { result, showAlert, unmount } = observer();
  act(() =>
    result.current.setAssetRefreshRun({
      run_id: "a/b",
      mp_task_id: "task",
      status: "monitoring",
    }),
  );
  await act(async () => vi.advanceTimersByTimeAsync(15000));
  expect(api).toHaveBeenCalledExactlyOnceWith(
    "/api/scanner-tasks/task/postprocess-runs/a%2Fb",
    { signal: expect.any(AbortSignal) },
  );
  expect(result.current.assetRefreshRun).toBeNull();
  expect(showAlert).toHaveBeenCalledWith("нет доступа", "error");
  unmount();
});
