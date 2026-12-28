import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useOperationStream } from "../features/operations/useOperationStream.ts";
import { usePolling } from "../shared/usePolling.ts";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("falls back on stream error or silence and invalidates only operation data", () => {
  vi.useFakeTimers();
  const client = new QueryClient();
  const invalidate = vi.spyOn(client, "invalidateQueries");
  let stream;
  vi.stubGlobal(
    "EventSource",
    class extends EventTarget {
      constructor(url) {
        super();
        this.url = url;
        this.close = vi.fn();
        stream = this;
      }
    },
  );
  const { result, unmount } = renderHook(() => useOperationStream(true), {
    wrapper: ({ children }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    ),
  });
  expect(stream.url).toBe("/api/operations/events/progress");
  expect(result.current).toBe(false);
  const emit = (event) =>
    act(() => {
      stream.dispatchEvent(new Event(event));
    });
  emit("progress");
  expect(result.current).toBe(true);
  expect(invalidate.mock.calls.map(([filter]) => filter.queryKey)).toEqual([
    ["operations"],
    ["operations-summary"],
  ]);
  emit("error");
  expect(result.current).toBe(false);
  emit("heartbeat");
  expect(result.current).toBe(true);
  act(() => vi.advanceTimersByTime(25001));
  expect(result.current).toBe(false);
  emit("revoked");
  expect(stream.close).toHaveBeenCalled();
  emit("progress");
  expect(result.current).toBe(false);
  unmount();
});

it("aborts superseded reads, retries transient failures and stops at terminal status", async () => {
  vi.useFakeTimers();
  const pending = Promise.withResolvers();
  const read = vi
    .fn()
    .mockReturnValueOnce(pending.promise)
    .mockRejectedValueOnce(new Error("network"))
    .mockResolvedValueOnce(true)
    .mockResolvedValueOnce(false);
  const failed = vi.fn();
  const { rerender, unmount } = renderHook(
    (id) => usePolling(id, 1000, read, failed),
    { initialProps: "old" },
  );
  const advance = (ms) => act(async () => vi.advanceTimersByTimeAsync(ms));
  await advance(5000);
  expect(read).toHaveBeenCalledTimes(1);
  rerender("new");
  expect(read.mock.calls[0][0].aborted).toBe(true);
  pending.resolve(true);
  await advance(500);
  expect(read).toHaveBeenCalledTimes(2);
  await advance(2999);
  expect(read).toHaveBeenCalledTimes(2);
  await advance(1);
  expect(read).toHaveBeenCalledTimes(3);
  await advance(10000);
  expect(read).toHaveBeenCalledTimes(4);
  expect(failed).not.toHaveBeenCalled();
  unmount();
});

it("does not keep polling after access is revoked", async () => {
  vi.useFakeTimers();
  const error = Object.assign(new Error("revoked"), { status: 403 });
  const failed = vi.fn();
  const read = vi.fn().mockRejectedValue(error);
  const { unmount } = renderHook(() => usePolling("job", 1000, read, failed));
  await act(async () => vi.advanceTimersByTimeAsync(20000));
  expect(failed).toHaveBeenCalledWith(error);
  expect(read).toHaveBeenCalledTimes(1);
  unmount();
});
