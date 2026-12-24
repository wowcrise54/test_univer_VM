import { useEffect, useEffectEvent } from "react";

type Poll = (signal: AbortSignal) => Promise<boolean>;

// One in-flight read per identity. Rendering a new progress percentage must not
// restart the timer or allow a late response to replace a different job.
export function usePolling(
  identity: string | null,
  interval: number,
  poll: Poll,
  onError: (error: Error) => void,
  firstDelay = Math.min(1000, interval / 2),
) {
  const read = useEffectEvent(poll);
  const failed = useEffectEvent(onError);
  useEffect(() => {
    if (!identity) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number;
    let failures = 0;
    async function tick() {
      if (signal.aborted) return;
      let delay = interval;
      try {
        if (!(await read(signal))) return;
        failures = 0;
      } catch (error) {
        if (signal.aborted) return;
        const status = (error as { status?: number })?.status;
        if (status === 401 || status === 403 || status === 404) {
          failed(error as Error);
          return;
        }
        delay = Math.min(30000, (interval + 2000) * 2 ** failures++);
      }
      if (!signal.aborted) timer = window.setTimeout(tick, delay);
    }
    if (firstDelay === 0) void tick();
    else timer = window.setTimeout(tick, firstDelay);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [identity, interval, firstDelay]);
}
