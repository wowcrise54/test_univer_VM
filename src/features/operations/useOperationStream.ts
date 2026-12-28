import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";

// SSE only announces changes. Existing query functions still enforce filters,
// pagination and permissions and recover automatically on transport failure.
export function useOperationStream(enabled: boolean) {
  const client = useQueryClient();
  const [live, setLive] = useState(false);
  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") return;
    let stream: EventSource;
    try {
      stream = new EventSource("/api/operations/events/progress");
    } catch {
      return;
    }
    let timer: number;
    function offline() {
      window.clearTimeout(timer);
      setLive(false);
    }
    function heartbeat() {
      window.clearTimeout(timer);
      setLive(true);
      timer = window.setTimeout(offline, 25000);
    }
    function progress() {
      heartbeat();
      for (const key of ["operations", "operations-summary"]) {
        void client.invalidateQueries(
          { queryKey: [key] },
          { cancelRefetch: false },
        );
      }
    }
    function close() {
      offline();
      stream.removeEventListener("progress", progress);
      stream.removeEventListener("heartbeat", heartbeat);
      stream.removeEventListener("revoked", close);
      stream.removeEventListener("error", offline);
      stream.close();
    }
    stream.addEventListener("progress", progress);
    stream.addEventListener("heartbeat", heartbeat);
    stream.addEventListener("revoked", close);
    stream.addEventListener("error", offline);
    return close;
  }, [client, enabled]);
  return enabled && live;
}
