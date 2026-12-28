import { useEffect, useRef, useState } from "react";
import { api } from "../../api/client.js";

type Details = Record<string, unknown>;
type Passport = {
  internal_id: string;
  raw_detail?: Details | null;
  has_detail?: boolean;
};
type Selection = { row: Passport; details?: Details; error?: Error };
type Run = (key: string, action: () => Promise<void>) => unknown;

export function useCardPassport(runBusy: Run) {
  const request = useRef<AbortController | null>(null);
  const [selected, setSelected] = useState<Selection | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  function close() {
    request.current?.abort();
    setSelected(null);
  }

  function open(passport: string | Passport) {
    return runBusy("assetCardPassportDetail", async () => {
      const row =
        typeof passport === "string" ? { internal_id: passport } : passport;
      if (!row?.internal_id)
        throw new Error("Для этой уязвимости ещё не найден локальный паспорт.");
      request.current?.abort();
      const controller = new AbortController();
      request.current = controller;
      setSelected({ row });
      try {
        const response: { passport?: Passport; raw?: Details } = await api(
          `/api/vulnerability-passports/${encodeURIComponent(row.internal_id)}`,
          { signal: controller.signal },
        );
        if (controller.signal.aborted) return;
        const full = response.passport ?? {
          ...row,
          raw_detail: response.raw ?? null,
          has_detail: Boolean(response.raw),
        };
        setSelected({
          row: full,
          details: response.raw ?? full.raw_detail ?? {},
        });
      } catch (reason) {
        if (controller.signal.aborted) return;
        setSelected({
          row,
          error: reason instanceof Error ? reason : new Error(String(reason)),
        });
        // The modal owns the error and retry. A global alert would cover it.
      }
    });
  }

  return { selected, open, close };
}
