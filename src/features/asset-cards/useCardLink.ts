import { useEffect, useRef } from "react";
import { api } from "../../api/client.js";

type CardSummary = {
  asset_id: string;
  display_name?: string | null;
  hostname?: string | null;
  loaded_sections?: string[];
};

export function useCardLink(
  setCard: (card: CardSummary) => void,
  setOpen: (open: boolean) => void,
  showAlert: (message: string, level: "error") => void,
) {
  const request = useRef<AbortController | null>(null);
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("asset");
    if (!id) return;
    const controller = new AbortController();
    request.current = controller;
    api(`/api/asset-cards/${encodeURIComponent(id)}/summary`, {
      signal: controller.signal,
    })
      .then((card: CardSummary) => {
        if (controller.signal.aborted) return;
        setCard(card);
        setOpen(true);
      })
      .catch((error: Error & { operatorMessage?: string }) => {
        if (!controller.signal.aborted)
          showAlert(error.operatorMessage || error.message, "error");
      });
    return () => controller.abort();
  }, [setCard, setOpen, showAlert]);
  return (card: CardSummary) => {
    request.current?.abort();
    setCard({ ...card, loaded_sections: ["summary"] });
    setOpen(true);
  };
}
