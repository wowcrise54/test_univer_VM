import { Component, type PropsWithChildren } from "react";
import { recordFrontendEvent } from "../diagnostics.js";

// A failed chunk or page must leave the sidebar and session controls usable.
export class RouteBoundary extends Component<PropsWithChildren> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: Error) {
    recordFrontendEvent(
      "ui.route.failed",
      { type: error.name, path: window.location.pathname },
      { level: "error" },
    );
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <section role="alert">
        <h2>Не удалось открыть раздел</h2>
        <p>Проверьте соединение и обновите страницу.</p>
        <button type="button" onClick={() => window.location.reload()}>
          Обновить страницу
        </button>
      </section>
    );
  }
}
