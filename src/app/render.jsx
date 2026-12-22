import { createRoot } from "react-dom/client";
import { App } from "./App.jsx";
import { AppProviders } from "./providers.jsx";
import { initializeTheme } from "./theme.jsx";

export function renderApp(initialSession) {
  createRoot(document.getElementById("root")).render(
    <AppProviders initialTheme={initializeTheme()}>
      <App initialSession={initialSession} />
    </AppProviders>,
  );
}
