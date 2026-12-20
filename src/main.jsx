import { installGlobalDiagnostics } from "./diagnostics.js";
import { startDashboardSession } from "./features/vulnerabilities/dashboardStartup.js";
import "./styles/index.css";
import "./styles/team-tasks.css";

installGlobalDiagnostics();
const ui = import("./app/render.jsx");
const session = /^\/dashboards\/*$/.test(window.location.pathname)
  ? startDashboardSession()
  : undefined;
ui.then(({ renderApp }) => renderApp(session));
