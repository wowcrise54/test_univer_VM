import { api } from "../../api/client.js";

// Start the two dependent requests while the browser downloads React. A
// result belongs only to the exact session object returned by /auth/me.
const pending = new WeakMap();

function requestSummary(signal) {
  return api("/api/vulnerabilities/summary?initial=true", {
    signal,
    priority: "high",
  });
}

export function startDashboardSession() {
  const session = api("/api/auth/me", { priority: "high" });
  session
    .then(({ user }) => {
      if (!user?.permissions?.includes("assets.read")) return;
      const summary = requestSummary();
      pending.set(user, { summary, started: performance.now() });
      return summary;
    })
    // AuthGate and the dashboard query handle failures after mounting.
    .catch(() => {});
  return session;
}

export function initialSummary(user, signal) {
  const entry = pending.get(user);
  pending.delete(user);
  if (entry && performance.now() - entry.started < 5000) return entry.summary;
  return requestSummary(signal);
}
