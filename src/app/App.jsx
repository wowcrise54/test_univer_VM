import { VulnerabilitiesPage } from "../pages/VulnerabilitiesPage.jsx";
import { AlertStack, Sidebar, SystemBanner, Topbar } from "./layout.jsx";
import { AppDataProvider, useAppDataContext } from "./AppDataContext.jsx";
import { lazy, Suspense, useEffect, useState } from "react";
import { RouteBoundary } from "./RouteBoundary.tsx";
import { useRouter } from "./router.js";
import { useTheme } from "./theme.jsx";
import { AuthGate } from "../features/auth/AuthGate.jsx";
import { JobAlerts } from "../features/notifications/JobAlerts.jsx";
import { VmManagementPage } from "../pages/VmManagementPage.jsx";
import { defaultRoutePath, landingPathForUser } from "./navigation.js";

const AssetCardsPage = lazy(() =>
  import("../pages/AssetCardsPage.jsx").then(({ AssetCardsPage }) => ({
    default: AssetCardsPage,
  })),
);
const AssetQueryPage = lazy(() =>
  import("../pages/AssetQueryPage.jsx").then(({ AssetQueryPage }) => ({
    default: AssetQueryPage,
  })),
);
const ConnectionPage = lazy(() =>
  import("../pages/ConnectionPage.jsx").then(({ ConnectionPage }) => ({
    default: ConnectionPage,
  })),
);
const ExportPage = lazy(() =>
  import("../pages/ExportPage.jsx").then(({ ExportPage }) => ({
    default: ExportPage,
  })),
);
const PassportsPage = lazy(() =>
  import("../pages/PassportsPage.jsx").then(({ PassportsPage }) => ({
    default: PassportsPage,
  })),
);
const OperationsPage = lazy(() =>
  import("../pages/OperationsPage.jsx").then(({ OperationsPage }) => ({
    default: OperationsPage,
  })),
);
const AutomationsPage = lazy(() =>
  import("../pages/AutomationsPage.jsx").then(({ AutomationsPage }) => ({
    default: AutomationsPage,
  })),
);
const TasksPage = lazy(() =>
  import("../pages/TasksPage.jsx").then(({ TasksPage }) => ({
    default: TasksPage,
  })),
);
const DashboardsPage = lazy(() =>
  import("../pages/DashboardsPage.jsx").then(({ DashboardsPage }) => ({
    default: DashboardsPage,
  })),
);
const RemediationPage = lazy(() =>
  import("../pages/RemediationPage.jsx").then(({ RemediationPage }) => ({
    default: RemediationPage,
  })),
);
const UsersPage = lazy(() =>
  import("../features/auth/UsersPage.jsx").then(({ UsersPage }) => ({
    default: UsersPage,
  })),
);
const JobsPage = lazy(() =>
  import("../features/jobs/JobsPage.jsx").then(({ JobsPage }) => ({
    default: JobsPage,
  })),
);
const AssetGroupsPage = lazy(() =>
  import("../pages/AssetGroupsPage.jsx").then(({ AssetGroupsPage }) => ({
    default: AssetGroupsPage,
  })),
);
const TeamTasksPage = lazy(() =>
  import("../features/team-tasks/TeamTasksPage.jsx").then(
    ({ TeamTasksPage }) => ({ default: TeamTasksPage }),
  ),
);
const TaskPresetsPage = lazy(() =>
  import("../features/task-presets/TaskPresetsPage.jsx").then(
    ({ TaskPresetsPage }) => ({ default: TaskPresetsPage }),
  ),
);

export function App({ initialSession }) {
  return (
    <AuthGate initialSession={initialSession}>
      {(auth) => <AuthenticatedApp auth={auth} />}
    </AuthGate>
  );
}

function AuthenticatedApp({ auth }) {
  const [openedAtRoot] = useState(
    () => typeof window !== "undefined" && window.location.pathname === "/",
  );
  const { navigate, path, search, pageId, route } = useRouter();
  const routeAllowed = !route || canAccessRoute(route, auth.user);
  const landingPath = landingPathForUser(auth.user);
  useEffect(() => {
    if (
      openedAtRoot &&
      path === defaultRoutePath &&
      landingPath !== defaultRoutePath
    ) {
      navigate(landingPath);
    }
    // Only the first screen after login is redirected.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [openedAtRoot, landingPath]);
  return (
    <AppDataProvider routeId={routeAllowed ? route?.id : "forbidden"}>
      <AppShell
        navigate={navigate}
        path={path}
        search={search}
        pageId={pageId}
        route={route}
        auth={auth}
      />
    </AppDataProvider>
  );
}

function AppShell({ navigate, path, search, pageId, route, auth }) {
  const appData = useAppDataContext();
  const { theme, toggleTheme } = useTheme();
  const routeAllowed = !route || canAccessRoute(route, auth.user);
  const visibleRoute = routeAllowed
    ? route
    : {
        id: "forbidden",
        title: "Нет доступа",
      };
  const activeRouteId = routeAllowed ? route?.id : "forbidden";

  return (
    <div className="app-shell">
      <Sidebar
        systemStatus={appData.systemStatus}
        activeOperations={
          appData.operationSummary?.active ??
          appData.operations.filter((item) =>
            ["queued", "running", "cancelling", "recovering"].includes(
              item.status,
            ),
          ).length
        }
        activePath={path}
        onNavigate={navigate}
        currentUser={auth.user}
      />
      <main className="workspace">
        <Topbar
          session={appData.session}
          route={visibleRoute}
          onNavigate={navigate}
          theme={theme}
          onToggleTheme={toggleTheme}
          currentUser={auth.user}
          onLogout={auth.logout}
        />
        <SystemBanner
          status={appData.systemStatus}
          stale={appData.operationsStale}
          onRetry={appData.refreshSystemStatus}
          onNavigate={navigate}
          currentUser={auth.user}
        />
        {auth.user?.permissions?.includes("security.jobs.read") && (
          <JobAlerts
            key={auth.user.id}
            currentUser={auth.user}
            onNavigate={navigate}
          />
        )}
        <AlertStack alerts={appData.alerts} onDismiss={appData.dismissAlert} />
        <RouteBoundary key={`${activeRouteId}:${pageId}`}>
          <Suspense fallback={<p role="status">Загрузка раздела…</p>}>
            <ActivePage
              routeId={activeRouteId}
              search={search}
              onNavigate={navigate}
              currentUser={auth.user}
              {...appData}
            />
          </Suspense>
        </RouteBoundary>
      </main>
    </div>
  );
}

function canAccessRoute(route, user) {
  const permissions = new Set(user?.permissions || []);
  if (route.requiredPermission && !permissions.has(route.requiredPermission)) {
    return false;
  }
  if (
    route.requiredAnyPermission &&
    !route.requiredAnyPermission.some((permission) =>
      permissions.has(permission),
    )
  ) {
    return false;
  }
  return true;
}

function ActivePage({ routeId, ...props }) {
  if (routeId === "forbidden") {
    return (
      <section className="panel">
        <div className="panel__header">
          <div>
            <h2>Раздел недоступен</h2>
            <p>Выберите раздел в меню.</p>
          </div>
        </div>
      </section>
    );
  }
  if (routeId === "vm") {
    return (
      <VmManagementPage
        session={props.session}
        currentUser={props.currentUser}
        showAlert={props.showAlert}
        onNavigate={props.onNavigate}
      />
    );
  }
  if (routeId === "scans") {
    return (
      <TeamTasksPage
        currentUser={props.currentUser}
        showAlert={props.showAlert}
      />
    );
  }
  if (routeId === "task-presets") {
    return <TaskPresetsPage showAlert={props.showAlert} />;
  }
  if (routeId === "jobs") {
    return (
      <JobsPage
        currentUser={props.currentUser}
        search={props.search}
        onNavigate={props.onNavigate}
      />
    );
  }
  if (routeId === "users") {
    return (
      <UsersPage currentUser={props.currentUser} showAlert={props.showAlert} />
    );
  }
  if (routeId === "connection") {
    return (
      <ConnectionPage
        connectionDraft={props.connectionDraft}
        defaults={props.defaults}
        session={props.session}
        setSession={props.setSession}
        lookups={props.lookups}
        lookupsError={props.lookupsError}
        lookupsUpdatedAt={props.lookupsUpdatedAt}
        refreshLookups={props.refreshLookups}
        setLookups={props.setLookups}
        setConnectionDraft={props.setConnectionDraft}
        busy={props.busy}
        runBusy={props.runBusy}
        showAlert={props.showAlert}
        onNavigate={props.onNavigate}
      />
    );
  }
  if (routeId === "tasks") {
    return (
      <TasksPage
        search={props.search}
        currentUser={props.currentUser}
        defaults={props.defaults}
        lookups={props.lookups}
        tasks={props.tasks}
        loading={props.tasksLoading}
        error={props.tasksError}
        selectedTask={props.selectedTask}
        selectedTaskId={props.selectedTaskId}
        setSelectedTaskId={props.setSelectedTaskId}
        refreshTasks={props.refreshTasks}
        busy={props.busy}
        runBusy={props.runBusy}
        showAlert={props.showAlert}
        session={props.session}
        systemStatus={props.systemStatus}
        onNavigate={props.onNavigate}
      />
    );
  }
  if (routeId === "asset-groups") {
    return (
      <AssetGroupsPage
        currentUser={props.currentUser}
        showAlert={props.showAlert}
      />
    );
  }
  if (routeId === "operations") {
    return (
      <OperationsPage
        currentUser={props.currentUser}
        operations={props.operations}
        total={props.operationsTotal}
        updatedAt={props.operationsUpdatedAt}
        stale={props.operationsStale}
        loading={props.operationsLoading}
        error={props.operationsError}
        summary={props.operationSummary}
        refreshOperations={props.refreshOperations}
        refreshOperationSummary={props.refreshOperationSummary}
        runBusy={props.runBusy}
        busy={props.busy}
        showAlert={props.showAlert}
      />
    );
  }
  if (routeId === "automations") {
    return <AutomationsPage showAlert={props.showAlert} />;
  }
  if (routeId === "dashboards") {
    return (
      <DashboardsPage
        currentUser={props.currentUser}
        showAlert={props.showAlert}
        onNavigate={props.onNavigate}
      />
    );
  }
  if (routeId === "vulnerabilities") {
    return (
      <VulnerabilitiesPage
        onNavigate={props.onNavigate}
        currentUser={props.currentUser}
        showAlert={props.showAlert}
      />
    );
  }
  if (routeId === "remediation") {
    return (
      <RemediationPage
        showAlert={props.showAlert}
        onNavigate={props.onNavigate}
      />
    );
  }
  if (routeId === "export") {
    return (
      <ExportPage
        defaults={props.defaults}
        busy={props.busy}
        runBusy={props.runBusy}
        refreshAssets={props.refreshAssets}
        showAlert={props.showAlert}
        currentUser={props.currentUser}
      />
    );
  }
  if (routeId === "asset-cards") {
    return (
      <AssetCardsPage
        defaults={props.defaults}
        busy={props.busy}
        runBusy={props.runBusy}
        currentUser={props.currentUser}
        showAlert={props.showAlert}
      />
    );
  }
  if (routeId === "asset-query") {
    return (
      <AssetQueryPage
        busy={props.busy}
        runBusy={props.runBusy}
        showAlert={props.showAlert}
        currentUser={props.currentUser}
      />
    );
  }
  if (routeId === "passports") {
    return (
      <PassportsPage
        defaults={props.defaults}
        busy={props.busy}
        runBusy={props.runBusy}
        showAlert={props.showAlert}
        currentUser={props.currentUser}
      />
    );
  }
  return (
    <section className="panel">
      <div className="panel__header">
        <div>
          <h2>Раздел не найден</h2>
          <p>Выберите раздел в меню.</p>
        </div>
      </div>
    </section>
  );
}
