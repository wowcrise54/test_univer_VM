import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api, downloadApiFile } from "../api/client.js";
import { ExportPanel, VulnerabilityPassportsPanel } from "../panels.jsx";

vi.mock("../api/client.js", () => ({
  api: vi.fn(),
  createIdempotencyKey: vi.fn(() => "test-key"),
  downloadApiFile: vi.fn(),
}));

function renderPanel({ busy = {}, downloadError = null, currentUser } = {}) {
  const showAlert = vi.fn();
  const runBusy = vi.fn(async (_key, action) => {
    try {
      return await action();
    } catch (error) {
      showAlert(error.message, "error");
      return null;
    }
  });
  if (downloadError) downloadApiFile.mockRejectedValue(downloadError);
  render(
    <ExportPanel
      defaults={null}
      busy={busy}
      runBusy={runBusy}
      refreshAssets={vi.fn()}
      showAlert={showAlert}
      currentUser={currentUser}
    />,
  );
  return { runBusy, showAlert };
}

// Reports are the first, always open section of the page.
function openReports() {
  expect(
    screen.getByRole("heading", { name: "Отчёты по уязвимостям" }),
  ).toBeInTheDocument();
}

describe("ExportPanel vulnerability reports", () => {
  beforeEach(() => {
    api.mockReset();
    downloadApiFile.mockReset();
    downloadApiFile.mockResolvedValue({ filename: "report.csv", bytes: 100 });
  });

  it("hides PDQL export and import controls without manage permission", () => {
    renderPanel({
      currentUser: {
        permissions: ["imports_exports.read"],
      },
    });

    expect(screen.queryByText("PDQL запрос")).not.toBeInTheDocument();
    expect(screen.queryByText("PDQL-выгрузка")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Выполнить экспорт" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("Импорт")).not.toBeInTheDocument();
    openReports();
  });

  it("keeps MP VM deletion off by default and names the destructive run", async () => {
    api.mockResolvedValue({ imported: 1 });
    renderPanel({
      currentUser: {
        permissions: ["imports_exports.read", "imports_exports.manage"],
      },
    });
    const toggle = screen.getByLabelText(
      "Удалить активы в MP VM после сохранения",
    );
    expect(toggle).not.toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Выполнить экспорт" }));
    await waitFor(() =>
      expect(api).toHaveBeenCalledWith(
        "/api/exports/pdql",
        expect.objectContaining({
          body: expect.stringContaining('"delete_assets_after_export":false'),
        }),
      ),
    );
    fireEvent.click(toggle);
    expect(
      screen.getByRole("button", { name: "Экспортировать и удалить из MP VM" }),
    ).toBeInTheDocument();
  });

  it("downloads separate vulnerability reports with unique asset IDs", async () => {
    const { runBusy, showAlert } = renderPanel();
    openReports();
    fireEvent.change(
      screen.getByRole("textbox", { name: "Asset ID для отчёта" }),
      {
        target: { value: "asset-1, asset-1\nasset-2" },
      },
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Скачать уязвимости ОС" }),
    );

    await waitFor(() =>
      expect(downloadApiFile).toHaveBeenCalledWith(
        "/api/reports/vulnerabilities/os/csv",
        {
          method: "POST",
          body: JSON.stringify({ asset_ids: ["asset-1", "asset-2"] }),
        },
      ),
    );
    expect(runBusy).toHaveBeenCalledWith("report-os", expect.any(Function));
    expect(showAlert).toHaveBeenCalledWith(
      "CSV-отчёт сформирован: report.csv",
      "success",
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Скачать уязвимости ПО" }),
    );
    await waitFor(() =>
      expect(downloadApiFile).toHaveBeenLastCalledWith(
        "/api/reports/vulnerabilities/software/csv",
        expect.any(Object),
      ),
    );

    fireEvent.click(screen.getByRole("button", { name: /Docker/ }));
    await waitFor(() =>
      expect(downloadApiFile).toHaveBeenLastCalledWith(
        "/api/reports/vulnerabilities/docker/csv",
        {
          method: "POST",
          body: JSON.stringify({ asset_ids: ["asset-1", "asset-2"] }),
        },
      ),
    );
    expect(runBusy).toHaveBeenCalledWith("report-docker", expect.any(Function));
    fireEvent.click(
      screen.getByRole("button", { name: "Скачать уязвимости Wazuh" }),
    );
    await waitFor(() =>
      expect(downloadApiFile).toHaveBeenLastCalledWith(
        "/api/reports/vulnerabilities/wazuh/csv",
        {
          method: "POST",
          body: JSON.stringify({ asset_ids: ["asset-1", "asset-2"] }),
        },
      ),
    );
  });

  it("shows the existing error alert when download fails", async () => {
    const { showAlert } = renderPanel({
      downloadError: new Error("Не удалось сформировать отчёт"),
    });
    openReports();
    fireEvent.click(
      screen.getByRole("button", { name: "Скачать уязвимости ОС" }),
    );
    await waitFor(() =>
      expect(showAlert).toHaveBeenCalledWith(
        "Не удалось сформировать отчёт",
        "error",
      ),
    );
  });

  it("keeps OS, software, and Docker download states independent", () => {
    renderPanel({ busy: { "report-os": true } });
    openReports();
    const busyButton = screen.getByRole("button", {
      name: "Скачать уязвимости ОС",
    });
    expect(busyButton).toBeDisabled();
    expect(busyButton).toHaveAttribute("aria-busy", "true");
    expect(
      screen.getByRole("button", { name: "Скачать уязвимости ПО" }),
    ).toBeEnabled();
    expect(screen.getByRole("button", { name: /Docker/ })).toBeEnabled();
  });
});

describe("VulnerabilityPassportsPanel read-only view", () => {
  beforeEach(() => {
    api.mockReset();
  });

  it.each(["completed", "completed_with_errors", "failed"])(
    "hides successful catalog jobs but preserves attention status %s",
    async (status) => {
      api.mockImplementation(async (path) => {
        if (path === "/api/vulnerability-passports/refresh-jobs/latest") {
          return {
            job: { operation_id: "refresh-1", status, progress_percent: 100 },
          };
        }
        return { job: null };
      });
      render(
        <VulnerabilityPassportsPanel
          defaults={null}
          busy={{}}
          runBusy={vi.fn()}
          showAlert={vi.fn()}
          currentUser={{ permissions: ["passports.read", "passports.manage"] }}
        />,
      );
      await waitFor(() =>
        expect(api).toHaveBeenCalledWith(
          "/api/vulnerability-passports/refresh-jobs/latest",
        ),
      );
      if (status === "completed") {
        expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
      } else {
        expect(await screen.findByRole("progressbar")).toBeInTheDocument();
      }
    },
  );

  it("removes completed detail progress after polling and announces the result", async () => {
    const showAlert = vi.fn();
    api.mockImplementation(async (path) => {
      if (path === "/api/vulnerability-passports/refresh-jobs/latest")
        return { job: null };
      if (path === "/api/vulnerability-passports/detail-jobs/active") {
        return {
          job: {
            job_id: "details-1",
            status: "running",
            eligible_count: 1,
            processed_count: 0,
          },
        };
      }
      if (path === "/api/vulnerability-passports/detail-jobs/details-1") {
        return {
          job_id: "details-1",
          status: "completed",
          eligible_count: 1,
          processed_count: 1,
          loaded_count: 1,
        };
      }
      return { rows: [], total: 0 };
    });
    render(
      <VulnerabilityPassportsPanel
        defaults={null}
        busy={{}}
        runBusy={vi.fn()}
        showAlert={showAlert}
        currentUser={{ permissions: ["passports.read", "passports.manage"] }}
      />,
    );
    expect(await screen.findByRole("progressbar")).toBeInTheDocument();
    await waitFor(() =>
      expect(showAlert).toHaveBeenCalledWith(
        "Детали паспортов загружены: 1.",
        "success",
      ),
    );
    expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
    expect(api).toHaveBeenCalledWith(
      expect.stringContaining("/api/vulnerability-passports/local?"),
      { signal: expect.any(AbortSignal) },
    );
  });

  it("hides PDQL query, detail-job controls, and destructive actions", () => {
    render(
      <VulnerabilityPassportsPanel
        defaults={null}
        busy={{}}
        runBusy={vi.fn()}
        showAlert={vi.fn()}
        currentUser={{
          permissions: ["passports.read"],
        }}
      />,
    );

    expect(screen.queryByText("PDQL запрос")).not.toBeInTheDocument();
    expect(screen.queryByText("Загрузить из MP VM")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Выполнить PDQL" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByText("Ещё")).not.toBeInTheDocument();
    expect(api).not.toHaveBeenCalledWith(
      "/api/vulnerability-passports/detail-jobs/active",
    );
    expect(screen.getByRole("button", { name: "Сохранённые" })).toBeEnabled();
  });

  it("restores a running catalog refresh with visible percent and disables a second start", async () => {
    api.mockImplementation(async (path) => {
      if (path === "/api/vulnerability-passports/refresh-jobs/latest") {
        return {
          job: {
            operation_id: "refresh-1",
            status: "running",
            progress_percent: 42,
            message: "Получено 420 из 1000 паспортов.",
          },
        };
      }
      if (path === "/api/vulnerability-passports/detail-jobs/active")
        return { job: null };
      return { rows: [], total: 0 };
    });
    render(
      <VulnerabilityPassportsPanel
        defaults={null}
        busy={{}}
        runBusy={vi.fn()}
        showAlert={vi.fn()}
        currentUser={{ permissions: ["passports.read", "passports.manage"] }}
      />,
    );
    await waitFor(() =>
      expect(
        screen.getByRole("progressbar", {
          name: "Обновление списка паспортов",
        }),
      ).toHaveAttribute("aria-valuenow", "42"),
    );
    expect(
      screen.getByText(/Получено 420 из 1000 паспортов/),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Обновить" })).toBeDisabled();
  });
});
