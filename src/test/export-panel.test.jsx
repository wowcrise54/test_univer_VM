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

  it("keeps CSV scoped to explicit IDs until the user selects all assets", async () => {
    api.mockResolvedValue({
      rows: [{ asset_id: "host-1", display_name: "Test host" }],
    });
    renderPanel();
    const csv = screen.getByRole("button", { name: "Скачать уязвимости ОС" });
    expect(csv).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Поиск актива для XLSX-отчёта"), {
      target: { value: "Test" },
    });
    fireEvent.click(await screen.findByRole("option", { name: /Test host/ }));
    expect(csv).toBeDisabled();
    expect(screen.queryByRole("listbox")).toBeNull();
    fireEvent.click(
      screen.getByRole("button", { name: "Добавить актив в CSV" }),
    );
    expect(screen.getByText("Выбрано активов · 1")).toBeVisible();
    fireEvent.click(csv);
    await waitFor(() =>
      expect(downloadApiFile).toHaveBeenLastCalledWith(
        "/api/reports/vulnerabilities/os/csv",
        expect.objectContaining({
          body: JSON.stringify({ asset_ids: ["host-1"] }),
        }),
      ),
    );
    fireEvent.click(screen.getByLabelText("Все сохранённые активы"));
    expect(
      screen.getByText("В отчёт войдут все сохранённые активы"),
    ).toBeVisible();
    expect(screen.getByLabelText("Asset ID для отчёта")).toBeDisabled();
    fireEvent.click(csv);
    await waitFor(() =>
      expect(downloadApiFile).toHaveBeenLastCalledWith(
        "/api/reports/vulnerabilities/os/csv",
        expect.objectContaining({ body: JSON.stringify({ asset_ids: [] }) }),
      ),
    );
    fireEvent.click(screen.getByLabelText("Все сохранённые активы"));
    expect(screen.getByLabelText("Asset ID для отчёта")).toHaveValue("host-1");
    expect(downloadApiFile).toHaveBeenCalledTimes(2);
    expect(api).toHaveBeenCalledTimes(1);
  });

  it("shows the existing error alert when download fails", async () => {
    const { showAlert } = renderPanel({
      downloadError: new Error("Не удалось сформировать отчёт"),
    });
    openReports();
    fireEvent.click(screen.getByLabelText("Все сохранённые активы"));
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
    fireEvent.click(screen.getByLabelText("Все сохранённые активы"));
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

  it.each([true, false])(
    "shows a single retryable connection error with permission %s",
    async (allowed) => {
      const alert = vi.fn();
      let attempts = 0;
      api.mockImplementation(async (path) => {
        if (path.includes("/local?"))
          return { rows: [{ internal_id: "p", name: "Record" }], total: 1 };
        if (!attempts++)
          throw Object.assign(new Error("offline"), {
            operatorMessage: "Требуется повторное подключение к MP VM.",
            context: { requires_connection: true },
            traceId: "test-trace",
          });
        return { raw: { name: "Загруженный паспорт" } };
      });
      render(
        <VulnerabilityPassportsPanel
          defaults={null}
          busy={{}}
          runBusy={async (_, action) => {
            try {
              await action();
            } catch (e) {
              alert(e.message);
            }
          }}
          showAlert={alert}
          currentUser={{
            permissions: [
              "passports.read",
              ...(allowed ? ["connection.read", "connection.manage"] : []),
            ],
          }}
        />,
      );
      fireEvent.click(screen.getByRole("button", { name: "Найти" }));
      fireEvent.click(await screen.findByRole("button", { name: "Открыть" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "подключение к MP VM",
      );
      expect(screen.getByText("Детали не загружены")).toBeVisible();
      expect(screen.queryByText("CVE не найдены.")).toBeNull();
      expect(
        screen.getByRole("button", { name: /Скопировать.*test-trace/ }),
      ).toBeVisible();
      expect(
        Boolean(screen.queryByRole("link", { name: "Настроить подключение" })),
      ).toBe(allowed);
      expect(alert).not.toHaveBeenCalled();
      fireEvent.click(
        screen.getByRole("button", { name: "Повторить загрузку" }),
      );
      expect(await screen.findByText("Загруженный паспорт")).toBeVisible();
      expect(screen.queryByRole("alert")).toBeNull();
    },
  );

  it("retries passport searches, clears an empty result and labels paging", async () => {
    const notify = vi.fn();
    let first = true;
    api.mockImplementation(async (path) => {
      if (first) {
        first = false;
        throw new Error("Список недоступен");
      }
      if (path.includes("q=missing")) return { rows: [], total: 0 };
      return {
        rows: [
          {
            name: path.includes("offset=50") ? "Последняя" : "Первая",
            internal_id: "p",
          },
        ],
        total: 51,
      };
    });
    render(
      <VulnerabilityPassportsPanel
        busy={{}}
        runBusy={(_, action) => action()}
        currentUser={{ permissions: ["passports.read"] }}
        showAlert={notify}
      />,
    );
    const input = screen.getByLabelText("Поиск по паспортам");
    expect(screen.getByText(/Нажмите «Сохранённые»/)).toBeVisible();
    fireEvent.change(input, { target: { value: "missing" } });
    fireEvent.click(screen.getByRole("button", { name: "Найти" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Список недоступен",
    );
    fireEvent.click(screen.getByRole("button", { name: "Повторить" }));
    expect(await screen.findByText(/Ничего не найдено/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Сбросить поиск" }));
    expect(await screen.findByText("Первая")).toBeVisible();
    expect(input).toHaveValue("");
    const pages = screen.getByRole("combobox", { name: "Страница паспортов" });
    expect(pages).toBeEnabled();
    fireEvent.change(pages, { target: { value: "2" } });
    expect(await screen.findByText("Последняя")).toBeVisible();
    expect(pages).toHaveValue("2");
    expect(notify).not.toHaveBeenCalledWith(
      expect.stringContaining("Загружено из локальной БД"),
      "success",
    );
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
