import { expect, test } from "@playwright/test";
import { mkdir, writeFile } from "node:fs/promises";

const API_ROUTE = /^https?:\/\/[^/]+\/api(?:\/|$)/;
const ROUTES = [
  "/connection",
  "/vm",
  "/tasks",
  "/operations",
  "/export",
  "/dashboards",
  "/vulnerabilities",
  "/remediation",
  "/asset-cards",
  "/automations",
  "/asset-query",
  "/passports",
];

function inspectDarkTheme(root = "body") {
  const rgb = (color) => color.match(/[\d.]+/g)?.map(Number) || [];
  const luminance = (color) => {
    const channels = rgb(color)
      .slice(0, 3)
      .map((v) => {
        const c = v / 255;
        return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
    return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  };
  const problems = [];
  for (const element of document.querySelectorAll(`${root} *`)) {
    const style = getComputedStyle(element);
    const bounds = element.getBoundingClientRect();
    if (!element.checkVisibility() || !bounds.width) continue;
    const background = rgb(style.backgroundColor);
    // Small chart marks carry semantic colors; panels and controls are surfaces.
    if (
      bounds.width >= 40 &&
      bounds.height >= 24 &&
      background.length >= 3 &&
      (background[3] ?? 1) > 0.9 &&
      luminance(style.backgroundColor) > 0.5
    )
      problems.push({
        kind: "light-surface",
        selector: element.className,
        color: style.backgroundColor,
      });
    const isField = element.matches(
      "input:not([type='checkbox']):not([type='radio']):not([type='file']):not([type='range']), textarea, select",
    );
    const hasText =
      (isField &&
        Boolean(element.value || element.getAttribute("placeholder"))) ||
      [...element.childNodes].some(
        (node) =>
          node.nodeType === Node.TEXT_NODE &&
          /[\p{L}\p{N}]/u.test(node.textContent),
      );
    if (!hasText || element.closest(":disabled, [aria-disabled='true']"))
      continue;
    let surface = element;
    while (
      surface.parentElement &&
      (rgb(getComputedStyle(surface).backgroundColor)[3] ?? 1) < 0.9
    )
      surface = surface.parentElement;
    const textStyle =
      isField && !element.value && element.getAttribute("placeholder")
        ? getComputedStyle(element, "::placeholder")
        : style;
    const fg = luminance(textStyle.color);
    const bg = luminance(getComputedStyle(surface).backgroundColor);
    const contrast = (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05);
    const large =
      parseFloat(style.fontSize) >= 24 ||
      (parseFloat(style.fontSize) >= 18.66 && Number(style.fontWeight) >= 700);
    if (contrast < (large ? 3 : 4.5))
      problems.push({
        kind: "text-contrast",
        selector: `${element.tagName.toLowerCase()}.${element.className}`,
        text: (
          element.value ||
          element.getAttribute("placeholder") ||
          element.textContent
        )
          .trim()
          .slice(0, 60),
        contrast,
      });
  }
  return {
    problems,
    overflow: document.documentElement.scrollWidth > innerWidth + 1,
  };
}

test("dark theme keeps controls readable through hover, focus, disabled and menu states", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 390, height: 900 });
  await page.addInitScript(() =>
    localStorage.setItem("mpvm-client-theme", "dark"),
  );
  await installApiMock(page);
  await page.goto("/automations");
  const primary = page.getByRole("button", {
    name: "Создать расписание",
    exact: true,
  });
  await primary.hover();
  expect((await page.evaluate(inspectDarkTheme)).problems).toEqual([]);
  const field = page.getByLabel("Название расписания", { exact: true });
  await field.focus();
  await expect(field).toBeFocused();
  const outline = await field.evaluate((element) => {
    const style = getComputedStyle(element);
    return { width: style.outlineWidth, style: style.outlineStyle };
  });
  expect(outline).toEqual({ width: "2px", style: "solid" });
  await page.locator(".account-menu > summary").click();
  const menu = page.locator(".account-menu .action-menu__content");
  await expect(menu).toBeVisible();
  const bounds = await menu.boundingBox();
  expect(bounds.x).toBeGreaterThanOrEqual(0);
  expect(bounds.x + bounds.width).toBeLessThanOrEqual(390);
  expect((await page.evaluate(inspectDarkTheme)).problems).toEqual([]);
  await page.screenshot({
    path: "output/playwright/theme-audit/mobile-menu.png",
    fullPage: true,
  });
  await page.goto("/vm");
  const disabled = page.getByRole("button", {
    name: "Проверить перед запуском",
    exact: true,
  });
  await expect(disabled).toBeDisabled();
  expect(
    await disabled.evaluate((element) => getComputedStyle(element).color),
  ).toBe("rgb(255, 255, 255)");
});

test("dark sign-in form and theme switching retain readable surfaces", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 390, height: 900 });
  await page.addInitScript(() =>
    localStorage.setItem("mpvm-client-theme", "dark"),
  );
  await installApiMock(page, {
    "/api/auth/me": (route) =>
      route.fulfill({ status: 401, json: { detail: "Not authenticated" } }),
  });
  await page.goto("/connection");
  await expect(page.locator(".auth-card")).toBeVisible();
  expect(await page.evaluate(inspectDarkTheme)).toEqual({
    problems: [],
    overflow: false,
  });
  await page.screenshot({
    path: "output/playwright/theme-audit/sign-in.png",
    fullPage: true,
  });
  await installApiMock(page);
  await page.reload();
  await expectRoute(page, "/connection");
  await page
    .getByRole("button", { name: "Переключить на светлую тему" })
    .click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page
    .getByRole("button", { name: "Переключить на тёмную тему" })
    .click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator(".nav-more > summary")).toHaveCSS(
    "background-color",
    "rgb(28, 34, 44)",
  );
  expect((await page.evaluate(inspectDarkTheme)).problems).toEqual([]);
});

for (const width of [1440, 768, 390]) {
  test(`dark theme visual audit at ${width}px`, async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(() =>
      localStorage.setItem("mpvm-client-theme", "dark"),
    );
    await installApiMock(page, {
      "/api/auth/me": (route) => {
        const response = defaultApiResponse("/api/auth/me");
        response.user.permissions.push("asset_groups.read");
        return route.fulfill({ json: response });
      },
    });
    const audit = [];
    for (const path of [...ROUTES, "/asset-groups", "/users"]) {
      await page.goto(path);
      await expectRoute(page, path);
      const disclosures = page.locator("main .disclosure > summary");
      for (const summary of await disclosures.all()) {
        if (!(await summary.evaluate((element) => element.parentElement.open)))
          await summary.click();
      }
      const result = await page.evaluate(inspectDarkTheme);
      audit.push({ path, ...result });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({
        path: `output/playwright/theme-audit/${width}${path}.png`,
        fullPage: true,
      });
    }
    await mkdir("output/playwright/theme-audit", { recursive: true });
    await writeFile(
      `output/playwright/theme-audit/${width}.json`,
      JSON.stringify(audit, null, 2),
    );
    expect(audit.filter((route) => route.overflow)).toEqual([]);
    expect(audit.filter((route) => route.problems.length)).toEqual([]);
  });
}

const EMPTY_TRENDS = {
  scope: "all_saved_asset_cards",
  from: "2026-06-12T00:00:00Z",
  to: "2026-07-12T00:00:00Z",
  bucket: "day",
  retention_days: 90,
  rows: [],
};

for (const width of [1440, 768, 390]) {
  test(`dark task editor footer stays inside the workspace at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript(() =>
      localStorage.setItem("mpvm-client-theme", "dark"),
    );
    await installApiMock(page);
    await page.goto("/tasks");
    await page
      .getByRole("button", { name: "+ Создать задачу", exact: true })
      .click();
    const footer = page.locator(".task-editor-footer");
    await expect(footer).toBeVisible();
    const workspaceBounds = await page.locator("main.workspace").boundingBox();
    const footerBounds = await footer.boundingBox();
    expect(footerBounds.x).toBeGreaterThanOrEqual(workspaceBounds.x);
    expect(footerBounds.x + footerBounds.width).toBeLessThanOrEqual(
      workspaceBounds.x + workspaceBounds.width + 1,
    );
    expect(await page.evaluate(inspectDarkTheme)).toEqual({
      problems: [],
      overflow: false,
    });
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({
      path: `output/playwright/theme-audit/${width}/task-editor.png`,
      fullPage: true,
    });
  });
}

const POPULATED_TRENDS = {
  ...EMPTY_TRENDS,
  rows: [
    {
      bucket_start: "2026-07-10T00:00:00Z",
      snapshot_at: "2026-07-10T08:30:00Z",
      carried_forward: false,
      totals: {
        affected_hosts: 12,
        findings: 37,
        unique_vulnerabilities: 9,
        high_risk_hosts: 5,
      },
      by_severity: {
        critical: { affected_hosts: 3, findings: 7 },
        high: { affected_hosts: 5, findings: 12 },
        medium: { affected_hosts: 7, findings: 13 },
        low: { affected_hosts: 3, findings: 4 },
        unknown: { affected_hosts: 1, findings: 1 },
      },
      coverage: {
        complete: true,
        cards_total: 12,
        cards_with_findings: 12,
        truncated_groups: 0,
      },
    },
    {
      bucket_start: "2026-07-11T00:00:00Z",
      snapshot_at: "2026-07-11T08:30:00Z",
      carried_forward: true,
      totals: {
        affected_hosts: 12,
        findings: 37,
        unique_vulnerabilities: 9,
        high_risk_hosts: 5,
      },
      by_severity: {
        critical: { affected_hosts: 3, findings: 7 },
        high: { affected_hosts: 5, findings: 12 },
        medium: { affected_hosts: 7, findings: 13 },
        low: { affected_hosts: 3, findings: 4 },
        unknown: { affected_hosts: 1, findings: 1 },
      },
      coverage: {
        complete: true,
        cards_total: 12,
        cards_with_findings: 12,
        truncated_groups: 0,
      },
    },
    {
      bucket_start: "2026-07-12T00:00:00Z",
      snapshot_at: "2026-07-12T08:30:00Z",
      carried_forward: false,
      totals: {
        affected_hosts: 14,
        findings: 41,
        unique_vulnerabilities: 10,
        high_risk_hosts: 6,
      },
      by_severity: {
        critical: { affected_hosts: 4, findings: 8 },
        high: { affected_hosts: 6, findings: 14 },
        medium: { affected_hosts: 8, findings: 14 },
        low: { affected_hosts: 3, findings: 4 },
        unknown: { affected_hosts: 1, findings: 1 },
      },
      coverage: {
        complete: false,
        cards_total: 15,
        cards_with_findings: 14,
        truncated_groups: 1,
      },
    },
  ],
};

const OPERATION = {
  operation_id: "operation-e2e-001",
  kind: "automation_run",
  status: "running",
  stage: "execute",
  progress_percent: 42,
  message: "E2E operation",
  subject: { id: "runbook-1", label: "E2E operation" },
  can_cancel: true,
  can_retry: false,
  created_at: "2026-07-12T08:00:00Z",
  updated_at: "2026-07-12T08:01:00Z",
  request: {},
  result: null,
  error: null,
  events: [],
};

async function installApiMock(page, overrides = {}) {
  await page.route(API_ROUTE, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const override =
      overrides[`${request.method()} ${url.pathname}`] ||
      overrides[url.pathname];

    if (override) {
      await override(route, url);
      return;
    }

    await route.fulfill({ json: defaultApiResponse(url.pathname) });
  });
}

test("CIRCL and MP VM share the passport layout with CIRCL source details", async ({
  page,
}) => {
  const mpvm = {
    internal_id: "mpvm-example",
    name: "MP VM example",
    has_detail: true,
  };
  const raw = {
    source: "circl",
    description: "CIRCL example description",
    updatedAt: "2026-01-02T00:00:00Z",
    references: ["https://example.com/advisory"],
    cvss: [{ version: "3.1", baseScore: 0, vectorString: "CVSS:3.1/AV:L" }],
    affected: [
      {
        vendor: "Example vendor",
        product: "Example product",
        versions: [{ version: "1.0", lessThan: "2.0", status: "affected" }],
      },
    ],
    workarounds: ["Example workaround"],
  };
  const circl = {
    internal_id: "circl:CVE-2026-1234",
    name: "CIRCL example",
    has_detail: true,
    raw_detail: raw,
  };
  await installApiMock(page, {
    "/api/vulnerability-passports/local": (route) =>
      route.fulfill({ json: { rows: [mpvm, circl], total: 2 } }),
    "/api/vulnerability-passports/mpvm-example": (route) =>
      route.fulfill({
        json: {
          passport: mpvm,
          raw: { description: "MP VM example description" },
        },
      }),
    "/api/vulnerability-passports/circl%3ACVE-2026-1234": (route) =>
      route.fulfill({ json: { passport: circl, raw } }),
  });
  await page.goto("/passports");
  await page.getByRole("button", { name: "Найти", exact: true }).click();
  const dialog = page.getByRole("dialog", {
    name: "Карточка паспорта уязвимости",
  });
  for (const passport of [mpvm, circl]) {
    await page
      .getByRole("row")
      .filter({ hasText: passport.name })
      .getByRole("button", { name: "Открыть", exact: true })
      .click();
    for (const heading of [
      "Основная информация",
      "Описание",
      "Как исправить",
      "CVE",
      "Ссылки",
      "Идентификаторы",
    ]) {
      await expect(
        dialog.getByRole("heading", { name: heading, exact: true }),
      ).toBeVisible();
    }
    if (passport === mpvm) {
      await expect(dialog.getByText("MP VM example description")).toBeVisible();
      await dialog.getByRole("button", { name: "Закрыть" }).click();
    }
  }
  await expect(dialog.getByText("Дата обновления")).toBeVisible();
  await expect(
    dialog.getByRole("link", { name: "https://example.com/advisory" }),
  ).toBeVisible();
  await expect(
    dialog.getByText("CVSS:3.1/AV:L", { exact: false }),
  ).toBeVisible();
  await expect(
    dialog.getByText("Example product", { exact: false }),
  ).toBeVisible();
  await expect(dialog.getByText("1.0 < 2.0", { exact: false })).toBeVisible();
  await expect(dialog.getByText("Example workaround")).toBeVisible();
});

test("passport refresh disappears on completion and stays hidden after reload", async ({
  page,
}) => {
  let completed = false;
  await installApiMock(page, {
    "/api/vulnerability-passports/refresh-jobs/latest": (route) =>
      route.fulfill({
        json: {
          job: {
            operation_id: "refresh-ui",
            status: completed ? "completed" : "running",
            progress_percent: completed ? 100 : 42,
          },
        },
      }),
    "/api/vulnerability-passports/refresh-jobs/refresh-ui": (route) => {
      completed = true;
      return route.fulfill({
        json: {
          operation_id: "refresh-ui",
          status: "completed",
          progress_percent: 100,
          result: { db: { saved: 1 } },
        },
      });
    },
  });
  await page.goto("/passports");
  await expect(
    page.getByRole("progressbar", { name: "Обновление списка паспортов" }),
  ).toBeVisible();
  await expect(
    page.getByRole("progressbar", { name: "Обновление списка паспортов" }),
  ).toHaveCount(0);
  await expect(
    page.getByText(/Обновление завершено: сохранено 1 паспортов/),
  ).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Обновить", exact: true }),
  ).toBeEnabled();
  await expect(page.locator(".passport-job--completed")).toHaveCount(0);
});

for (const width of [1440, 1011, 768, 390]) {
  test(`asset query controls stay inside their frames at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(() =>
      localStorage.setItem("mpvm-client-theme", "dark"),
    );
    await installApiMock(page);
    await page.goto("/asset-query");
    await page.getByText("Сохранение выборки", { exact: true }).click();
    const group = page.locator("#asset-query > .query-group");
    await group
      .locator(".query-group__actions > .action-menu > summary")
      .click();
    await page
      .getByRole("button", { name: "Добавить группу условий", exact: true })
      .click();
    await page.getByText("Область совпадений", { exact: true }).first().click();
    const problems = await page.locator("#asset-query").evaluate((panel) => {
      const problems = [];
      const frames = panel.querySelectorAll(".asset-query-view, .query-group");
      for (const frame of frames) {
        const bounds = frame.getBoundingClientRect();
        const legend = frame.querySelector(":scope > legend");
        if (legend && legend.getBoundingClientRect().top < bounds.top + 8)
          problems.push("heading intersects frame border");
        for (const element of frame.querySelectorAll(
          "input, select, button, legend",
        )) {
          if (!element.checkVisibility()) continue;
          const rect = element.getBoundingClientRect();
          if (!rect.width || !rect.height) continue;
          if (
            rect.left < bounds.left - 1 ||
            rect.right > bounds.right + 1 ||
            rect.top < bounds.top - 1 ||
            rect.bottom > bounds.bottom + 1
          )
            problems.push(element.textContent || element.tagName);
        }
      }
      for (const row of panel.querySelectorAll(
        ".query-rule, .query-group__controls, .asset-query-view__save",
      )) {
        const children = [...row.children].filter(
          (element) => element.getBoundingClientRect().height,
        );
        for (let i = 0; i < children.length; i++) {
          for (let j = i + 1; j < children.length; j++) {
            const a = children[i].getBoundingClientRect();
            const b = children[j].getBoundingClientRect();
            if (
              Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
              Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1
            )
              problems.push("overlapping controls");
          }
        }
      }
      return problems;
    });
    expect(problems).toEqual([]);
    await page.screenshot({
      path: `output/playwright/asset-query-${width}.png`,
      fullPage: true,
    });
  });
}

test("running passport progress and asset vulnerability rows use dark surfaces", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1011, height: 715 });
  await page.addInitScript(() =>
    localStorage.setItem("mpvm-client-theme", "dark"),
  );
  const job = {
    operation_id: "dark-progress",
    status: "running",
    progress_percent: 82,
    message: "Сохранение паспортов в БД.",
  };
  const card = {
    asset_id: "dark-asset",
    display_name: "Dark theme host",
    loaded_sections: ["summary"],
    stats: {},
  };
  await installApiMock(page, {
    "/api/vulnerability-passports/refresh-jobs/latest": (route) =>
      route.fulfill({ json: { job } }),
    "/api/vulnerability-passports/refresh-jobs/dark-progress": (route) =>
      route.fulfill({ json: job }),
    "/api/asset-cards/local": (route) =>
      route.fulfill({ json: { rows: [card], total: 1 } }),
    "/api/asset-cards/dark-asset/summary": (route) =>
      route.fulfill({ json: card }),
    "/api/vulnerability-passports/nested": (route) =>
      route.fulfill({
        json: {
          passport: { internal_id: "nested", name: "Паспорт ядра" },
          raw: { name: "Паспорт ядра" },
        },
      }),
    "/api/asset-cards/dark-asset/vulnerabilities/findings": (route) =>
      route.fulfill({
        json: {
          rows: [
            {
              vulnerability_instance_id: "finding-dark",
              passport_ids: ["nested"],
              name: "Уязвимость CVE-2025-10263",
              cve_name: "CVE-2025-10263",
              cvss_score: 7.5,
            },
          ],
          total: 1,
          has_more: false,
        },
      }),
    "/api/asset-cards/dark-asset/vulnerabilities/groups": (route) =>
      route.fulfill({
        json: {
          vulnerabilities: {
            header: { os_soft_vulnerabilities_count: 2 },
            sources: [
              {
                source: "software",
                groups: ["linux-image", "containerd"].map((name) => ({
                  source: "software",
                  collection_id: name,
                  name,
                  vulnerabilities_count: 1,
                })),
              },
            ],
          },
        },
      }),
  });
  const expectDarkSurface = async (locator) => {
    await expect(locator.first()).toBeVisible();
    const colors = await locator.evaluateAll((elements) =>
      elements.map((element) => {
        let surface = element;
        let background;
        do {
          background = getComputedStyle(surface).backgroundColor;
          surface = surface.parentElement;
        } while (
          surface &&
          (background === "rgba(0, 0, 0, 0)" || background === "transparent")
        );
        const rgb = background
          .match(/[\d.]+/g)
          .slice(0, 3)
          .map(Number);
        return Math.max(...rgb);
      }),
    );
    for (const channel of colors) expect(channel).toBeLessThan(90);
  };
  await page.goto("/passports");
  await expectDarkSurface(page.locator(".passport-job--running"));
  await expectDarkSurface(page.locator(".passport-job__track"));
  await expect(
    page.getByRole("progressbar", { name: "Обновление списка паспортов" }),
  ).toHaveAttribute("aria-valuenow", "82");
  await page.screenshot({
    path: "output/playwright/passport-progress-dark.png",
    fullPage: true,
  });
  await page.goto("/asset-cards");
  // Saved cards load as soon as the page opens.
  await page.getByRole("button", { name: "Открыть", exact: true }).click();
  await page.getByRole("tab", { name: "Уязвимости", exact: true }).click();
  await expect(page.locator(".asset-vulnerability-group")).toHaveCount(2);
  await expectDarkSurface(page.locator(".asset-vulnerability-toolbar > span"));
  await expectDarkSurface(page.locator(".asset-vulnerability-group td"));
  await page.getByRole("button", { name: /linux-image \(1\)/ }).click();
  await expect(page.locator(".asset-vulnerability-finding")).toHaveCount(1);
  await expectDarkSurface(page.locator(".asset-vulnerability-finding td"));
  expect((await page.evaluate(inspectDarkTheme)).problems).toEqual([]);
  await page.screenshot({
    path: "output/playwright/asset-vulnerabilities-dark.png",
    fullPage: true,
  });
  const cve = page.getByRole("button", { name: "CVE-2025-10263", exact: true });
  await page.setViewportSize({ width: 360, height: 800 });
  const findings = page.locator(".asset-vulnerability-table-shell").first();
  await expect
    .poll(() => findings.evaluate((el) => el.scrollWidth - el.clientWidth), {
      timeout: 2500,
    })
    .toBeLessThanOrEqual(1);
  const cvBox = await cve.boundingBox();
  expect(cvBox.x + cvBox.width).toBeLessThanOrEqual(360);
  await cve.click();
  await expect(
    page.getByRole("button", { name: "Назад к активу" }),
  ).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(cve).toBeFocused();
  await expect(
    page.getByRole("dialog", { name: "Карточка актива" }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Открыть", exact: true }),
  ).toBeFocused();
  const input = page.getByPlaceholder("IP, FQDN, имя хоста или ОС");
  await input.fill("dark-asset");
  await expect(input).toHaveValue("dark-asset");
  expect(await page.evaluate(() => document.body.style.overflow)).not.toBe(
    "hidden",
  );
});

function defaultApiResponse(path) {
  if (path === "/api/auth/me") {
    return {
      user: {
        id: 1,
        username: "e2e",
        display_name: "E2E Operator",
        role: "admin",
        permissions: [
          "system.read",
          "connection.read",
          "connection.manage",
          "tasks.read",
          "tasks.manage",
          "tasks.execute",
          "operations.read",
          "operations.cancel",
          "operations.retry",
          "assets.read",
          "asset_cards.read",
          "asset_cards.build",
          "asset_cards.manage",
          "passports.read",
          "passports.manage",
          "imports_exports.read",
          "imports_exports.manage",
          "remediation.read",
          "remediation.manage",
          "remediation.policy",
          "risk.read",
          "risk.manage",
          "automations.read",
          "automations.manage",
          "automations.execute",
          "notifications.read",
          "notifications.manage",
          "saved_views.read",
          "saved_views.manage",
          "diagnostics.write",
          "diagnostics.read",
          "security.users.read",
          "security.roles.read",
          "security.audit.read",
        ],
      },
    };
  }
  if (path === "/api/auth/bootstrap-status") return { configured: true };
  if (path === "/api/session") {
    return {
      connected: true,
      api_url: "https://mpvm.example.test",
      token_url: "https://mpvm.example.test/connect/token",
      verify_tls: true,
    };
  }
  if (path === "/api/defaults") {
    return {
      client_id: "mpx",
      scope: "",
      utc_offset: "+05:00",
      asset_card_pdql: "",
      vulnerability_passport_pdql: "",
    };
  }
  if (path === "/api/system/status") {
    return {
      state: "ok",
      checked_at: "2026-07-12T08:00:00Z",
      components: {
        application: { state: "ok" },
        database: { state: "ok" },
        mpvm: { state: "ok" },
        background_workers: { state: "ok" },
      },
    };
  }
  if (path === "/api/operations/summary") {
    return {
      total: 0,
      active: 0,
      attention: 0,
      by_status: {},
      by_kind: {},
      updated_at: "2026-07-12T08:00:00Z",
    };
  }
  if (path === "/api/operations") return { rows: [], total: 0 };
  if (path === "/api/vm/overview")
    return {
      active_workflows: 0,
      active_operations: 0,
      open_cases: 0,
      overdue_cases: 0,
      awaiting_verification: 0,
      asset_count: 0,
      attention: [],
      recent_workflows: [],
    };
  if (path === "/api/vm/workflows") return { rows: [], total: 0 };
  if (path === "/api/remediation/campaigns") return { rows: [], total: 0 };
  if (path === "/api/scanner-tasks") return [];
  if (path === "/api/assets/summary") {
    return { assets: 0, software: 0, findings: 0, cve_rows: 0 };
  }
  if (path === "/api/assets") return { rows: [], total: 0 };
  if (path === "/api/vulnerabilities/trends") return EMPTY_TRENDS;
  if (path === "/api/vulnerabilities/summary") {
    return {
      scope: "all_saved_asset_cards",
      generated_at: "2026-07-12T08:00:00Z",
      totals: {},
      coverage: {
        complete: true,
        cards_total: 0,
        cards_with_findings: 0,
        truncated_groups: 0,
      },
      by_severity: [],
      top_vulnerabilities: [],
      top_hosts: [],
    };
  }
  if (path === "/api/vulnerabilities") return { rows: [], total: 0 };
  if (path === "/api/vulnerabilities/hosts") return { rows: [], total: 0 };
  if (path === "/api/remediation/cases") return { rows: [], total: 0 };
  if (path === "/api/remediation/summary")
    return {
      open: 0,
      overdue: 0,
      near_due: 0,
      risk_accepted: 0,
      resolved_30d: 0,
    };
  if (path === "/api/remediation/policy")
    return {
      critical_days: 7,
      high_days: 30,
      medium_days: 90,
      low_days: 180,
      near_due_days: 7,
    };
  if (path === "/api/notifications") return { rows: [], unread: 0 };
  if (path === "/api/asset-cards/build-jobs/active") return { job: null };
  if (path === "/api/vulnerability-passports/detail-jobs/active") {
    return { job: null };
  }
  return { rows: [], total: 0 };
}

function collectPageErrors(page) {
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  return errors;
}

async function expectRoute(page, path) {
  await expect(page).toHaveURL(new RegExp(`${path.replaceAll("/", "\\/")}$`));
  const heading = page.locator("main.workspace h1");
  await expect(heading).toHaveCount(1);
  await expect(heading).toBeVisible();
  await expect(heading).not.toHaveText("");
  await expect(page.locator(`.nav a[href="${path}"]`)).toHaveAttribute(
    "aria-current",
    "page",
  );
}

async function navigateFromSidebar(page, path) {
  const link = page.locator(`.nav a[href="${path}"]`);
  if (!(await link.isVisible())) {
    const section = link.locator("xpath=ancestor::details[1]");
    await section.locator("summary").click();
  }
  await link.click();
}

test("application shell keeps stable routes and navigation", async ({
  page,
}) => {
  await installApiMock(page);

  await page.goto("/connection");
  await expectRoute(page, "/connection");

  await navigateFromSidebar(page, "/operations");
  await expectRoute(page, "/operations");

  await navigateFromSidebar(page, "/automations");
  await expectRoute(page, "/automations");
  await expect(page.getByRole("tabpanel")).toBeVisible();
});

for (const viewport of [
  { name: "desktop", width: 1440, height: 900 },
  { name: "tablet", width: 1024, height: 768 },
]) {
  test.describe(`${viewport.name} route smoke`, () => {
    test.use({ viewport });

    test("renders all application routes", async ({ page }) => {
      const pageErrors = collectPageErrors(page);
      await installApiMock(page);
      await page.goto(ROUTES[0]);

      for (const path of ROUTES) {
        await test.step(path, async () => {
          if (path !== ROUTES[0]) {
            await navigateFromSidebar(page, path);
          }
          await expectRoute(page, path);
        });
      }

      expect(pageErrors).toEqual([]);
    });
  });
}

test("VM Management launches and tracks a controlled scan workflow", async ({
  page,
}) => {
  const workflow = {
    workflow_id: "workflow-e2e-1",
    kind: "scan",
    status: "running",
    stage: "postprocess",
    progress_percent: 48,
    can_cancel: true,
    can_retry: false,
    steps: [
      {
        position: 1,
        step_key: "validation",
        status: "completed",
        progress_percent: 100,
      },
      {
        position: 2,
        step_key: "scan",
        status: "completed",
        progress_percent: 100,
      },
      {
        position: 3,
        step_key: "postprocess",
        status: "running",
        progress_percent: 24,
        message: "Загрузка карточек",
      },
      {
        position: 4,
        step_key: "reconcile",
        status: "pending",
        progress_percent: 0,
      },
    ],
  };
  await installApiMock(page, {
    "/api/scanner-tasks": (route) =>
      route.fulfill({
        json: [
          {
            mp_task_id: "task-e2e-1",
            payload: { name: "Production perimeter" },
          },
        ],
      }),
    "POST /api/vm/workflows/scan/preflight": (route) =>
      route.fulfill({
        json: {
          ready: true,
          blocking_issues: [],
          warnings: [],
          target_count: 1,
          conflicting_operations: [],
          task: { task_id: "task-e2e-1", name: "Production perimeter" },
        },
      }),
    "POST /api/vm/workflows/scan": (route) =>
      route.fulfill({
        status: 202,
        json: {
          workflow_id: workflow.workflow_id,
          status: "queued",
          workflow: { ...workflow, status: "queued" },
        },
      }),
    "/api/vm/workflows/workflow-e2e-1": (route) =>
      route.fulfill({ json: workflow }),
  });
  await page.goto("/vm");
  await page.getByLabel("Задача MP VM").selectOption("task-e2e-1");
  await page.getByRole("button", { name: "Проверить перед запуском" }).click();
  await expect(page.getByText("Проверка пройдена")).toBeVisible();
  await page.getByRole("button", { name: "Запустить сканирование" }).click();
  const dialog = page.getByRole("dialog", { name: "Полное сканирование" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText("Загрузка карточек")).toBeVisible();
  await expect(
    dialog.getByRole("button", { name: "Остановить" }),
  ).toBeVisible();
  const close = dialog.getByRole("button", { name: "Закрыть" });
  await expect(close).toBeFocused({ timeout: 3000 });
  await page.keyboard.press("Shift+Tab");
  await expect(
    dialog.getByRole("button", { name: "Остановить" }),
  ).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(close).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  expect(await page.evaluate(() => document.querySelector("#root").inert)).toBe(
    false,
  );
});

test("remediation lifecycle reaches scan-confirmed resolution", async ({
  page,
}) => {
  let caseStatus = "open";
  let assignee = null;
  const remediationCase = () => ({
    case_id: "case-e2e-1",
    version: caseStatus === "open" ? 1 : 2,
    status: caseStatus,
    severity: "critical",
    cve: "CVE-2026-9001",
    title: "E2E critical vulnerability",
    asset_id: "asset-e2e-1",
    display_name: "server-e2e",
    assignee,
    overdue: caseStatus !== "resolved",
    due_at: "2026-07-01T08:00:00Z",
    events: [],
  });
  await installApiMock(page, {
    "/api/remediation/cases": (route) =>
      route.fulfill({ json: { rows: [remediationCase()], total: 1 } }),
    "/api/remediation/summary": (route) =>
      route.fulfill({
        json: {
          open: caseStatus === "resolved" ? 0 : 1,
          overdue: caseStatus === "resolved" ? 0 : 1,
          near_due: 0,
          risk_accepted: 0,
          resolved_30d: caseStatus === "resolved" ? 1 : 0,
        },
      }),
    "/api/remediation/policy": (route) =>
      route.fulfill({
        json: {
          critical_days: 7,
          high_days: 30,
          medium_days: 90,
          low_days: 180,
          near_due_days: 7,
        },
      }),
    "/api/remediation/cases/case-e2e-1": (route) =>
      route.fulfill({ json: remediationCase() }),
    "PATCH /api/remediation/cases/case-e2e-1": async (route) => {
      const payload = route.request().postDataJSON();
      expect(payload.expected_version).toBe(1);
      caseStatus = payload.status;
      assignee = payload.assignee;
      await route.fulfill({ json: remediationCase() });
    },
  });

  await page.goto("/remediation");
  await expect(page.getByText("CVE-2026-9001")).toBeVisible();
  await expect(page.getByText("Просрочено").last()).toBeVisible();
  await page.getByRole("button", { name: "CVE-2026-9001" }).click();
  await page.getByLabel("Ответственный").fill("Иван Петров");
  await page.getByLabel("Статус").last().selectOption("in_progress");
  await page.getByRole("button", { name: "Сохранить", exact: true }).click();
  await expect(page.getByText("Иван Петров").first()).toBeVisible();

  // Resolution is scan-confirmed by the backend, never selected manually.
  caseStatus = "resolved";
  await page.getByRole("button", { name: "Обновить", exact: true }).click();
  await expect(page.getByRole("cell", { name: "Устранена" })).toBeVisible();
});

test.describe("mobile shell", () => {
  test.use({ viewport: { width: 360, height: 800 } });

  test("keeps the active navigation item visible and navigates at 360px", async ({
    page,
  }) => {
    await installApiMock(page);
    await page.goto("/assets");
    await expectRoute(page, "/asset-cards");

    // The active secondary page lives in the "Ещё" dropdown, which stays shut
    // until opened and must then fit inside the phone viewport.
    const more = page.locator(".nav-more > summary");
    await expect(more).toBeInViewport({ ratio: 1 });
    await more.click();
    const activeItem = page.locator('.nav-more__panel a[aria-current="page"]');
    await expect(activeItem).toBeVisible();
    const panelBox = await page.locator(".nav-more__panel").boundingBox();
    expect(panelBox.x).toBeGreaterThanOrEqual(0);
    expect(panelBox.x + panelBox.width).toBeLessThanOrEqual(360);
    await page.keyboard.press("Escape");

    await navigateFromSidebar(page, "/operations");
    await expectRoute(page, "/operations");
    await expect(page.locator(".operation-filters")).toBeVisible();
  });
});

test("operation drawer traps focus, closes with Escape, and blocks a duplicate cancel", async ({
  page,
}) => {
  await page.addInitScript(() =>
    localStorage.setItem("mpvm-client-theme", "dark"),
  );
  let cancelRequests = 0;
  await installApiMock(page, {
    "/api/operations": (route) =>
      route.fulfill({ json: { rows: [OPERATION], total: 1 } }),
    "/api/operations/operation-e2e-001": (route) =>
      route.fulfill({ json: OPERATION }),
    "POST /api/operations/operation-e2e-001/cancel": async (route) => {
      cancelRequests += 1;
      await new Promise((resolve) => setTimeout(resolve, 150));
      await route.fulfill({
        json: { ...OPERATION, status: "cancelling", can_cancel: false },
      });
    },
  });

  await page.goto("/operations");
  const operationRow = page
    .getByRole("button", { name: "Скопировать ID операции: operation-e2e-001" })
    .locator("xpath=ancestor::tr");
  await expect(operationRow).toBeVisible();

  const openButton = operationRow.locator(".row-actions button").first();
  await openButton.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("button").first()).toBeFocused();
  expect((await page.evaluate(inspectDarkTheme)).problems).toEqual([]);
  await page.screenshot({
    path: "output/playwright/theme-audit/operation-drawer.png",
    fullPage: true,
  });

  await page.keyboard.press("Shift+Tab");
  await expect(dialog.locator(":focus")).toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(openButton).toBeFocused();

  await openButton.click();
  const cancelButton = page
    .getByRole("dialog")
    .getByRole("button", { name: "Остановить" });
  await cancelButton.dblclick({ delay: 10 });
  await expect.poll(() => cancelRequests).toBe(1);
});

test.describe("risk history states", () => {
  test("renders populated history with deltas, severity, and coverage warning", async ({
    page,
  }) => {
    await page.addInitScript(() =>
      localStorage.setItem("mpvm-client-theme", "dark"),
    );
    await installApiMock(page, {
      "/api/vulnerabilities/trends": (route) =>
        route.fulfill({ json: POPULATED_TRENDS }),
    });

    await page.goto("/dashboards");
    await page.getByText("История риска", { exact: true }).click();
    const history = page.locator(".risk-trend");
    await expect(history.locator(".risk-trend__chart")).toBeVisible();
    await expect(history.locator(".risk-trend__delta")).toHaveCount(4);
    await expect(history.locator(".risk-trend__severity-card")).toBeVisible();
    await expect(history.getByRole("note")).toBeVisible();
    expect((await page.evaluate(inspectDarkTheme)).problems).toEqual([]);
    await page.screenshot({
      path: "output/playwright/theme-audit/risk-history.png",
      fullPage: true,
    });
  });

  test("renders a distinct empty history state", async ({ page }) => {
    await installApiMock(page, {
      "/api/vulnerabilities/trends": (route) =>
        route.fulfill({ json: EMPTY_TRENDS }),
    });

    await page.goto("/dashboards");
    await page.getByText("История риска", { exact: true }).click();
    const history = page.locator(".risk-trend");
    await expect(history.locator(".vulnerability-empty")).toBeVisible();
    await expect(history.locator(".risk-trend__chart")).toHaveCount(0);
  });

  test("renders an error and can retry history independently", async ({
    page,
  }) => {
    let failHistory = true;
    await installApiMock(page, {
      "/api/vulnerabilities/trends": (route) =>
        failHistory
          ? route.fulfill({
              status: 503,
              json: {
                detail: {
                  code: "HISTORY_UNAVAILABLE",
                  operator_message: "History unavailable",
                  retryable: true,
                },
              },
            })
          : route.fulfill({ json: EMPTY_TRENDS }),
    });

    await page.goto("/dashboards");
    await page.getByText("История риска", { exact: true }).click();
    const history = page.locator(".risk-trend");
    const error = history.getByRole("alert");
    await expect(error).toContainText("History unavailable");

    failHistory = false;
    await error.locator("button").click();
    await expect(history.locator(".vulnerability-empty")).toBeVisible();
    await expect(error).toHaveCount(0);
  });
});

test("task search selects the linked row and browser history restores it", async ({
  page,
}) => {
  const task = (id) => ({ mp_task_id: id, name: "Task " + id, status: "idle" });
  await installApiMock(page, {
    "/api/scanner-tasks": (route) =>
      route.fulfill({ json: [task("alpha"), task("beta")] }),
    "/api/scanner-task-folders": (route) =>
      route.fulfill({
        json: {
          rows: [{ folder_id: "folder-1", name: "Linux", task_ids: ["alpha"] }],
        },
      }),
    "/api/search": (route) =>
      route.fulfill({
        json: {
          items: [
            {
              type: "task",
              id: "alpha",
              title: "Task alpha",
              href: "/tasks?task=alpha",
            },
          ],
        },
      }),
  });
  await page.goto("/tasks");
  await page.getByText("Task beta", { exact: true }).click();
  const info = page.locator(".task-inspector");
  await expect(info).toContainText("Task beta");
  await page.getByLabel("Глобальный поиск").fill("alpha");
  await page.locator(".global-search__item").click();
  await expect(page).toHaveURL(/tasks\?task=alpha$/);
  await expect(info).toContainText("Task alpha", { timeout: 3000 });
  await expect(page.locator("tr[aria-selected=true]")).toContainText(
    "Task alpha",
  );
  await expect(page.locator(".task-workspace-table")).not.toContainText(
    "Task beta",
  );
  await page.goBack();
  await expect(info).toContainText("Task beta");
  await page.goForward();
  await expect(info).toContainText("Task alpha");
  await page.goto("/tasks?task=gone");
  await expect(info).toContainText("Задача не найдена");
  await expect(info.getByRole("button", { name: "Запустить" })).toHaveCount(0);
});

test("task selection, results, and a new task are separate actions", async ({
  page,
}) => {
  await page.addInitScript(() =>
    localStorage.setItem("mpvm-client-theme", "dark"),
  );
  const pageErrors = [];
  const historyRequests = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  await installApiMock(page, {
    "/api/scanner-tasks": (route) =>
      route.fulfill({
        json: [
          {
            mp_task_id: "task-select-1",
            name: "Audit alpha",
            status: "finished",
            include_targets: ["10.1.1.1"],
            payload: {
              name: "Audit alpha",
              include: { targets: ["10.1.1.1"] },
            },
          },
        ],
      }),
    "/api/scanner-tasks/task-select-1/runs": (route) => {
      historyRequests.push("runs");
      return route.fulfill({
        json: {
          items: [
            {
              id: "run-e2e-1",
              status: "finished",
              startedAt: "2026-10-02T08:00:00Z",
              startedBy: {
                id: "user-e2e-1",
                login: "Administrator",
                firstName: null,
                lastName: null,
              },
            },
          ],
          has_more: false,
        },
      });
    },
    "/api/scanner-tasks/task-select-1/runs/run-e2e-1/jobs": (route) =>
      route.fulfill({
        json: {
          items: [
            {
              id: "job-e2e-1",
              status: "finished",
              targets: ["10.1.1.1"],
              profile: { name: "Unix Audit" },
            },
          ],
        },
      }),
  });
  await page.goto("/tasks");
  await page.getByText("Audit alpha", { exact: true }).first().click();
  const move = page.getByRole("checkbox", {
    name: /Выбрать Audit alpha для перемещения/,
  });
  await move.focus();
  await page.keyboard.press("Space");
  await expect(move).toBeChecked({ timeout: 3000 });
  await expect(page.getByText("Выбрано: 1")).toBeVisible();
  await page.keyboard.press("Space");
  await expect(move).not.toBeChecked();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(
    page.getByRole("heading", { name: "Audit alpha", exact: true }),
  ).toBeVisible();
  await expect(page.getByLabel("Название задачи")).toHaveCount(0);
  expect(historyRequests).toEqual([]);
  await page.getByRole("row", { name: /Audit alpha/ }).dblclick();
  await expect(
    page.getByRole("heading", { name: "Запуски", exact: true }),
  ).toBeVisible();
  await expect(page.getByText("Administrator", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("cell", { name: "10.1.1.1", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("cell", { name: "Unix Audit", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("navigation", { name: "Основная навигация" }),
  ).toBeVisible();
  expect(pageErrors).toEqual([]);
  await page.screenshot({
    path: "output/playwright/task-details-started-by.png",
    fullPage: true,
  });
  await page.getByRole("button", { name: "← К задачам", exact: true }).click();
  await page
    .getByRole("button", { name: "+ Создать задачу", exact: true })
    .click();
  await expect(page.getByLabel("Название задачи")).toHaveValue("");
  await expect(
    page.getByRole("button", { name: "Создать задачу", exact: true }),
  ).toBeVisible();
  expect((await page.evaluate(inspectDarkTheme)).problems).toEqual([]);
  await page.screenshot({
    path: "output/playwright/theme-audit/task-editor.png",
    fullPage: true,
  });
});

test("operation diagnostics shows a download failure and permits a retry", async ({
  page,
}) => {
  let attempts = 0;
  await installApiMock(page, {
    "/api/operations": (route) =>
      route.fulfill({ json: { rows: [OPERATION], total: 1 } }),
    "/api/operations/operation-e2e-001": (route) =>
      route.fulfill({ json: OPERATION }),
    "/api/operations/operation-e2e-001/diagnostics": (route) => {
      attempts += 1;
      if (attempts === 1)
        return route.fulfill({
          status: 503,
          json: {
            detail: {
              message: "Archive temporarily unavailable",
              retryable: true,
            },
          },
        });
      return route.fulfill({
        contentType: "application/zip",
        headers: {
          "content-disposition":
            'attachment; filename="operation-diagnostics.zip"',
        },
        body: Buffer.from("UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==", "base64"),
      });
    },
  });
  await page.goto("/operations");
  await page.getByRole("button", { name: "Открыть", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog
    .getByRole("button", { name: "Скачать диагностику", exact: true })
    .click();
  await expect(dialog.getByRole("alert")).toContainText(
    "Archive temporarily unavailable",
  );
  const downloadPromise = page.waitForEvent("download");
  await dialog
    .getByRole("button", { name: "Скачать диагностику", exact: true })
    .click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("operation-diagnostics.zip");
  expect(await download.failure()).toBeNull();
});

test("applied filters, results and host drilldown are readable on phones", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const item = {
    selector: "id:v-1",
    name: "Тестовая запись",
    severity: "high",
    affected_hosts: 1,
    findings: 1,
    passports: [{ internal_id: "p" }],
  };
  await installApiMock(page, {
    "/api/vulnerabilities": (r) =>
      r.fulfill({ json: { rows: [item], total: 1 } }),
    "/api/vulnerabilities/hosts": (r) =>
      r.fulfill({
        json: {
          rows: [
            { asset_id: "host-1", display_name: "Test host", finding_count: 1 },
          ],
          total: 1,
        },
      }),
  });
  await page.goto("/vulnerabilities?severity=high&applied=1");
  const row = page.getByRole("button", {
    name: /Показать хосты с уязвимостью Тестовая запись/,
  });
  await row.waitFor();
  await page.locator(".vulnerability-row-details summary").click();
  await row.click();
  await expect(page.getByText("Test host", { exact: true })).toBeVisible();
  for (const width of [320, 360, 390]) {
    await page.setViewportSize({ width, height: 800 });
    for (const table of await page
      .locator(".vulnerability-table-shell")
      .all()) {
      expect(
        await table.evaluate((el) => el.scrollWidth - el.clientWidth),
      ).toBeLessThanOrEqual(1);
    }
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(width + 1);
  }
});

test("vulnerability results wait for applied asset selection", async ({
  page,
}) => {
  const selections = [];
  await installApiMock(page, {
    "/api/asset-cards/local": (route) =>
      route.fulfill({
        json: {
          rows: [{ asset_id: "host-e2e-1", display_name: "Selected server" }],
          total: 1,
        },
      }),
    "/api/vulnerabilities/summary": (route, url) => {
      selections.push(url.searchParams.get("asset_id"));
      return route.fulfill({
        json: defaultApiResponse("/api/vulnerabilities/summary"),
      });
    },
  });
  await page.goto("/vulnerabilities");
  await expect(
    page.getByRole("button", { name: "Применить фильтры" }),
  ).toBeVisible();
  await expect(page.getByText("История риска", { exact: true })).toHaveCount(0);
  expect(selections).toEqual([]);
  await page.getByText("Ещё фильтры", { exact: true }).click();
  await page.getByLabel("Актив", { exact: true }).fill("host-e2e-1");
  await page.getByRole("button", { name: "Применить фильтры" }).click();
  await expect.poll(() => selections).toEqual(["host-e2e-1"]);
});

const ENGINEER_PRESET = {
  preset_id: "preset-win",
  name: "Windows. Аудит (WMI/RPC)",
  description: "Доменная учётка аудита, разовый запуск.",
  os_family: "windows",
  max_groups_per_task: 5,
  max_active_tasks: 3,
  trigger_parameters: null,
  is_active: true,
  version: 1,
  role_ids: [10],
  allowed_asset_groups: [
    { id: "g-servers", name: "Servers", path: "Root / Windows / Servers" },
    { id: "g-dc", name: "DC", path: "Root / Windows / DC" },
  ],
};

function engineerApiOverrides(created) {
  return {
    "/api/auth/me": (route) =>
      route.fulfill({
        json: {
          user: {
            id: 7,
            username: "win.eng",
            display_name: "Windows Engineer",
            role: "Инженер Windows",
            roles: [
              { id: 10, key: "engineer_windows", name: "Инженер Windows" },
            ],
            permissions: [
              "system.read",
              "task_presets.read",
              "tasks.team",
              "operations.read",
              "notifications.read",
              "notifications.manage",
              "diagnostics.write",
            ],
          },
        },
      }),
    "/api/task-presets": (route) =>
      route.fulfill({ json: { rows: [ENGINEER_PRESET] } }),
    "/api/team-tasks/folders": (route) => route.fulfill({ json: { rows: [] } }),
    "GET /api/team-tasks": (route) =>
      route.fulfill({ json: { rows: created.rows } }),
    "POST /api/team-tasks": async (route) => {
      created.request = route.request().postDataJSON();
      const task = {
        mp_task_id: "task-new",
        name: "Servers 2026-10-24",
        preset_name: ENGINEER_PRESET.name,
        preset_is_active: true,
        os_family: "windows",
        status: "created",
        created_by: "win.eng",
        preset_targets: created.request.targets,
        postprocess: {
          mp_run_id: "run-new",
          status: "processing",
          asset_count: 2,
          completed_count: 1,
          failed_count: 0,
        },
      };
      created.rows = [task];
      await route.fulfill({
        status: 201,
        json: { task, idempotent_replay: false },
      });
    },
    "POST /api/team-tasks/task-new/start": async (route) => {
      created.startRequests += 1;
      created.rows = created.rows.map((task) => ({
        ...task,
        status: "started",
      }));
      await route.fulfill({ json: { status: "started" } });
    },
    "/api/team-tasks/task-new/runs": (route) =>
      route.fulfill({
        json: { items: [{ id: "run-new", status: "running" }] },
      }),
    "/api/team-tasks/task-new/runs/run-new/jobs": (route) =>
      route.fulfill({
        json: {
          items: [
            { id: "job-1", status: "finished", errorStatus: "success" },
            { id: "job-2", status: "running" },
          ],
        },
      }),
  };
}

for (const width of [1440, 768, 390]) {
  test(`engineer creates and starts a preset task at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    const pageErrors = collectPageErrors(page);
    const created = { rows: [], request: null, startRequests: 0 };
    await installApiMock(page, engineerApiOverrides(created));

    await page.goto("/");
    await expectRoute(page, "/scans");
    await expect(page.locator('.nav a[href="/tasks"]')).toHaveCount(0);

    await page.getByRole("button", { name: "Создать задачу" }).click();
    const dialog = page.getByRole("dialog", { name: ENGINEER_PRESET.name });
    await dialog
      .getByLabel("IP-адреса, подсети и FQDN для сканирования")
      .fill("10.0.0.0/24, srv-01.corp.local");
    await dialog.getByLabel("Расписание").selectOption("Daily");
    await dialog.getByLabel(/Время запуска/).fill("18:30");
    await dialog.getByRole("button", { name: "Создать и запустить" }).click();

    await expect(dialog).toHaveCount(0);
    await expect(
      page.getByRole("cell", { name: /Servers 2026-10-24/ }),
    ).toBeVisible();
    await expect(page.getByText("1 из 2 заданий · 0 с ошибкой")).toBeVisible();
    await expect(
      page.getByText("Карточки обработаны 1 из 2 · ошибок 0"),
    ).toBeVisible();
    expect(created.request).toEqual({
      preset_id: "preset-win",
      targets: ["10.0.0.0/24", "srv-01.corp.local"],
      name: null,
      description: null,
      start_now: false,
      schedule: { type: "Daily", at_time: "18:30" },
    });
    expect(created.startRequests).toBe(1);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1,
    );
    expect(overflow).toBe(false);
    expect(pageErrors).toEqual([]);
  });
}

const PRESET_TEMPLATES = {
  rows: [
    {
      template_id: "windows-vulnerabilities",
      os_family: "windows",
      name: "Windows. Поиск уязвимостей",
      purpose:
        "Регулярный поиск уязвимостей: собирает только сведения об ОС и приложениях.",
      module: "Audit",
      profile_names: ["Windows Audit Vulnerabilities Discovery"],
      credential: "required",
      credential_hint:
        "Доменная учётная запись из группы локальных администраторов (WMI/RPC).",
      precheck_enabled: true,
      max_groups_per_task: 5,
      max_active_tasks: 3,
      notes: ["Не предназначен для узлов АСУ ТП."],
    },
    {
      template_id: "linux-audit",
      os_family: "linux",
      name: "Linux. Полный аудит",
      purpose:
        "Полная конфигурация ОС семейства Unix и установленного ПО для поиска уязвимостей и политик.",
      module: "Audit",
      profile_names: ["Unix SSH Audit"],
      credential: "required",
      credential_hint:
        "SSH-учётная запись с sudo: ALL=(ALL) ALL или sudo-обёртки из audit_sudo_wrappers.zip.",
      precheck_enabled: true,
      max_groups_per_task: 3,
      max_active_tasks: 2,
      notes: ["Узлы с ядром Linux 2.6.38 и ниже не будут добавлены."],
    },
  ],
  avoid: [
    {
      profile: "Unsafe PenTest",
      reason: "DoS-проверки могут сделать службы и узлы недоступными.",
    },
  ],
  docs_url:
    "https://help.ptsecurity.com/ru-RU/projects/vm/28.0/help/7723547531",
};

function presetAdminApiOverrides() {
  return {
    "/api/auth/me": (route) => {
      const response = defaultApiResponse("/api/auth/me");
      response.user.permissions.push(
        "task_presets.read",
        "task_presets.manage",
      );
      return route.fulfill({ json: response });
    },
    "/api/task-presets": (route) => route.fulfill({ json: { rows: [] } }),
    "/api/task-presets/templates": (route) =>
      route.fulfill({ json: PRESET_TEMPLATES }),
    "/api/auth/roles": (route) =>
      route.fulfill({
        json: {
          rows: [{ id: 11, key: "engineer_linux", name: "Инженер Linux" }],
        },
      }),
    "/api/task-presets/lookups": (route) =>
      route.fulfill({
        json: {
          scopes: [{ id: "scope-1", name: "Main" }],
          scanner_profiles: [{ id: "profile-unix", name: "Unix SSH Audit" }],
          credentials: [{ id: "cred-ssh", name: "ssh-audit" }],
          agents: [],
        },
      }),
    "/api/task-presets/asset-groups": (route) =>
      route.fulfill({
        json: {
          rows: [{ id: "g-linux", name: "Linux", path: "Root / Linux" }],
        },
      }),
    "POST /api/task-presets/from-template/linux-audit": (route) =>
      route.fulfill({
        json: {
          draft: {
            template_id: "linux-audit",
            name: "Linux. Полный аудит",
            description: "Полный аудит Linux по SSH.",
            os_family: "linux",
            scope_id: "scope-1",
            profile_id: "profile-unix",
            start_options: {
              precheck_enabled: true,
              precheck_profile_id: null,
            },
            allowed_asset_groups: [],
            max_groups_per_task: 3,
            max_active_tasks: 2,
            name_prefix: "[Audit][LNX]",
            role_ids: [11],
          },
          warnings: [
            "Профиль «Windows DC Audit» не найден в MP VM, подставлен «Microsoft Active Directory Audit».",
          ],
        },
      }),
  };
}

for (const width of [1440, 768, 390]) {
  test(`preset templates fit the admin page at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.addInitScript(() =>
      localStorage.setItem("mpvm-client-theme", "dark"),
    );
    const pageErrors = collectPageErrors(page);
    await installApiMock(page, presetAdminApiOverrides());

    await page.goto("/task-presets");
    await expectRoute(page, "/task-presets");
    await expect(
      page.getByRole("heading", { name: "Windows. Поиск уязвимостей" }),
    ).toBeVisible();
    expect(await page.evaluate(inspectDarkTheme, ".task-presets-page")).toEqual(
      { problems: [], overflow: false },
    );

    await page
      .getByRole("button", {
        name: "Создать пресет по шаблону «Linux. Полный аудит»",
      })
      .click();
    const hint = page.getByRole("note", { name: "Рекомендации шаблона" });
    await expect(hint).toContainText("Unix SSH Audit");
    await expect(page.getByLabel("Название", { exact: true })).toBeFocused();
    await expect(page.getByLabel("Профиль сканирования")).toHaveValue(
      "profile-unix",
    );
    expect(await page.evaluate(inspectDarkTheme, ".task-presets-page")).toEqual(
      { problems: [], overflow: false },
    );
    expect(pageErrors).toEqual([]);
  });
}
