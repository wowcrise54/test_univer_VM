import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AssetVulnerabilityFindingRow } from "../features/asset-cards/AssetVulnerabilityTable.jsx";

it.each([
  ["docker_kb", "ключ паспорта образа", "unknown", "версия не проверена"],
  ["bdu_product", "БДУ и продукт", "confirmed", "версия подтверждена"],
  ["cve_product", "CVE и продукт", "release", "выпуск совпадает"],
])("shows the evidence for %s", (method, label, version, status) => {
  const passport = {
    internal_id: "product",
    match_method: method,
    match_confidence: "high",
    version_status: version,
  };
  const open = vi.fn();
  render(
    <table>
      <tbody>
        <AssetVulnerabilityFindingRow
          finding={{
            name: "Finding",
            passports: [
              { internal_id: "generic", match_method: "cve_generic" },
              passport,
            ],
          }}
          onOpenPassport={open}
        />
      </tbody>
    </table>,
  );
  expect(screen.getByText(label)).toBeVisible();
  expect(screen.getByText(`Уверенность высокая · ${status}`)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Открыть паспорт" }));
  expect(open).toHaveBeenCalledWith(passport);
});

it("labels the inferred CVE separately from the original scan", () => {
  const passport = {
    internal_id: "chrome",
    match_method: "inferred_cve_product",
    match_confidence: "medium",
    inferred_cve: "CVE-2026-12345",
  };
  render(
    <table>
      <tbody>
        <AssetVulnerabilityFindingRow
          finding={{ passports: [passport] }}
          onOpenPassport={vi.fn()}
        />
      </tbody>
    </table>,
  );
  expect(screen.getByText("CVE по другим карточкам и продукт")).toBeVisible();
  expect(screen.getByRole("button", { name: "CVE-2026-12345" })).toBeVisible();
});
