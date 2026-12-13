import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { PassportCard } from "../features/passports/PassportCard.jsx";

const cve = "CVE-2099-1111";

it.each([
  ["csaf_microsoft", "Microsoft"],
  ["csaf_redhat", "Red Hat"],
  ["csaf_suse", "SUSE"],
  ["debian_tracker", "Debian Security Tracker"],
])("labels %s notices in the common passport", (source, label) => {
  render(<PassportCard row={{
    internal_id: "example",
    vendor_advisories: [{
      source, advisory_id: "notice:1", cves: [cve],
      detail: { title: "Test", releases: [] },
    }],
  }} />);
  fireEvent.click(screen.getByText(`${label} · notice:1`));
  expect(screen.getByText("Test")).toBeVisible();
  expect(screen.getByRole("link", { name: "Открыть запись CIRCL" })).toHaveAttribute(
    "href", "https://vulnerability.circl.lu/vuln/notice%3A1",
  );
});
const catalog = {
  cve,
  title: "Example",
  description: "Catalog description",
  solutions: ["Vendor guidance"],
  cvss: [{ version: "3.1", baseScore: 0 }],
  affected: [],
};

it.each(["circl", "wazuh-cti", "mpvm"])("shows %s notices in the shared passport", (source) => {
  render(
    <PassportCard
      row={{
        internal_id: `${source}:${cve}`,
        cves: [{ display_name: cve, url: "https://example.org/cve" }],
        raw_detail: { source, cves: [cve], description: "Original", score: 0 },
        circl: [catalog],
        osv_advisories: [{
          source: "osv_ubuntu",
          advisory_id: "USN-99999-1",
          cves: [cve],
          detail: {
            title: "Notice",
            releases: [
              { name: "Ubuntu:24.04:LTS", packages: 1 },
              { name: "Ubuntu:Pro:24.04:LTS", packages: 2 },
            ],
          },
        }],
      }}
    />,
  );
  expect(screen.getByText("Original")).toBeVisible();
  expect(screen.getByText("0")).toBeVisible();
  expect(screen.getByRole("link", { name: cve })).toBeVisible();
  expect(screen.getByText("Как исправить")).toBeVisible();
  fireEvent.click(screen.getByText(/Ubuntu · USN/));
  expect(screen.getByText("Ubuntu:24.04:LTS")).toBeVisible();
  expect(screen.getByText("Ubuntu:Pro:24.04:LTS")).toBeVisible();
  expect(screen.getByRole("link", { name: "Открыть запись CIRCL" })).toHaveAttribute(
    "href", "https://vulnerability.circl.lu/vuln/USN-99999-1",
  );
});
