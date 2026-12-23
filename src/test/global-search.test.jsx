import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { GlobalSearch } from "../app/layout.jsx";
import { api } from "../api/client.js";

vi.mock("../api/client.js", () => ({ api: vi.fn() }));
const asset = {
  type: "asset",
  id: "x&y",
  title: "Host",
  href: "/asset-cards/x&y",
};
beforeEach(() => {
  window.history.replaceState({}, "", "/");
  api.mockReset();
});
function start() {
  render(
    <GlobalSearch
      permissions={new Set(["asset_cards.read", "passports.read"])}
    />,
  );
  const input = screen.getByLabelText("Глобальный поиск");
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: "host" } });
  return input;
}
it("uses the same encoded asset link for Enter and click and ignores stale hits", async () => {
  api.mockResolvedValue({ items: [asset] });
  const input = start();
  expect(await screen.findByText("Host")).toBeInTheDocument();
  expect(screen.getByRole("link")).toHaveAttribute(
    "href",
    "/asset-cards?asset=x%26y",
  );
  fireEvent.change(input, { target: { value: "other" } });
  fireEvent.keyDown(input, { key: "Enter" });
  expect(window.location.pathname).toBe("/");
  await screen.findByText("Host");
  fireEvent.keyDown(input, { key: "Enter" });
  expect(window.location.search).toBe("?asset=x%26y");
});
it("pages in both directions and resets the cursor on category changes", async () => {
  api.mockImplementation(async (path) => {
    const params = new URL(path, location.origin).searchParams;
    if (params.get("type") === "passport") return { items: [] };
    if (params.get("cursor") === "abc")
      return { items: [{ ...asset, title: "Next" }] };
    return { items: [asset], next_cursor: "abc" };
  });
  start();
  fireEvent.click(await screen.findByLabelText("Следующая страница"));
  await screen.findByText("Next");
  fireEvent.click(screen.getByLabelText("Предыдущая страница"));
  await screen.findByText("Host");
  fireEvent.change(screen.getByLabelText("Категория поиска"), {
    target: { value: "passport" },
  });
  await screen.findByText("Ничего не найдено");
  expect(api.mock.calls.at(-1)[0]).not.toContain("cursor");
});
