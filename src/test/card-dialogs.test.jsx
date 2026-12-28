import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { api } from "../api/client.js";
import { AssetCardsPanel } from "../features/asset-cards/AssetCardsPanel.jsx";

vi.mock("../api/client.js", () => ({ api: vi.fn() }));
vi.mock("../features/asset-cards/AssetCardTable.jsx", () => ({
  AssetCardTable: ({ openLocalCard }) => (
    <button onClick={() => openLocalCard({ asset_id: "one" })}>Open</button>
  ),
}));
vi.mock("../features/asset-cards/AssetCard.jsx", () => ({
  AssetCard: ({ onOpenPassport }) => (
    <button onClick={() => onOpenPassport("first")}>Details</button>
  ),
  assetCardStats: () => ({}),
}));
vi.mock("../features/passports/PassportCard.jsx", () => ({
  PassportModal: ({ children, onClose, closeLabel }) => (
    <div>
      <button onClick={onClose}>{closeLabel}</button>
      {children}
    </div>
  ),
  PassportCard: ({ row }) => <span>{row.internal_id}</span>,
}));

it("cancels the passport read when returning to the asset", async () => {
  let signal;
  let finish;
  api.mockImplementation((path, options) => {
    if (path === "/api/vulnerability-passports/first") {
      signal = options?.signal;
      return new Promise((resolve) => {
        finish = resolve;
      });
    }
    return Promise.resolve({ rows: [], job: null });
  });
  const notify = vi.fn();
  render(
    <AssetCardsPanel
      defaults={{}}
      busy={{}}
      runBusy={(_, action) => action()}
      showAlert={notify}
      currentUser={{ permissions: ["asset_cards.read"] }}
    />,
  );
  fireEvent.click(screen.getByText("Open"));
  fireEvent.click(screen.getByText("Details"));
  await waitFor(() => expect(screen.getByText("first")).toBeTruthy());
  fireEvent.click(screen.getByText("Назад к активу"));
  await act(async () => {
    finish({ raw: {} });
  });
  expect(screen.queryByText("first")).toBeNull();
  expect(signal?.aborted).toBe(true);
  expect(notify).not.toHaveBeenCalled();
});
