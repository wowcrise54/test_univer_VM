import { useState } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it } from "vitest";
import { PassportModal } from "../features/passports/PassportCard.jsx";

function NestedDialogs() {
  const [asset, setAsset] = useState(false);
  const [passport, setPassport] = useState(false);
  return (
    <>
      <button onClick={() => setAsset(true)}>Актив</button>
      {asset && (
        <PassportModal title="Карточка" onClose={() => setAsset(false)}>
          <button onClick={() => setPassport(true)}>CVE</button>
        </PassportModal>
      )}
      {passport && (
        <PassportModal title="Паспорт" onClose={() => setPassport(false)}>
          <button>Детали</button>
        </PassportModal>
      )}
    </>
  );
}

async function openBoth() {
  const trigger = screen.getByText("Актив");
  trigger.focus();
  fireEvent.click(trigger);
  await waitFor(() => expect(screen.getByText("Закрыть")).toHaveFocus());
  const link = screen.getByText("CVE");
  link.focus();
  fireEvent.click(link);
  await waitFor(() =>
    expect(screen.getAllByText("Закрыть").at(-1)).toHaveFocus(),
  );
  return { link, trigger };
}

it("closes only the top dialog and restores focus and scrolling in order", async () => {
  const initial = document.body.style.overflow;
  const { container } = render(<NestedDialogs />);
  const { link, trigger } = await openBoth();
  expect(container.inert).toBe(true);
  fireEvent.keyDown(document.activeElement, { key: "Escape" });
  expect(screen.getByRole("dialog", { name: "Карточка" })).toBeVisible();
  expect(screen.queryByText("Детали")).toBeNull();
  expect(link).toHaveFocus();
  expect(container.inert).toBe(true);
  fireEvent.keyDown(link, { key: "Escape" });
  expect(trigger).toHaveFocus();
  expect(container.inert).toBe(false);
  expect(document.body.style.overflow).toBe(initial);
});

it("restores the original background even when both layers unmount at once", async () => {
  const original = document.body.style.overflow;
  const { container, rerender } = render(<NestedDialogs />);
  container.setAttribute("aria-hidden", "false");
  await openBoth();
  rerender(<p>Другой раздел</p>);
  expect(container.inert).toBe(false);
  expect(container).toHaveAttribute("aria-hidden", "false");
  expect(document.body.style.overflow).toBe(original);
});
