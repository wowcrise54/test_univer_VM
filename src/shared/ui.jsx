import { useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "details > summary",
  "[tabindex]:not([tabindex='-1'])",
].join(",");

function topLevelElement(element) {
  let current = element;
  while (current?.parentElement && current.parentElement !== document.body) {
    current = current.parentElement;
  }
  return current;
}

// Each modal is portalled to the body. Keep one snapshot of the page, even
// when navigating away unmounts multiple dialogs in parent-first order.
const dialogs = [];
const background = new Map();
let originalOverflow = "";

function syncDialogBackground() {
  const top = dialogs.at(-1);
  const modalRoot = top && topLevelElement(top);
  for (const [element, state] of background) {
    if (top && element !== modalRoot && element.isConnected) continue;
    element.inert = state.inert;
    if (state.ariaHidden === null) element.removeAttribute("aria-hidden");
    else element.setAttribute("aria-hidden", state.ariaHidden);
    background.delete(element);
  }
  document.body.style.overflow = top ? "hidden" : originalOverflow;
  if (!top) return;
  for (const element of document.body.children) {
    if (element === modalRoot || background.has(element)) continue;
    background.set(element, {
      inert: Boolean(element.inert),
      ariaHidden: element.getAttribute("aria-hidden"),
    });
    element.inert = true;
    element.setAttribute("aria-hidden", "true");
  }
}

function dialogControls(dialog) {
  return Array.from(dialog.querySelectorAll(FOCUSABLE_SELECTOR)).filter(
    (node) =>
      node.tabIndex >= 0 &&
      !node.matches(":disabled") &&
      !node.closest('[hidden], [inert], [aria-hidden="true"]') &&
      !node.matches(
        "details:not([open]) > :not(summary), details:not([open]) > :not(summary) *",
      ) &&
      window.getComputedStyle(node).visibility !== "hidden" &&
      window.getComputedStyle(node).display !== "none",
  );
}

export function useDialogAccessibility(open, onClose, restoreFocusTo = null) {
  const dialogRef = useRef(null);
  const closeRef = useRef(onClose);

  useEffect(() => {
    closeRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!open || typeof document === "undefined") return undefined;
    const dialog = dialogRef.current;
    if (!dialog) return undefined;

    const previousFocus = document.activeElement;
    const requestedRestore =
      typeof restoreFocusTo === "function"
        ? restoreFocusTo()
        : restoreFocusTo?.current || restoreFocusTo;
    if (!dialogs.length) originalOverflow = document.body.style.overflow;
    dialogs.push(dialog);
    syncDialogBackground();

    const focusFirst = () => {
      if (dialogs.at(-1) !== dialog || dialog.contains(document.activeElement))
        return;
      const target =
        dialog.querySelector("[autofocus]") ||
        dialogControls(dialog)[0] ||
        dialog;
      target.focus({ preventScroll: true });
    };
    const frame = window.requestAnimationFrame(focusFirst);

    const onKeyDown = (event) => {
      if (dialogs.at(-1) !== dialog || event.defaultPrevented) return;
      if (event.key === "Escape") {
        event.preventDefault();
        if (!event.repeat) closeRef.current?.();
        return;
      }
      if (event.key !== "Tab") return;
      const focusable = dialogControls(dialog);
      if (!focusable.length) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable.at(-1);
      if (!focusable.includes(document.activeElement)) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      } else if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown);
    return () => {
      window.cancelAnimationFrame(frame);
      document.removeEventListener("keydown", onKeyDown);
      const wasTop = dialogs.at(-1) === dialog;
      dialogs.splice(dialogs.indexOf(dialog), 1);
      syncDialogBackground();
      if (!wasTop) return;
      const focusTarget =
        requestedRestore instanceof HTMLElement && requestedRestore.isConnected
          ? requestedRestore
          : previousFocus;
      const parent = dialogs.at(-1);
      if (parent && !parent.contains(focusTarget)) {
        (dialogControls(parent)[0] || parent).focus({ preventScroll: true });
      } else if (
        focusTarget instanceof HTMLElement &&
        focusTarget.isConnected
      ) {
        focusTarget.focus({ preventScroll: true });
      }
    };
  }, [open, restoreFocusTo]);

  return dialogRef;
}

export function Button({
  children,
  variant = "primary",
  busy = false,
  disabled = false,
  onClick,
  type = "button",
  className = "",
  ...props
}) {
  const pendingRef = useRef(false);
  const blocked = Boolean(busy || disabled);

  const handleClick = (event) => {
    if (blocked || pendingRef.current) {
      event.preventDefault();
      return;
    }
    const result = onClick?.(event);
    if (result && typeof result.then === "function") {
      pendingRef.current = true;
      Promise.resolve(result).then(
        () => {
          pendingRef.current = false;
        },
        () => {
          pendingRef.current = false;
        },
      );
    }
  };

  return (
    <button
      {...props}
      className={`button ${variant} ${className}`.trim()}
      type={type}
      disabled={blocked}
      aria-busy={busy ? "true" : undefined}
      onClick={handleClick}
    >
      {busy ? <span className="button__spinner" aria-hidden="true" /> : null}
      {children}
    </button>
  );
}

export function Field({ label, children, wide }) {
  return (
    <label className={wide ? "field field--wide" : "field"}>
      <span>{label}</span>
      {children}
    </label>
  );
}

export function Toggle({ label, checked, onChange }) {
  return (
    <label className="toggle">
      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
      />
      <span>{label}</span>
    </label>
  );
}

/**
 * A panel without a title belongs to the page heading: it only renders its
 * actions row and is labelled by the workspace H1.
 */
export function Panel({
  id,
  title,
  action,
  children,
  className = "",
  ...props
}) {
  const labelledBy =
    !title && !props["aria-label"] && !props["aria-labelledby"]
      ? { "aria-labelledby": "workspace-title" }
      : {};
  return (
    <section
      id={id}
      className={`panel ${className}`}
      {...labelledBy}
      {...props}
    >
      {title || action ? (
        <div
          className={`panel__header${title ? "" : " panel__header--actions"}`}
        >
          {title ? (
            <div>
              <h2>{title}</h2>
            </div>
          ) : null}
          {action ? <div className="panel__action">{action}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export function Disclosure({
  title,
  meta,
  defaultOpen = false,
  children,
  className = "",
  onToggle,
  ...props
}) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <details
      {...props}
      className={`disclosure ${className}`.trim()}
      open={open}
      onToggle={(event) => {
        setOpen(event.currentTarget.open);
        onToggle?.(event);
      }}
    >
      <summary>
        <span className="disclosure__label">
          <strong>{title}</strong>
        </span>
        {meta ? <span className="disclosure__meta">{meta}</span> : null}
        <span className="disclosure__chevron" aria-hidden="true">
          {open ? "−" : "+"}
        </span>
      </summary>
      <div className="disclosure__content">{children}</div>
    </details>
  );
}

export function ActionMenu({
  label = "Ещё",
  children,
  className = "",
  align = "end",
}) {
  const [open, setOpen] = useState(false);
  const summaryRef = useRef(null);
  const menuRef = useRef(null);
  useEffect(() => {
    if (!open) return;
    const dismissOutside = (event) => {
      if (!menuRef.current?.contains(event.target)) setOpen(false);
    };
    document.addEventListener("pointerdown", dismissOutside);
    document.addEventListener("focusin", dismissOutside);
    return () => {
      document.removeEventListener("pointerdown", dismissOutside);
      document.removeEventListener("focusin", dismissOutside);
    };
  }, [open]);
  function dismiss() {
    setOpen(false);
    summaryRef.current?.focus({ preventScroll: true });
  }

  return (
    <details
      ref={menuRef}
      className={`action-menu action-menu--${align} ${className}`.trim()}
      open={open}
      onKeyDown={(event) => {
        if (open && event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          dismiss();
        }
      }}
    >
      <summary
        ref={summaryRef}
        onClick={(event) => {
          event.preventDefault();
          setOpen((value) => !value);
        }}
      >
        {label}
      </summary>
      <div
        className="action-menu__content"
        onClick={(event) => {
          if (!event.target.closest("button, a")) return;
          dismiss();
        }}
      >
        {children}
      </div>
    </details>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  impact = [],
  confirmLabel = "Подтвердить",
  confirmDisabled = false,
  requireText = "",
  requireHint = "для подтверждения",
  busy,
  onConfirm,
  onClose,
}) {
  const [typed, setTyped] = useState("");
  const titleId = useId();
  const descriptionId = useId();
  const dialogRef = useDialogAccessibility(open, busy ? undefined : onClose);

  useEffect(() => {
    if (open) setTyped("");
  }, [open]);
  if (!open) return null;
  const allowed = !requireText || typed === requireText;
  const dialog = (
    <div
      className="confirm-overlay"
      role="presentation"
      onMouseDown={(event) => {
        if (!busy && event.target === event.currentTarget) onClose?.();
      }}
    >
      <section
        ref={dialogRef}
        className="confirm-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descriptionId : undefined}
        tabIndex={-1}
      >
        <h2 id={titleId}>{title}</h2>
        {description ? <p id={descriptionId}>{description}</p> : null}
        {impact.length ? (
          <ul>
            {impact.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        ) : null}
        {requireText ? (
          <label className="field">
            <span>
              Введите <code>{requireText}</code>, {requireHint}
            </span>
            <input
              value={typed}
              onChange={(event) => setTyped(event.target.value)}
              autoFocus
            />
          </label>
        ) : null}
        <div className="confirm-dialog__actions">
          <Button variant="secondary" disabled={busy} onClick={onClose}>
            Отмена
          </Button>
          <Button
            variant="danger"
            disabled={!allowed || confirmDisabled}
            busy={busy}
            onClick={onConfirm}
          >
            {confirmLabel}
          </Button>
        </div>
      </section>
    </div>
  );
  return typeof document === "undefined"
    ? dialog
    : createPortal(dialog, document.body);
}

/** Keeps the head and tail of a long identifier: `3f2a9c1e…7b4d`. */
export function shortenId(value, head = 8, tail = 4) {
  const text = String(value ?? "");
  return text.length > head + tail + 1
    ? `${text.slice(0, head)}…${text.slice(-tail)}`
    : text;
}

async function writeClipboard(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "");
  field.style.position = "fixed";
  field.style.opacity = "0";
  document.body.appendChild(field);
  field.select();
  try {
    if (!document.execCommand("copy")) throw new Error("copy rejected");
  } finally {
    field.remove();
  }
}

/** A long identifier shown in short form; a click copies the full value. */
export function CopyableId({ value, label = "ID", head = 8, tail = 4 }) {
  const [state, setState] = useState("idle");
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);
  const text = String(value ?? "");
  if (!text) return <span>—</span>;

  const copy = async (event) => {
    event.stopPropagation();
    try {
      await writeClipboard(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 1800);
  };

  return (
    <button
      type="button"
      className="copyable-id"
      title={`${text}\nНажмите, чтобы скопировать`}
      aria-label={`Скопировать ${label}: ${text}`}
      onClick={copy}
    >
      <code>{shortenId(text, head, tail)}</code>
      <span className="copyable-id__state" role="status">
        {state === "copied"
          ? "Скопировано"
          : state === "failed"
            ? "Не удалось"
            : ""}
      </span>
    </button>
  );
}

/** "Обновлено в 12:03" for cached dashboard data; flags a snapshot being refreshed. */
export function SnapshotStamp({ snapshot }) {
  if (!snapshot?.generated_at) return null;
  const date = new Date(snapshot.generated_at);
  if (Number.isNaN(date.getTime())) return null;
  const time = new Intl.DateTimeFormat("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(date);
  return (
    <small
      className={`snapshot-stamp${snapshot.stale ? " is-stale" : ""}`}
      title="Значения берутся из кеша сервера и пересчитываются в фоне"
    >
      Обновлено в {time}
      {snapshot.stale ? " · пересчитывается" : ""}
    </small>
  );
}
