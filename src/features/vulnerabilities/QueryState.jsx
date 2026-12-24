import { Button } from "../../shared/ui.jsx";

export function LoadingState({ label }) {
  return (
    <div className="vulnerability-loading" role="status">
      {label}
    </div>
  );
}

export function QueryError({ title, error, retryLabel, onRetry }) {
  return (
    <div className="vulnerability-error" role="alert">
      <div>
        <strong>{title}</strong>
        <span>
          {error?.operatorMessage || error?.message || "Повторите попытку."}
        </span>
      </div>
      <Button variant="secondary" onClick={() => onRetry()}>
        {retryLabel}
      </Button>
    </div>
  );
}

export function EmptyState({ children }) {
  return <div className="vulnerability-empty">{children}</div>;
}
