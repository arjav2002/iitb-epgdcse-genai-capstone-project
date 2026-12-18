import {
  Wrench, Database, Brain, ClipboardCheck, ShieldAlert,
  GitBranch, LoaderCircle, ListTree, CheckCircle, XCircle
} from "lucide-react";

const ICONS = {
  tool: Wrench,
  memory: Database,
  "memory-store": Brain,
  review: ClipboardCheck,
  policy: ShieldAlert,
  guardrail: ShieldAlert,
  action: GitBranch,
  step: ListTree
};

function StatusIcon({ status }) {
  if (status === "running" || status === "waiting") {
    return <LoaderCircle size={14} className="spin" />;
  }
  if (["error", "blocked", "reject", "rejected"].includes(status)) {
    return <XCircle size={14} className="status-error" />;
  }
  if (["done", "success", "approve", "approved", "clear"].includes(status)) {
    return <CheckCircle size={14} className="status-ok" />;
  }
  return null;
}

function pretty(value, limit = 4000) {
  if (value == null) return "";
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

function Event({ item }) {
  const Icon = ICONS[item.kind] || ListTree;
  const title = (
    <span className="activity-title">
      <Icon size={15} className="activity-icon" />
      <span className="activity-text">{item.title}</span>
      <StatusIcon status={item.status} />
    </span>
  );

  if (!item.detail) {
    return <div className={`activity-item ${item.kind}`}>{title}</div>;
  }

  return (
    <details className={`activity-item ${item.kind}`}>
      <summary>{title}</summary>
      <pre className="activity-detail">{item.detail}</pre>
    </details>
  );
}

function Node({ item, number }) {
  const children = item.children || [];
  const hasOutput = item.output && Object.keys(item.output).length > 0;

  return (
    <details className="activity-item node">
      <summary>
        <span className="activity-title">
          <ListTree size={15} className="activity-icon" />
          <span className="activity-text">
            Step {number} · {item.title}
            {children.length > 0 && (
              <span className="activity-count"> · {children.length} event{children.length === 1 ? "" : "s"}</span>
            )}
          </span>
          <StatusIcon status={item.status} />
        </span>
      </summary>
      <div className="activity-children">
        {children.map((child) => <Event item={child} key={child.id} />)}
        {item.error && <pre className="activity-detail">{pretty(item.error)}</pre>}
        {hasOutput && (
          <details className="activity-item output">
            <summary>
              <span className="activity-title">
                <span className="activity-text">State update</span>
              </span>
            </summary>
            <pre className="activity-detail">{pretty(item.output)}</pre>
          </details>
        )}
        {!children.length && !hasOutput && !item.error && (
          <div className="activity-empty">
            {item.status === "running" ? "Running…" : "No state change."}
          </div>
        )}
      </div>
    </details>
  );
}

export default function ActivityFeed({ items, busy = false, title = "Live activity" }) {
  if (!items.length && !busy) return null;

  const steps = items.filter((item) => item.kind === "node").length;
  let number = 0;

  return (
    <div className="activity-panel">
      <div className="activity-heading">
        <strong>{title}</strong>
        <span>{steps} step{steps === 1 ? "" : "s"}</span>
      </div>

      <div className="activity-list">
        {items.map((item) => (
          item.kind === "node"
            ? <Node item={item} number={++number} key={item.id} />
            : <Event item={item} key={item.id} />
        ))}

        {busy && (
          <div className="activity-item waiting">
            <span className="activity-title">
              <LoaderCircle size={15} className="activity-icon spin" />
              <span className="activity-text">Waiting for the next workflow event…</span>
            </span>
          </div>
        )}
      </div>
    </div>
  );
}