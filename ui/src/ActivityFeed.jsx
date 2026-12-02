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

function messageLines(messages) {
  return messages.map((message) => {
    const fields = message?.kwargs || message || {};
    const type = Array.isArray(message?.id) ? message.id.at(-1) : fields.type;
    const calls = (fields.tool_calls || []).map((call) => call.name).join(", ");
    const content = typeof fields.content === "string"
      ? fields.content
      : JSON.stringify(fields.content);
    return `${type}${fields.name ? ` (${fields.name})` : ""}${calls ? ` → ${calls}` : ""}: ${content}`;
  }).join("\n\n");
}

function outputText(key, value) {
  if (key === "messages" && Array.isArray(value)) return pretty(messageLines(value), 8000);
  return pretty(value, 8000);
}

function preview(key, value) {
  if (value == null || value === "") return "empty";
  if (key === "messages" && Array.isArray(value)) return `${value.length} message(s)`;
  if (typeof value === "object" && !Array.isArray(value) && typeof value.answer === "string") {
    return value.answer;
  }
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return text.length > 140 ? `${text.slice(0, 140)}…` : text;
}

function Output({ name, value }) {
  return (
    <details className="activity-item output">
      <summary>
        <span className="activity-title">
          <span className="activity-text">
            <span className="output-key">{name}</span>
            <span className="output-preview"> {preview(name, value)}</span>
          </span>
        </span>
      </summary>
      <pre className="activity-detail">{outputText(name, value)}</pre>
    </details>
  );
}

function Node({ item, number }) {
  const children = item.children || [];
  const outputs = item.output && typeof item.output === "object"
    ? Object.entries(item.output)
    : [];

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
        {outputs.length > 0 && <div className="output-heading">Node output</div>}
        {outputs.map(([name, value]) => <Output name={name} value={value} key={name} />)}
        {!children.length && !outputs.length && !item.error && (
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