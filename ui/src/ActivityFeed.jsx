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

export default function ActivityFeed({ items, busy }) {
  if (!items.length && !busy) return null;

  return (
    <div className="activity-panel">
      <div className="activity-heading">
        <strong>Live activity</strong>
        <span>{items.length} event{items.length === 1 ? "" : "s"}</span>
      </div>

      <div className="activity-list">
        {items.map((item) => {
          const Icon = ICONS[item.kind] || ListTree;
          return (
            <div className={`activity-item ${item.kind}`} key={item.id}>
              <Icon size={15} className="activity-icon" />
              <div className="activity-body">
                <div className="activity-title">
                  <span>{item.title}</span>
                  <StatusIcon status={item.status} />
                </div>
                {item.detail && (
                  <pre className="activity-detail">{item.detail}</pre>
                )}
              </div>
            </div>
          );
        })}

        {busy && (
          <div className="activity-item waiting">
            <LoaderCircle size={15} className="activity-icon spin" />
            <div className="activity-body">
              <div className="activity-title">
                <span>Waiting for the next workflow event…</span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
