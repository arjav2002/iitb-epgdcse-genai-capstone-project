import { Fragment, useEffect, useRef, useState } from "react";
import {
  ShieldCheck, Plus, MessageSquare, Send, Bot, User,
  FileDown, FileSpreadsheet, CheckCircle, XCircle,
  Activity, LoaderCircle, ClipboardCheck, Archive, PanelLeftClose, PanelLeftOpen
} from "lucide-react";
import jsPDF from "jspdf";
import * as XLSX from "xlsx";
import {
  findAssistant,
  createThread,
  getThreadState,
  streamAssessment,
  closeAssessment,
  resumeAssessment,
  getReplay,
  resetReplay
} from "./langgraphApi";
import ActivityFeed from "./ActivityFeed";
import "./App.css";

const REVIEWER = "ui-reviewer";

function getValues(snapshot) {
  return snapshot?.values || {};
}

function getResult(snapshot) {
  return getValues(snapshot)?.result || {};
}

function getInterrupt(snapshot) {
  const candidates = [
    ...(snapshot?.tasks || []).flatMap((task) => task.interrupts || []),
    ...(snapshot?.interrupts || [])
  ];

  const interrupt = candidates[0];
  return interrupt?.value || interrupt || null;
}

function getActionReview(interrupt) {
  return interrupt?.action && interrupt?.payload_sha256 ? interrupt : null;
}

function getMemoryReview(interrupt) {
  return Array.isArray(interrupt?.action_requests) ? interrupt : null;
}

function readable(value) {
  if (value == null || value === "") return "Not available";
  if (typeof value === "string") return value;
  return JSON.stringify(value, null, 2);
}

function pretty(value, limit = 2000) {
  if (value == null) return "";
  const text = typeof value === "string"
    ? value
    : JSON.stringify(value, null, 2);
  if (text == null) return String(value);
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

function titleCase(value) {
  return String(value || "")
    .replace(/^manage_general_/, "General ")
    .replace(/_/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function describeCustom(data) {
  const status = data.status;
  const detail = (value) => (value == null ? "" : pretty(value));
  const isMemoryTool = /memory/i.test(data.name || "");
  const memoryKind = /search/i.test(data.name || "") ? "memory" : "memory-store";

  switch (data.type) {
    case "tool_call":
      return {
        kind: isMemoryTool ? memoryKind : "tool",
        title: `${isMemoryTool ? "Memory tool" : "Tool"} call · ${data.name}`,
        detail: detail(data.args),
        status: "running"
      };
    case "tool_result":
      return {
        kind: isMemoryTool ? memoryKind : "tool",
        title: `${isMemoryTool ? "Memory tool" : "Tool"} result · ${data.name}`,
        detail: detail(data.content),
        status
      };
    case "memory_fetch":
      return {
        kind: "memory",
        title: `Memory fetch · ${titleCase(data.scope)}`,
        detail: `${data.count ?? 0} item(s)${data.items?.length ? `\n\n${pretty(data.items)}` : ""}`,
        status: "done"
      };
    case "memory_store":
      return {
        kind: "memory-store",
        title: `Memory store · ${titleCase(data.scope)} · ${titleCase(data.action)}`,
        detail: pretty(data.changes || data.content || data.keys || `${data.count ?? 0} item(s)`),
        status: "done"
      };
    case "review_request":
      return {
        kind: "review",
        title: data.review === "memory"
          ? "Episodic memory review requested"
          : "Output review requested",
        detail: data.review === "memory"
          ? pretty(data.requests)
          : pretty({
            action: data.action,
            payload_sha256: data.payload_sha256,
            policy_notes: data.policy_notes,
            open_objections: data.open_objections
          }),
        status: "waiting"
      };
    case "review_decision":
      return {
        kind: "review",
        title: `Review decision · ${titleCase(data.review)} · ${titleCase(data.decision)}`,
        detail: pretty({ reviewer: data.reviewer, reason: data.reason }),
        status: data.decision
      };
    case "action":
      return {
        kind: "action",
        title: `Action · ${data.tool}`,
        detail: pretty({ violations: data.violations, result: data.result }),
        status
      };
    case "policy":
      return {
        kind: "policy",
        title: `Policy check · ${titleCase(data.status)}`,
        detail: pretty({ violations: data.violations, notes: data.notes }),
        status
      };
    case "guardrail":
      return {
        kind: "guardrail",
        title: `Guardrail · ${titleCase(data.stage)} · ${titleCase(data.status)}`,
        detail: [data.reason && `Scope: ${data.reason}`, pretty(data.findings)]
          .filter(Boolean)
          .join("\n"),
        status
      };
    case "progress":
      return {
        kind: "step",
        title: data.label || "Progress",
        detail: "",
        status
      };
    default:
      return {
        kind: "step",
        title: data.type || "Activity",
        detail: pretty(data),
        status
      };
  }
}

function App() {
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [threadId, setThreadId] = useState(null);
  const [snapshot, setSnapshot] = useState(null);
  const [activity, setActivity] = useState([]);
  const [error, setError] = useState("");
  const [rejectReason, setRejectReason] = useState("");
  const [memoryDecisions, setMemoryDecisions] = useState({});
  const [reviewing, setReviewing] = useState(false);
  const [closing, setClosing] = useState(false);

  const controllerRef = useRef(null);

  const values = getValues(snapshot);
  const result = getResult(snapshot);
  const interrupt = getInterrupt(snapshot);
  const actionReview = getActionReview(interrupt);
  const memoryReview = getMemoryReview(interrupt);
  const proposedAction = result.action || actionReview?.action;
  const status = values.status || snapshot?.status || "unknown";
  const busy = loading || reviewing || closing;

  const pushActivity = (entry) => {
    setActivity((previous) => [
      ...previous,
      {
        id: `${Date.now()}-${Math.random()}`,
        at: Date.now(),
        detail: "",
        status: "",
        ...entry
      }
    ].slice(-300));
  };

  const currentNodeRef = useRef(null);
  const activityRef = useRef([]);

  useEffect(() => {
    activityRef.current = activity;
  }, [activity]);

  const recordEvent = (eventName, data) => {
    if (eventName === "custom" && data && data.type) {
      const entry = {
        id: `${Date.now()}-${Math.random()}`,
        at: Date.now(),
        detail: "",
        status: "",
        ...describeCustom(data)
      };
      const nodeId = currentNodeRef.current;
      if (nodeId) {
        setActivity((previous) => previous.map((item) => (
          item.id === nodeId
            ? { ...item, children: [...item.children, entry] }
            : item
        )));
      } else {
        pushActivity(entry);
      }
      return;
    }

    // `tasks` gives one event when a graph node starts and one when it ends. Each node is one
    // step; the custom events between them are its children.
    if (eventName === "tasks" && data?.name) {
      const nodeId = `node-${data.id}`;
      const ended = "result" in data || "error" in data;

      if (!ended) {
        currentNodeRef.current = nodeId;
        setActivity((previous) => [
          ...previous,
          {
            id: nodeId,
            at: Date.now(),
            kind: "node",
            title: titleCase(data.name),
            status: "running",
            detail: "",
            children: [],
            output: null
          }
        ].slice(-300));
        return;
      }

      if (currentNodeRef.current === nodeId) currentNodeRef.current = null;
      const output = Array.isArray(data.result)
        ? Object.fromEntries(data.result.filter((pair) => Array.isArray(pair)))
        : data.result;
      const status = data.error
        ? "error"
        : data.interrupts?.length ? "waiting" : "done";
      setActivity((previous) => previous.map((item) => (
        item.id === nodeId
          ? {
              ...item,
              status,
              output,
              error: data.error || null,
              children: item.children.map((child) => (
                child.status === "running" ? { ...child, status: "done" } : child
              ))
            }
          : item
      )));
    }
  };

  const refreshSnapshot = async (id) => {
    const latest = await getThreadState(id);
    setSnapshot(latest);
    return latest;
  };

  const runStream = async (stream, id) => {
    currentNodeRef.current = null;
    for await (const event of stream) {
      recordEvent(event.event, event.data);

      if (event.event === "values" && event.data) {
        setSnapshot((previous) => ({
          ...(previous || {}),
          values: event.data
        }));
      }
    }

    return refreshSnapshot(id);
  };

  const sendMessage = async (text, fresh = false) => {
    const question = (typeof text === "string" ? text : input).trim();

    if (!question || busy) return;

    setError("");
    setInput("");
    setLoading(true);
    setActivity([]);
    setMemoryDecisions({});
    setMessages((previous) => [
      ...previous,
      { role: "user", text: question }
    ]);

    controllerRef.current = new AbortController();

    try {
      let activeThreadId = fresh ? null : threadId;

      if (!activeThreadId) {
        await findAssistant();
        const thread = await createThread();
        activeThreadId = thread.thread_id;
        setThreadId(activeThreadId);
      }

      const stream = streamAssessment(
        activeThreadId,
        question,
        controllerRef.current.signal
      );

      const latest = await runStream(stream, activeThreadId);
      const answer = getResult(latest).answer;

      setMessages((previous) => [
        ...previous,
        {
          role: "assistant",
          activity: activityRef.current,
          text: answer
            ? readable(answer)
            : "The assessment run finished. Review the activity and assessment details below."
        }
      ]);
    } catch (err) {
      if (err.name !== "AbortError") {
        setError(err.message || "Assessment failed.");
      }
    } finally {
      setLoading(false);
      controllerRef.current = null;
    }
  };

  const closeSession = async () => {
    if (!threadId || busy) return;

    setError("");
    setActivity([]);
    setMemoryDecisions({});
    setClosing(true);

    controllerRef.current = new AbortController();

    try {
      const stream = closeAssessment(
        threadId,
        controllerRef.current.signal
      );

      const latest = await runStream(stream, threadId);
      const pendingReview = Boolean(getInterrupt(latest));

      setMessages((previous) => [
        ...previous,
        {
          role: "assistant",
          activity: activityRef.current,
          text: pendingReview
            ? "Reflection finished. Review the proposed general-memory changes below."
            : "The session was closed and reflected on."
        }
      ]);
    } catch (err) {
      if (err.name !== "AbortError") {
        setError(err.message || "Closing the session failed.");
      }
    } finally {
      setClosing(false);
      controllerRef.current = null;
    }
  };

  const handleActionReview = async (decision) => {
    if (!actionReview?.payload_sha256) {
      setError("The review checkpoint or approval hash could not be found. Refresh the assessment state.");
      return;
    }

    setError("");
    setReviewing(true);
    setActivity([]);

    controllerRef.current = new AbortController();

    try {
      const reviewDecision = decision === "approve"
        ? {
            decision: "approve",
            payload_sha256: actionReview.payload_sha256,
            reviewer: REVIEWER
          }
        : {
            decision: "reject",
            reviewer: REVIEWER,
            reason: rejectReason.trim() || "Rejected by reviewer"
          };

      const stream = resumeAssessment(
        threadId,
        reviewDecision,
        controllerRef.current.signal
      );

      await runStream(stream, threadId);

      setMessages((previous) => [
        ...previous,
        {
          role: "assistant",
          activity: activityRef.current,
          text: decision === "approve"
            ? "The reviewer submitted approval."
            : "The reviewer submitted rejection."
        }
      ]);
    } catch (err) {
      if (err.name !== "AbortError") {
        setError(err.message || "Review submission failed.");
      }
    } finally {
      setReviewing(false);
      controllerRef.current = null;
    }
  };

  const handleMemoryReview = async () => {
    if (!memoryReview) return;

    const requests = memoryReview.action_requests || [];

    setError("");
    setReviewing(true);
    setActivity([]);

    controllerRef.current = new AbortController();

    try {
      const decisions = requests.map((_, index) => ({
        type: memoryDecisions[index] || "approve"
      }));

      const stream = resumeAssessment(
        threadId,
        { decisions },
        controllerRef.current.signal
      );

      await runStream(stream, threadId);
      setMemoryDecisions({});

      const approved = decisions.filter((item) => item.type === "approve").length;

      setMessages((previous) => [
        ...previous,
        {
          role: "assistant",
          activity: activityRef.current,
          text: `Memory review submitted: ${approved} of ${decisions.length} change(s) approved.`
        }
      ]);
    } catch (err) {
      if (err.name !== "AbortError") {
        setError(err.message || "Memory review submission failed.");
      }
    } finally {
      setReviewing(false);
      controllerRef.current = null;
    }
  };

  const newChat = () => {
    controllerRef.current?.abort();
    setMessages([]);
    setInput("");
    setThreadId(null);
    setSnapshot(null);
    setActivity([]);
    setError("");
    setRejectReason("");
    setMemoryDecisions({});
    setLoading(false);
    setReviewing(false);
    setClosing(false);
  };

  const [replay, setReplay] = useState(null);

  useEffect(() => {
    getReplay().then(setReplay);
  }, []);

  const playNext = async () => {
    const next = replay?.next;
    if (!next || busy) return;
    if (next.kind === "request") {
      if (next.new_thread) newChat();
      await sendMessage(next.text, next.new_thread);
    } else if (next.kind === "close") {
      await closeSession();
    } else {
      await handleMemoryReview();
    }
    setReplay(await getReplay());
  };

  const restartReplay = async () => {
    newChat();
    setReplay(await resetReplay());
  };

  const exportPDF = () => {
    const pdf = new jsPDF();
    const lines = [
      "CVE Intelligence Assessment",
      "",
      `Status: ${status}`,
      "",
      "Assessment Answer:",
      readable(result.answer),
      "",
      "Evidence:",
      readable(values.evidence),
      "",
      "Citations:",
      readable(result.citations),
      "",
      "Proposed Action:",
      readable(result.action),
      "",
      "Policy Notes:",
      readable(values.policy_notes),
      "",
      "Guardrail Findings:",
      readable(values.guardrail_findings)
    ];

    let y = 18;
    pdf.setFontSize(11);

    lines.forEach((line) => {
      const wrapped = pdf.splitTextToSize(line, 180);
      if (y + wrapped.length * 6 > 280) {
        pdf.addPage();
        y = 18;
      }
      pdf.text(wrapped, 15, y);
      y += wrapped.length * 6;
    });

    pdf.save("cve-assessment.pdf");
  };

  const exportExcel = () => {
    const workbook = XLSX.utils.book_new();
    const rows = [
      ["Field", "Value"],
      ["Status", status],
      ["Assessment", readable(result.answer)],
      ["Evidence", readable(values.evidence)],
      ["Citations", readable(result.citations)],
      ["Proposed Action", readable(result.action)],
      ["Policy Notes", readable(values.policy_notes)],
      ["Guardrail Findings", readable(values.guardrail_findings)]
    ];

    XLSX.utils.book_append_sheet(
      workbook,
      XLSX.utils.aoa_to_sheet(rows),
      "Assessment"
    );

    XLSX.writeFile(workbook, "cve-assessment.xlsx");
  };

  const renderAssessment = () => {
    if (!snapshot) return null;

    return (
      <div className="assessment">
        <div className="assessment-heading">
          <div>
            <span className="eyebrow">LIVE VULNERABILITY ASSESSMENT</span>
            <h2>Assessment Results</h2>
            <p>Thread: {threadId}</p>
          </div>
          <span className="severity">{status}</span>
        </div>

        <h3>Assessment Answer</h3>
        <p className="detail-text">{readable(result.answer)}</p>

        <h3>Evidence</h3>
        <p className="detail-text">{readable(values.evidence)}</p>

        <h3>Citations</h3>
        <p className="detail-text">{readable(result.citations)}</p>

        <h3>Proposed Action</h3>
        <p className="detail-text">{readable(proposedAction)}</p>

        <h3>Policy Notes</h3>
        <p className="detail-text">{readable(values.policy_notes)}</p>

        <h3>Guardrail Findings</h3>
        <p className="detail-text">{readable(values.guardrail_findings)}</p>

        <div className="export-row">
          <button className="export-button" onClick={exportPDF}>
            <FileDown size={17} /> Export PDF
          </button>
          <button className="export-button" onClick={exportExcel}>
            <FileSpreadsheet size={17} /> Export Excel
          </button>
        </div>
      </div>
    );
  };

  const renderReviews = () => (
    <>
      {actionReview && proposedAction && (
        <div className="approval-section">
          <div>
            <strong>Human approval required</strong>
            <p>Review the proposed action before proceeding.</p>
            <input
              type="text"
              value={rejectReason}
              onChange={(event) => setRejectReason(event.target.value)}
              placeholder="Reason for rejection (optional)"
            />
          </div>
          <div className="approval-actions">
            <button
              className="approve-button"
              onClick={() => handleActionReview("approve")}
              disabled={busy}
            >
              <CheckCircle size={16} /> Approve
            </button>
            <button
              className="reject-button"
              onClick={() => handleActionReview("reject")}
              disabled={busy}
            >
              <XCircle size={16} /> Reject
            </button>
          </div>
        </div>
      )}

      {memoryReview && (
        <div className="approval-section memory-review">
          <div className="memory-review-heading">
            <strong>Episodic memory review</strong>
            <p>
              Reflection proposed {memoryReview.action_requests.length} general-memory
              change(s). Approve or reject each one, then submit.
            </p>
          </div>
          <div className="memory-requests">
            {memoryReview.action_requests.map((request, index) => {
              const decision = memoryDecisions[index] || "approve";
              return (
                <div className={`memory-request ${decision}`} key={`${request.name}-${index}`}>
                  <div>
                    <strong>{titleCase(request.name)}</strong>
                    {request.description && <p>{request.description}</p>}
                    <pre className="request-args">{pretty(request.args)}</pre>
                  </div>
                  <div className="approval-actions">
                    <button
                      className={`approve-button ${decision === "approve" ? "selected" : ""}`}
                      onClick={() => setMemoryDecisions((previous) => ({
                        ...previous,
                        [index]: "approve"
                      }))}
                      disabled={busy}
                    >
                      <CheckCircle size={16} /> Approve
                    </button>
                    <button
                      className={`reject-button ${decision === "reject" ? "selected" : ""}`}
                      onClick={() => setMemoryDecisions((previous) => ({
                        ...previous,
                        [index]: "reject"
                      }))}
                      disabled={busy}
                    >
                      <XCircle size={16} /> Reject
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
          <button className="submit-review" onClick={handleMemoryReview} disabled={busy}>
            {reviewing
              ? <LoaderCircle size={16} />
              : <ClipboardCheck size={16} />}
            Submit memory review
          </button>
        </div>
      )}
    </>
  );

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? "" : "collapsed"}`}>
        <div className="brand">
          <ShieldCheck size={25} />
          <span className="label">CVE Assistant</span>
          <button
            className="icon-button sidebar-toggle"
            aria-label={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
            title={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
            onClick={() => setSidebarOpen(!sidebarOpen)}
          >
            {sidebarOpen ? <PanelLeftClose size={19} /> : <PanelLeftOpen size={19} />}
          </button>
        </div>

        <button className="new-chat" onClick={newChat} title="New assessment">
          <Plus size={18} /> <span className="label">New assessment</span>
        </button>

        <p className="sidebar-label label">YOUR WORKSPACE</p>
        <div className="history-item" title="CVE Intelligence">
          <MessageSquare size={16} /> <span className="label">CVE Intelligence</span>
        </div>

        <div className="sidebar-footer" title="Governed Security Assistant">
          <Activity size={17} /> <span className="label">Governed Security Assistant</span>
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <span>New CVE Assessment</span>
          <button
            className="close-session"
            onClick={closeSession}
            disabled={!threadId || busy}
          >
            <Archive size={15} /> Close session
          </button>
          <span className="online-status">
            ● {busy ? "Running" : "Ready"}
          </span>
        </header>

        {replay && (
          <div className="replay-bar">
            <span>
              Replay of {replay.files.join(", ")} · step {replay.position} of{" "}
              {replay.steps.length}
              {replay.next
                ? ` · next: ${replay.next.kind}${replay.next.text ? ` "${replay.next.text}"` : ""}`
                : " · finished"}
            </span>
            <button onClick={playNext} disabled={!replay.next || busy}>
              Play next step
            </button>
            <button onClick={restartReplay} disabled={busy}>
              Restart
            </button>
          </div>
        )}

        <div className="workspace">
        <div className="chat-column">
        <section className="chat-area">
          {error && <div className="error-message">{error}</div>}

          {messages.length === 0 ? (
            <div className="welcome">
              <div className="welcome-icon">
                <ShieldCheck size={35} />
              </div>
              <h1>How can I help secure your products?</h1>
              <p>
                Enter a CVE ID or ask a question to begin a vulnerability
                assessment.
              </p>
              <button
                className="suggestion"
                onClick={() => setInput("Assess CVE-2021-44228")}
              >
                <span>Assess CVE-2021-44228</span>
                <span>→</span>
              </button>
            </div>
          ) : (
            <div className="messages">
              {messages.map((message, index) => (
                <Fragment key={index}>
                  {message.activity?.length > 0 && (
                    <ActivityFeed items={message.activity} title="Run activity" />
                  )}
                  <div className={`message ${message.role}`}>
                    <div className="message-avatar">
                      {message.role === "user"
                        ? <User size={19} />
                        : <Bot size={19} />}
                    </div>
                    <div className="message-content">
                      {message.text}
                    </div>
                  </div>
                </Fragment>
              ))}

              {busy && <ActivityFeed items={activity} busy />}

              {renderReviews()}

              {busy && (
                <div className="loading-text">
                  <LoaderCircle size={16} /> Processing with LangGraph...
                </div>
              )}
            </div>
          )}
        </section>

        <footer className="composer-area">
          <div className="composer">
            <input
              value={input}
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={(event) => event.key === "Enter" && sendMessage()}
              placeholder="Enter CVE ID or ask a question..."
              disabled={busy}
            />
            <button
              aria-label="Send"
              onClick={sendMessage}
              disabled={!input.trim() || busy}
            >
              <Send size={19} />
            </button>
          </div>
          <p>
            AI-generated assessments require evidence review and human approval.
          </p>
        </footer>
        </div>

        {snapshot && !busy && (
          <aside className="assessment-panel">{renderAssessment()}</aside>
        )}
        </div>
      </main>
    </div>
  );
}

export default App;
