
import { useState } from "react";
import {
  ShieldCheck, Plus, MessageSquare, Send, Bot, User,
  FileDown, FileSpreadsheet, CheckCircle, XCircle,
  Menu, Activity
} from "lucide-react";
import jsPDF from "jspdf";
import * as XLSX from "xlsx";
import "./App.css";

const sampleAssessment = {
  cve: "CVE-2021-44228",
  name: "Apache Log4j Remote Code Execution",
  severity: "Critical",
  cvss: "10.0",
  exposure: "Potential exposure",
  affectedAssets: [
    { asset: "Finance ERP", product: "Log4j Core", version: "2.14.1" },
    { asset: "Payment Service", product: "Log4j Core", version: "2.14.1" },
    { asset: "Customer Portal", product: "Log4j Core", version: "2.14.1" }
  ],
  recommendation:
    "Upgrade affected Log4j versions to a secure supported version. Perform a staged rollout with health checks and rollback readiness.",
  businessImpact:
    "Finance ERP is business critical. Schedule remediation with the service owner and maintain minimum healthy replicas.",
  status: "Awaiting human approval"
};

function App() {
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [approved, setApproved] = useState(null);
  const [sidebarOpen, setSidebarOpen] = useState(true);

  const assessment = sampleAssessment;

  const sendMessage = () => {
    if (!input.trim() || loading) return;

    const question = input.trim();
    setMessages((previous) => [
      ...previous,
      { role: "user", text: question }
    ]);
    setInput("");
    setLoading(true);

    setTimeout(() => {
      setMessages((previous) => [
        ...previous,
        { role: "assistant", text: "assessment" }
      ]);
      setLoading(false);
    }, 700);
  };

  const newChat = () => {
    setMessages([]);
    setApproved(null);
  };

  const exportPDF = () => {
    const pdf = new jsPDF();
    let y = 20;

    pdf.setFontSize(19);
    pdf.text("CVE Intelligence Assessment", 15, y);
    y += 15;

    pdf.setFontSize(12);
    const lines = [
      `CVE: ${assessment.cve}`,
      `Vulnerability: ${assessment.name}`,
      `Severity: ${assessment.severity}`,
      `CVSS Score: ${assessment.cvss}`,
      `Exposure: ${assessment.exposure}`,
      "",
      "Affected Assets:",
      ...assessment.affectedAssets.map(
        (asset) => `${asset.asset} - ${asset.product} ${asset.version}`
      ),
      "",
      "Business Impact:",
      assessment.businessImpact,
      "",
      "Recommended Remediation:",
      assessment.recommendation,
      "",
      `Approval Status: ${approved === true ? "Approved" : approved === false ? "Rejected" : assessment.status}`
    ];

    lines.forEach((line) => {
      const wrapped = pdf.splitTextToSize(line, 180);
      if (y + wrapped.length * 7 > 275) {
        pdf.addPage();
        y = 20;
      }
      pdf.text(wrapped, 15, y);
      y += wrapped.length * 7;
    });

    pdf.save(`${assessment.cve}-assessment.pdf`);
  };

  const exportExcel = () => {
    const workbook = XLSX.utils.book_new();

    const summary = [
      ["Field", "Assessment"],
      ["CVE", assessment.cve],
      ["Vulnerability", assessment.name],
      ["Severity", assessment.severity],
      ["CVSS", assessment.cvss],
      ["Exposure", assessment.exposure],
      ["Business Impact", assessment.businessImpact],
      ["Recommendation", assessment.recommendation],
      ["Approval Status", approved === true ? "Approved" : approved === false ? "Rejected" : assessment.status]
    ];

    const assets = [
      ["Asset", "Product", "Installed Version"],
      ...assessment.affectedAssets.map((item) => [
        item.asset, item.product, item.version
      ])
    ];

    XLSX.utils.book_append_sheet(
      workbook, XLSX.utils.aoa_to_sheet(summary), "CVE Summary"
    );
    XLSX.utils.book_append_sheet(
      workbook, XLSX.utils.aoa_to_sheet(assets), "Affected Assets"
    );

    XLSX.writeFile(workbook, `${assessment.cve}-assessment.xlsx`);
  };

  const handleApproval = (value) => setApproved(value);

  const renderAssessment = () => (
    <div className="assessment">
      <div className="assessment-heading">
        <div>
          <span className="eyebrow">VULNERABILITY ASSESSMENT</span>
          <h2>{assessment.cve}</h2>
          <p>{assessment.name}</p>
        </div>
        <span className="severity">{assessment.severity}</span>
      </div>

      <div className="metric-grid">
        <div className="metric">
          <span>CVSS Score</span>
          <strong>{assessment.cvss}</strong>
        </div>
        <div className="metric">
          <span>Exposure</span>
          <strong className="warning-text">{assessment.exposure}</strong>
        </div>
        <div className="metric">
          <span>Affected Assets</span>
          <strong>{assessment.affectedAssets.length}</strong>
        </div>
      </div>

      <h3>Affected Assets</h3>
      <div className="asset-list">
        {assessment.affectedAssets.map((asset) => (
          <div className="asset-row" key={asset.asset}>
            <div>
              <strong>{asset.asset}</strong>
              <span>{asset.product}</span>
            </div>
            <span className="version">{asset.version}</span>
          </div>
        ))}
      </div>

      <h3>Business Impact</h3>
      <p className="detail-text">{assessment.businessImpact}</p>

      <h3>Recommended Remediation</h3>
      <p className="detail-text">{assessment.recommendation}</p>

      <div className="export-row">
        <button className="export-button" onClick={exportPDF}>
          <FileDown size={17} /> Export PDF
        </button>
        <button className="export-button" onClick={exportExcel}>
          <FileSpreadsheet size={17} /> Export Excel
        </button>
      </div>

      <div className="approval-section">
        <div>
          <strong>Human Approval</strong>
          <p>
            {approved === true ? "Recommendation approved." :
             approved === false ? "Recommendation rejected." :
             "Review the recommendation before proceeding."}
          </p>
        </div>
        <div className="approval-actions">
          <button
            className="approve-button"
            onClick={() => handleApproval(true)}
            disabled={approved !== null}
          >
            <CheckCircle size={16} /> Approve
          </button>
          <button
            className="reject-button"
            onClick={() => handleApproval(false)}
            disabled={approved !== null}
          >
            <XCircle size={16} /> Reject
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? "" : "collapsed"}`}>
        <div className="brand">
          <ShieldCheck size={25} />
          <span>CVE Assistant</span>
        </div>
        <button className="new-chat" onClick={newChat}>
          <Plus size={18} /> New assessment
        </button>
        <p className="sidebar-label">YOUR WORKSPACE</p>
        <div className="history-item">
          <MessageSquare size={16} /> CVE Intelligence
        </div>
        <div className="sidebar-footer">
          <Activity size={17} /> Governed Security Assistant
        </div>
      </aside>

      <main className="main-panel">
        <header className="topbar">
          <button className="icon-button" onClick={() => setSidebarOpen(!sidebarOpen)}>
            <Menu size={21} />
          </button>
          <span>New CVE Assessment</span>
          <span className="online-status">● Ready</span>
        </header>

        <section className="chat-area">
          {messages.length === 0 ? (
            <div className="welcome">
              <div className="welcome-icon"><ShieldCheck size={35} /></div>
              <h1>How can I help secure your products?</h1>
              <p>Enter a CVE ID or ask a question to begin a vulnerability assessment.</p>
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
                <div className={`message ${message.role}`} key={index}>
                  <div className="message-avatar">
                    {message.role === "user" ? <User size={19} /> : <Bot size={19} />}
                  </div>
                  <div className="message-content">
                    {message.text === "assessment"
                      ? renderAssessment()
                      : message.text}
                  </div>
                </div>
              ))}
              {loading && <div className="loading-text">Analyzing CVE...</div>}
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
            />
            <button onClick={sendMessage} disabled={!input.trim() || loading}>
              <Send size={19} />
            </button>
          </div>
          <p>AI-generated assessments require evidence review and human approval.</p>
        </footer>
      </main>
    </div>
  );
}

export default App;
