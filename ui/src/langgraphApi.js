const LANGGRAPH_URL = "http://localhost:2024";
const ASSISTANT_ID = "capstone";

async function apiRequest(path, options = {}) {
  const response = await fetch(`${LANGGRAPH_URL}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...options.headers,
    },
  });

  if (!response.ok) {
    const detail = await response.text();
    throw new Error(
      `LangGraph API error (${response.status}): ${detail}`
    );
  }

  return response.json();
}

// Find the registered capstone graph.
export async function findAssistant() {
  const assistants = await apiRequest(
    "/assistants/search",
    {
      method: "POST",
      body: JSON.stringify({}),
    }
  );

  const assistant = assistants.find(
    (item) => item.graph_id === ASSISTANT_ID
  );

  if (!assistant) {
    throw new Error("The capstone graph was not found.");
  }

  return assistant;
}

// Create a persistent conversation thread.
export async function createThread() {
  return apiRequest("/threads", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

// Retrieve the current graph state and checkpoint.
export async function getThreadState(threadId) {
  return apiRequest(
    `/threads/${encodeURIComponent(threadId)}/state`,
    { method: "GET" }
  );
}

// Parse LangGraph's Server-Sent Events response.
async function* readEventStream(response) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  function parseBlock(block) {
    let event = "message";
    const dataLines = [];

    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("event:")) {
        event = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }

    if (!dataLines.length) return null;

    const raw = dataLines.join("\n");

    try {
      return { event, data: JSON.parse(raw) };
    } catch {
      return { event, data: raw };
    }
  }

  try {
    while (true) {
      const { value, done } = await reader.read();

      buffer += decoder.decode(value || new Uint8Array(), {
        stream: !done,
      });

      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() || "";

      for (const block of blocks) {
        const parsed = parseBlock(block);
        if (parsed) yield parsed;
      }

      if (done) break;
    }

    if (buffer.trim()) {
      const parsed = parseBlock(buffer);
      if (parsed) yield parsed;
    }
  } finally {
    reader.releaseLock();
  }
}

// Start an assessment, close a session, or resume an interrupted assessment.
async function* streamRun(threadId, payload, signal) {
  const response = await fetch(
    `${LANGGRAPH_URL}/threads/${encodeURIComponent(threadId)}/runs/stream`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
      },
      body: JSON.stringify({
        assistant_id: ASSISTANT_ID,
        stream_mode: ["updates", "values", "tasks", "custom"],
        ...payload,
      }),
      signal,
    }
  );

  if (!response.ok) {
    const detail = await response.text();
    throw new Error(
      `LangGraph run failed (${response.status}): ${detail}`
    );
  }

  if (!response.body) {
    throw new Error("The server did not return a streaming response.");
  }

  yield* readEventStream(response);
}

// Start a new CVE assessment.
export function streamAssessment(
  threadId,
  request,
  signal
) {
  return streamRun(
    threadId,
    {
      input: { request },
    },
    signal
  );
}

// Close the session: reflect on it and propose general memory for review.
export function closeAssessment(threadId, signal) {
  return streamRun(
    threadId,
    {
      input: { close: true },
    },
    signal
  );
}

// Resume an action review or a memory review.
export function resumeAssessment(
  threadId,
  decision,
  signal
) {
  return streamRun(
    threadId,
    {
      command: {
        resume: decision,
      },
    },
    signal
  );
}

// The replay server (`scripts/replay_ui.py`) plays stored runs with no model calls.
// The LangGraph server has no `/replay`, so there this gives null.
export async function getReplay() {
  try {
    const response = await fetch(`${LANGGRAPH_URL}/replay`);
    return response.ok ? response.json() : null;
  } catch {
    return null;
  }
}

export async function resetReplay() {
  return apiRequest("/replay/reset", { method: "POST", body: "{}" });
}

export { LANGGRAPH_URL, ASSISTANT_ID };
