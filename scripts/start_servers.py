"""Start the four MCP servers of the CVE use case from this checkout, then wait.

    uv run python scripts/start_servers.py

The servers are `MCP/cve_mcp.py` (8001), `inventory_mcp.py` (8002), `websearch_mcp.py` (8003),
and `rag_mcp.py` (8004). They use the Python of this environment, and the variables in `.env`
(for example `OPENROUTER_API_KEY` and the `DB_*` settings). They listen on 127.0.0.1 only,
unless `MCP_HOST` is set. Ctrl+C stops all of them."""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
SERVERS = {"cve_mcp": 8001, "inventory_mcp": 8002, "websearch_mcp": 8003, "rag_mcp": 8004}
TIMEOUT = 60


def listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def main() -> int:
    load_dotenv(ROOT / ".env")
    if busy := [f"{name}:{port}" for name, port in SERVERS.items() if listening(port)]:
        print(f"ports already in use: {', '.join(busy)}. Stop those servers first.")
        return 1
    env = {
        **os.environ,
        "MCP_HOST": os.environ.get("MCP_HOST", "127.0.0.1"),
        "RAG_DIR": str(ROOT / "rag"),
        "PYTHONUNBUFFERED": "1",
    }
    procs = {
        name: subprocess.Popen([sys.executable, str(ROOT / "MCP" / f"{name}.py")], env=env)
        for name in SERVERS
    }
    try:
        deadline = time.monotonic() + TIMEOUT
        waiting = dict(SERVERS)
        while waiting and time.monotonic() < deadline:
            for name, port in list(waiting.items()):
                if procs[name].poll() is not None:
                    print(f"{name} exited with code {procs[name].returncode}")
                    return 1
                if listening(port):
                    print(f"{name} ready on {port}")
                    del waiting[name]
            time.sleep(0.5)
        if waiting:
            print(f"not ready after {TIMEOUT}s: {', '.join(waiting)}")
            return 1
        print("all MCP servers are ready. Ctrl+C stops them.")
        while all(p.poll() is None for p in procs.values()):
            time.sleep(1)
        stopped = [n for n, p in procs.items() if p.poll() is not None]
        print(f"server stopped: {', '.join(stopped)}")
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
        for p in procs.values():
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    sys.exit(main())
