"""Start the four MCP servers of the CVE use case from this checkout, then wait.

    uv run python scripts/start_servers.py
    uv run python scripts/start_servers.py --config configs/free.json   # its server_env

The servers are `MCP/cve_mcp.py` (8001), `inventory_mcp.py` (8002), `websearch_mcp.py` (8003),
and `rag_mcp.py` (8004). They use the Python of this environment, the variables in `.env`
(the secrets, for example `OPENROUTER_API_KEY` and `DB_PASS`), and the `server_env` of
`--config` (the other settings, for example `DB_HOST` and `RAG_RERANK_MODEL`; these win over
`.env`). They listen on 127.0.0.1 only, unless `MCP_HOST` is set. Ctrl+C stops all of them."""

import argparse
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
SERVERS = {"cve_mcp": 8001, "inventory_mcp": 8002, "websearch_mcp": 8003, "rag_mcp": 8004}
TIMEOUT = 300  # rag_mcp loads two local models on the CPU first


def listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", help="A config JSON. Its `server_env` sets the servers.")
    args = parser.parse_args()
    load_dotenv(ROOT / ".env")
    if busy := [f"{name}:{port}" for name, port in SERVERS.items() if listening(port)]:
        print(f"ports already in use: {', '.join(busy)}. Stop those servers first.")
        return 1
    server_env = {}
    if args.config:
        sys.path.insert(0, str(ROOT / "src"))
        from capstone.settings import load_settings

        server_env = load_settings(args.config).server_env
    env = {
        **os.environ,
        "MCP_HOST": os.environ.get("MCP_HOST", "127.0.0.1"),
        "RAG_DIR": str(ROOT / "rag"),
        **server_env,
        **({"CAPSTONE_CONFIG": args.config} if args.config else {}),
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
