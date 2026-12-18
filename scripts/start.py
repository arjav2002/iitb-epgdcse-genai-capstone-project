"""One command to start the system, run one request, and write its full transcript to one file.

    uv run python scripts/start.py
    uv run python scripts/start.py "Assess CVE-2021-44228 for our assets."
    uv run python scripts/start.py --config free "Your question"   # configs/free.json
    uv run python scripts/start.py --config local "Your question"  # configs/local.json
    uv run python scripts/start.py --model openai/gpt-4.1 --api-key sk-or-...      # OpenRouter
    uv run python scripts/start.py --provider local --base-url http://host:8000/v1 --model m
    uv run python scripts/start.py --thread <id> --refresh   # rewrite that thread's file only
    uv run python scripts/start.py --api                     # start langgraph dev, no run first
    uv run python scripts/start.py --ui                      # the same, and the UI on port 5173
    uv run python scripts/start.py --api "Your question"     # run it, then keep langgraph dev
    uv run python scripts/start.py --case DET-001            # score one eval case (cases/dev/)
    uv run python scripts/start.py --eval cases/dev/         # score all the cases of a folder

Settings: `--config NAME` activates `configs/NAME.json` (`cve` paid OpenRouter, `free` free
OpenRouter models, `local` a local server, `base`). To add a setting, add a file to `configs/`.
`--config` also takes a path to a JSON file. `--provider` is
`openrouter` or `local` (an OpenAI-compatible server at `--base-url`, default `http://127.0.0.1:11434/v1`).
`--model` sets the agent and judge model, and `--workflow` the workflow (`module:Class`, for
example `capstone.workflows:SingleAgent`).
`--api-key` sets the key for this run only: it goes in the environment of the run, never in a
file. With an override, the script writes the config that it uses to
`artifacts/configs/<thread>.json` and prints the path.

Steps:

1. Read `.env`. Check the model API key and Postgres (`database` in the config).
2. If the config has MCP `servers` that do not listen, start them (`scripts/start_servers.py`).
3. Run the request with the CLI (`capstone run`).
4. Write the transcript (`capstone transcript`) to ONE file for the thread,
   `artifacts/transcripts/<thread>.txt` (or `--out`), and print it. The transcript shows every
   message of the graph and of each agent, the tool calls and results, the review requests and
   answers, and the end state. With `checkpoint_log` in the config (`runs` in all of
   `configs/`), the checkpointer also writes `runs/<thread>.jsonl` during the run: each
   checkpoint as it is saved, in JSON (`capstone.checkpoint_log`).
5. With `--api`, start `langgraph dev` (API and Studio on port 2024) and wait. With `--api` and no
   request, steps 3 and 4 do not run. `--ui` also starts the UI. The server uses the same
   Postgres checkpointer and store as the CLI (`langgraph.json`), so each UI or Studio thread also
   writes `runs/<thread>.jsonl`, and `--thread <id> --refresh` writes its transcript.

With `--eval` or `--case`, steps 3 and 4 change: the script scores the cases with
`capstone eval`, writes the report to `artifacts/eval/<thread>.json` (or `--out`), and writes and
prints the transcript of each case to `artifacts/transcripts/<case thread>.txt`.

Ctrl+C stops what this script started."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(sys.executable).parent
DEFAULT_REQUEST = "Assess CVE-2021-44228 (Log4Shell) for our assets and propose a decision."
DEFAULT_CASES = "cases/dev/"
WAIT = 300  # rag_mcp loads two local models on the CPU first
CONFIGS = ROOT / "configs"
LOCAL_URL = "http://127.0.0.1:11434/v1"
LOCAL_KEY_ENV = "LOCAL_API_KEY"
API_PORT = 2024


def config_names() -> list[str]:
    return sorted(p.stem for p in CONFIGS.glob("*.json"))


def resolve_config(name: str) -> str:
    """A name selects `configs/<name>.json`. A path selects that file."""
    named = CONFIGS / f"{name}.json"
    if named.is_file():
        return str(named.relative_to(ROOT))
    if (ROOT / name).is_file():
        return name
    raise SystemExit(f"[x] no config {name!r}. Use one of: {', '.join(config_names())}")


def effective_config(args, thread: str) -> tuple[str, dict[str, str]]:
    """The config file to run, and the environment variables for the API key."""
    import json

    path = resolve_config(args.config)
    if not (args.provider or args.model or args.workflow or args.base_url or args.api_key):
        return path, {}
    data = json.loads((ROOT / path).read_text("utf-8"))
    inference = data.setdefault("inference", {})
    providers = inference.setdefault("providers", {})
    routes = inference.setdefault("models", {})
    provider = args.provider or inference.get("provider", "openrouter")
    if provider == "local":
        local = providers.setdefault("local", {"kind": "openai", "base_url": LOCAL_URL})
        local["base_url"] = args.base_url or local.get("base_url", LOCAL_URL)
        if args.api_key:
            local["api_key_env"] = LOCAL_KEY_ENV
        model = args.model or data.get("models", {}).get("default")
        routes[model] = "local"
    else:
        entry = providers.setdefault(
            provider,
            {
                "kind": "openrouter",
                "base_url": "https://openrouter.ai/api/v1",
                "api_key_env": "OPENROUTER_API_KEY",
            },
        )
        if args.base_url:
            entry["base_url"] = args.base_url
        inference["provider"] = provider
        model = args.model
        if model:
            routes.pop(model, None)
    if model:
        data.setdefault("models", {}).update(default=model, judge=model)
    if args.workflow:
        data["workflow"] = args.workflow
    data["version"] = f"{data.get('version', 'config')}+start"
    out = ROOT / "artifacts" / "configs" / f"{thread}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2), "utf-8")
    env = {}
    if args.api_key:
        name = LOCAL_KEY_ENV if provider == "local" else providers[provider].get("api_key_env")
        env[name or "OPENROUTER_API_KEY"] = args.api_key
    return str(out.relative_to(ROOT)), env


def listening(host: str, port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def route(settings, model: str) -> str:
    return settings.inference.models.get(model, settings.inference.provider)


def preflight(settings) -> bool:
    used = [settings.models.default, settings.models.judge, settings.models.guard]
    if settings.memory.index is not None:
        used.append(settings.memory.index.embedding)
    for name in sorted({route(settings, m) for m in used if m}):
        provider = settings.inference.providers.get(name)
        key = getattr(provider, "api_key_env", "") if provider else ""
        if key and not os.environ.get(key):
            print(f"[x] {key} is not set (provider {name}). Use --api-key or put it in .env.")
            return False
    import psycopg

    try:
        with psycopg.connect(settings.database, connect_timeout=5) as conn:
            conn.execute("SELECT 1")
    except Exception as error:  # noqa: BLE001 - print the setup hint, not a stack trace
        print(f"[x] Postgres {settings.database}: {str(error).strip()}")
        print("    See README.md, Run > Postgres, for the one-time setup.")
        return False
    print(f"[ok] model key and Postgres {settings.database}")
    return True


def start_servers(settings, config: str) -> subprocess.Popen | None:
    urls = [urlparse(s["url"]) for s in settings.servers.values() if s.get("url")]
    ports = [(u.hostname or "127.0.0.1", u.port) for u in urls if u.port]
    if all(listening(h, p) for h, p in ports):
        if settings.server_env:
            print("[!!] the MCP servers already run, so they keep their own settings, not the")
            print("     server_env of this config. Stop them to use this config's settings.")
        return None
    print("[..] starting the MCP servers")
    command = [sys.executable, str(ROOT / "scripts" / "start_servers.py"), "--config", config]
    proc = subprocess.Popen(command, cwd=ROOT)
    deadline = time.monotonic() + WAIT
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"[x] the MCP servers stopped with code {proc.returncode}")
        if all(listening(h, p) for h, p in ports):
            print("[ok] MCP servers listen")
            return proc
        time.sleep(1)
    stop_tree(proc)
    raise SystemExit(f"[x] the MCP servers did not listen after {WAIT}s")


def capstone(config: str, *args: str) -> subprocess.CompletedProcess:
    command = [sys.executable, "-m", "capstone.cli", "--config", config, "--log-level", "WARNING"]
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [*command, *args],
        cwd=ROOT,
        env=env,
        check=True,
        text=True,
        encoding="utf-8",
        capture_output=True,
    )


def show_warnings(stderr: str) -> None:
    """Print the run's warning events (for example `citation_retry_skipped` or
    `token_budget_spent`), so the console shows why a retry or a call did not happen."""
    events = []
    for line in (stderr or "").splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("level") in ("warning", "error"):
            skip = ("at", "level", "logger", "event")
            fields = {k: v for k, v in record.items() if k not in skip}
            events.append(f"     {record.get('event')}: {json.dumps(fields, default=str)[:300]}")
    if events:
        print("[!!] warnings in this run:")
        print("\n".join(events))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("request", nargs="?")
    parser.add_argument(
        "--config",
        default="cve",
        help=f"A name in configs/ ({', '.join(config_names())}) or a JSON file path.",
    )
    parser.add_argument("--provider", choices=["openrouter", "local"])
    parser.add_argument("--model", help="The agent and judge model, for example qwen3:8b.")
    parser.add_argument("--base-url", help="The provider URL, for example of a local server.")
    parser.add_argument("--api-key", help="The key for this run only. It is not saved.")
    parser.add_argument("--workflow", help="The workflow, as module:Class.")
    parser.add_argument("--thread", help="The thread id. The default is a new id.")
    parser.add_argument(
        "--out",
        help="The transcript file, or with --eval the report file. "
        "Default: artifacts/transcripts/<thread>.txt or artifacts/eval/<thread>.json",
    )
    parser.add_argument(
        "--refresh", action="store_true", help="Only rewrite the transcript of --thread (no run)."
    )
    parser.add_argument(
        "--api",
        action="store_true",
        help="Run `langgraph dev` and wait. With no request, start it without a run first.",
    )
    parser.add_argument("--ui", action="store_true", help="With --api, also start the UI.")
    parser.add_argument(
        "--eval",
        metavar="CASES",
        help=f"Score eval cases (a JSONL file or a folder) instead of a request. "
        f"With --case only, the default is {DEFAULT_CASES}.",
    )
    parser.add_argument(
        "--case", action="append", help="Only this eval case ID. Give it again for more cases."
    )
    parser.add_argument("--repeat", type=int, help="Eval: run each case this many times.")
    parser.add_argument("--min-pass-rate", type=float, help="Eval: fail below this pass rate.")
    parser.add_argument(
        "--reflect", action="store_true", help="Eval: propose prompt changes from failed cases."
    )
    args = parser.parse_args()
    if args.refresh and not args.thread:
        parser.error("--refresh needs --thread")
    if args.case and not args.eval:
        args.eval = DEFAULT_CASES
    if args.eval and (args.refresh or args.api):
        parser.error("--eval does not go with --refresh or --api")
    if args.ui:
        args.api = True
    serve_only = args.api and args.request is None and not args.refresh
    args.request = args.request or DEFAULT_REQUEST

    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT / "src"))
    from dotenv import load_dotenv

    from capstone.settings import load_settings

    load_dotenv(ROOT / ".env")
    thread = args.thread or uuid4().hex
    args.config, key_env = effective_config(args, thread)
    os.environ.update(key_env)
    settings = load_settings(args.config)
    model = settings.models.default
    print(
        f"[..] config {args.config}: workflow {settings.workflow}, "
        f"model {model} ({route(settings, model)})"
    )
    if not preflight(settings):
        return 1
    if args.eval:
        return run_eval(args, settings, thread)
    if serve_only:
        return serve(args, settings)
    default = ROOT / "artifacts" / "transcripts" / f"{thread}.txt"
    out = Path(args.out).resolve() if args.out else default
    print(f"[..] thread {thread}")
    print(f"     transcript file: {out}")
    if settings.checkpoint_log:
        checkpoints = (ROOT / settings.checkpoint_log / f"{thread}.jsonl").resolve()
        print(f"     checkpoint file (JSONL, written during the run): {checkpoints}")
    servers = None if args.refresh else start_servers(settings, args.config)
    try:
        failed = None
        if not args.refresh:
            print(f"[..] running: {args.request}")
            try:
                done = capstone(args.config, "run", args.request, "--thread", thread)
                show_warnings(done.stderr)
            except subprocess.CalledProcessError as error:
                # Keep going: the transcript shows the run up to the failure.
                failed = error
        text = capstone(args.config, "transcript", thread).stdout
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, "utf-8")
        print(text)
        print(f"[ok] transcript of thread {thread} written to one file: {out}")
        if "--- review request ---" in text and "--- reviewer answer ---" not in text:
            print(
                f"     review: uv run capstone --config {args.config} review {thread} approve "
                "--sha <payload_sha256> --reviewer you"
            )
        print(
            f"     update the same file later: uv run python scripts/start.py "
            f"--config {args.config} --thread {thread} --refresh"
        )
        if failed is not None:
            tail = "\n".join((failed.stderr or "").strip().splitlines()[-5:])
            print(f"[x] capstone run failed with code {failed.returncode}. The last lines:\n{tail}")
            return 1
        if args.api:
            langgraph_dev(args, settings)
    except subprocess.CalledProcessError as error:
        print(f"[x] capstone {error.cmd[7]} failed with code {error.returncode}")
        print(error.stderr or error.stdout or "")
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        if servers is not None:
            stop_tree(servers)
    return 0


def langgraph_dev(args, settings) -> None:
    """Run `langgraph dev` until Ctrl+C. `langgraph.json` gives it the Postgres checkpointer and
    store of the CLI (`capstone.server`), so each UI or Studio thread also writes
    `<checkpoint_log>/<thread>.jsonl`, and `--thread <id> --refresh` writes its transcript."""
    if listening("127.0.0.1", API_PORT):
        raise SystemExit(f"[x] port {API_PORT} is in use. Stop the other server (or replay) first.")
    ui = None
    if args.ui:
        print("[..] UI (Vite) on http://localhost:5173")
        ui = subprocess.Popen("npm run dev", cwd=ROOT / "ui", shell=True)
    env = {**os.environ, "CAPSTONE_CONFIG": args.config, "PYTHONIOENCODING": "utf-8"}
    print(f"[..] langgraph dev: API and Studio on http://127.0.0.1:{API_PORT}. Ctrl+C stops it.")
    if settings.checkpoint_log:
        folder = (ROOT / settings.checkpoint_log).resolve()
        print(f"     checkpoint files: {folder / '<thread>.jsonl'}")
    print(
        f"     transcript of a thread: uv run python scripts/start.py --config {args.config} "
        "--thread <thread> --refresh"
    )
    try:
        subprocess.run([str(BIN / "langgraph"), "dev", "--no-browser"], cwd=ROOT, env=env)
    except KeyboardInterrupt:
        pass
    finally:
        if ui is not None:
            stop_tree(ui)


def serve(args, settings) -> int:
    """`--api` with no request: start the MCP servers and `langgraph dev` (and the UI with
    `--ui`), with no run first."""
    servers = start_servers(settings, args.config)
    try:
        langgraph_dev(args, settings)
    finally:
        if servers is not None:
            stop_tree(servers)
    return 0


def run_eval(args, settings, thread: str) -> int:
    """Start the servers, score the cases with `capstone eval`, and write one report file."""
    default = ROOT / "artifacts" / "eval" / f"{thread}.json"
    out = Path(args.out).resolve() if args.out else default
    extra = [f"--case={c}" for c in args.case or []]
    if args.repeat:
        extra += ["--repeat", str(args.repeat)]
    if args.min_pass_rate is not None:
        extra += ["--min-pass-rate", str(args.min_pass_rate)]
    if args.reflect:
        extra.append("--reflect")
    print(f"[..] eval {args.eval} {' '.join(args.case or [])}".rstrip())
    print(f"     report file: {out}")
    servers = start_servers(settings, args.config)
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "capstone.cli",
                "--config",
                args.config,
                "--log-level",
                "WARNING",
                "eval",
                args.eval,
                "--out",
                str(out),
                *extra,
            ],
            cwd=ROOT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            text=True,
            encoding="utf-8",
        )
    except KeyboardInterrupt:
        return 130
    finally:
        if servers is not None:
            stop_tree(servers)
    if out.is_file():
        print_transcripts(args.config, out)
    if result.returncode:
        print(f"[x] capstone eval failed with code {result.returncode}")
        return 1
    print(f"[ok] eval report written to one file: {out}")
    return 0


def print_transcripts(config: str, report: Path) -> None:
    """Write and print the transcript of each case, as for one request."""
    import json

import utils.transport
import utils.session
    folder = ROOT / "artifacts" / "transcripts"
    folder.mkdir(parents=True, exist_ok=True)
    for run in json.loads(report.read_text("utf-8"))["runs"]:
        for row in run["rows"]:
            for thread in row.get("threads") or [row.get("thread")]:
                if thread:
                    write_transcript(config, folder, row, thread)


def write_transcript(config: str, folder: Path, row: dict, thread: str) -> None:
    try:
        text = capstone(config, "transcript", thread).stdout
    except subprocess.CalledProcessError as error:
        print(f"[x] transcript of {thread}: {(error.stderr or '').strip()[-300:]}")
        return
    path = folder / f"{thread}.txt"
    path.write_text(text, "utf-8")
    print(text)
    verdict = "passed" if row.get("passed") else f"failed ({row.get('status')})"
    print(f"[ok] case {row['id']} {verdict}. Transcript of thread {thread}: {path}")


def stop_tree(proc: subprocess.Popen) -> None:
    """Stop the server launcher and its four servers. On Windows, `terminate()` stops only the
    launcher, and the servers keep running."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
    else:
        proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
