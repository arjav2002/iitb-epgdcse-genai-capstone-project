import argparse
import os
import secrets
import subprocess
from pathlib import Path


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--init-only", action="store_true")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    env = root / ".env"
    if not env.exists():
        values = {
            "CAPSTONE_API_TOKEN": secrets.token_urlsafe(32),
            "CAPSTONE_READ_TOKEN": secrets.token_urlsafe(32),
            "CAPSTONE_ACTION_TOKEN": secrets.token_urlsafe(32),
            "CAPSTONE_APPROVAL_SECRET": secrets.token_urlsafe(48),
            "CAPSTONE_DATABASE_URL": "",
            "CAPSTONE_TENANT_ID": "local",
            "CAPSTONE_MODEL_URL": "https://openrouter.ai/api/v1",
            "CAPSTONE_MODEL_KEY": "",
        }
        with env.open("x", encoding="utf-8") as handle:
            handle.write("".join(f"{key}={value}\n" for key, value in values.items()))
        if os.name != "nt":
            env.chmod(0o600)
        print("Created private local settings in .env.")
    (root / "data").mkdir(exist_ok=True)
    if not args.init_only:
        python = (
            root
            / ".venv"
            / ("Scripts" if os.name == "nt" else "bin")
            / ("python.exe" if os.name == "nt" else "python")
        )
        if not python.is_file():
            raise SystemExit("Run python -m uv sync --locked before starting the API.")
        for command in ["migrate", "serve"]:
            result = subprocess.call([str(python), "-m", "capstone.cli", command], cwd=root)
            if result:
                raise SystemExit(result)


if __name__ == "__main__":
    main()
