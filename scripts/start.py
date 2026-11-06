import argparse
import os
import secrets
import shutil
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--init-only", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    env = root / ".env"
    if not env.exists():
        values = {
            "CAPSTONE_API_TOKEN": secrets.token_urlsafe(32),
            "CAPSTONE_READ_TOKEN": secrets.token_urlsafe(32),
            "CAPSTONE_ACTION_TOKEN": secrets.token_urlsafe(32),
            "CAPSTONE_APPROVAL_SECRET": secrets.token_urlsafe(48),
            "CAPSTONE_DB_PASSWORD": secrets.token_urlsafe(24),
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
        docker = shutil.which("docker")
        if docker is None:
            raise SystemExit("Docker Compose is required. Install Docker or use the native setup.")
        raise SystemExit(subprocess.call([docker, "compose", "up", "--build"], cwd=root))


if __name__ == "__main__":
    main()
