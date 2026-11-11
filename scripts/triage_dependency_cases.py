"""Save the non-manifest diff of each candidate commit for manual triage."""

import argparse
import json
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidates", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-lines", type=int, default=80)
    args = parser.parse_args()
    done = set()
    if args.output.exists():
        done = {
            block.split("\n", 1)[0] for block in args.output.read_text("utf-8").split("### ")[1:]
        }
    with args.output.open("a", encoding="utf-8") as out:
        for line in args.candidates.read_text("utf-8").splitlines():
            row = json.loads(line)
            if row["kind"] not in ("upgrade_plus_code", "code_only"):
                continue
            title = f"{row['repo']}@{row['sha'][:10]}"
            if title in done:
                continue
            result = subprocess.run(
                ["gh", "api", f"/repos/{row['repo']}/commits/{row['sha']}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            if result.returncode:
                continue
            files = {item["filename"]: item for item in json.loads(result.stdout).get("files", [])}
            out.write(f"### {title}\n{row['cve']} {row['package']} ({row['ecosystem']})\n")
            out.write(f"{row['message']}\n")
            for name in row["other_files"]:
                patch = (files.get(name) or {}).get("patch", "")
                changed = [
                    text
                    for text in patch.splitlines()
                    if text[:1] in "+-" and text[:3] not in ("+++", "---")
                ]
                out.write(f"-- {name} ({len(changed)} changed lines)\n")
                out.write("\n".join(changed[: args.max_lines]) + "\n")
            out.write("\n")
            done.add(title)


if __name__ == "__main__":
    main()
