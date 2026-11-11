"""Find candidate dependency-consumer cases from public GitHub data.

A candidate is a commit in a downstream repository that names a library advisory
(CVE or GHSA ID). The repository must not appear in the advisory. Each commit is
classified as a pure version upgrade or a change that also edits other files.
Uses the authenticated `gh` CLI. Output is JSON lines, one candidate per line.
"""

import argparse
import json
import re
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

MANIFESTS = re.compile(
    r"(^|/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|npm-shrinkwrap\.json|"
    r"requirements[^/]*\.(txt|in)|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile(\.lock)?|"
    r"setup\.(py|cfg)|go\.(mod|sum)|Cargo\.(toml|lock)|composer\.(json|lock)|"
    r"Gemfile(\.lock)?|[^/]*\.gemspec|pom\.xml|build\.gradle(\.kts)?|gradle\.lockfile|"
    r"libs\.versions\.toml|[^/]*\.csproj|packages\.lock\.json|Directory\.Packages\.props|"
    r"mix\.(exs|lock)|pubspec\.(yaml|lock))$"
)
NOISE = re.compile(
    r"(^|/)(CHANGELOG|CHANGES|HISTORY|NEWS|SECURITY)[^/]*$|\.md$|(^|/)\.github/", re.I
)
BOTS = re.compile(r"\[bot\]|dependabot|renovate|snyk|mend|whitesource", re.I)
FEEDS = re.compile(
    r"cve|advisor|vuln|osv|exploit|nuclei|security-site|nixpkgs|guix|ports|azurelinux|"
    r"/specs$|slackbuild|alpine|aports|homebrew|conda-forge|feedstock|mirror|kernel|android_",
    re.I,
)
MAX_FILES = 60


def gh(path: str):
    for attempt in range(6):
        result = subprocess.run(
            ["gh", "api", path], capture_output=True, text=True, encoding="utf-8"
        )
        if result.returncode == 0:
            return json.loads(result.stdout)
        if "rate limit" in result.stderr.lower() or "403" in result.stderr:
            time.sleep(30 * (attempt + 1))
            continue
        return None
    return None


def advisory_repos(advisory: dict) -> set[str]:
    text = json.dumps(advisory).lower()
    return set(re.findall(r"github\.com/([\w.-]+/[\w.-]+)", text))


def classify(files: list[dict]) -> tuple[str, list[str], list[str]]:
    names = [item["filename"] for item in files]
    manifests = [name for name in names if MANIFESTS.search(name)]
    other = [name for name in names if not MANIFESTS.search(name) and not NOISE.search(name)]
    if other and manifests:
        return "upgrade_plus_code", manifests, other
    if other:
        return "code_only", manifests, other
    if manifests:
        return "upgrade_only", manifests, other
    return "docs_only", manifests, other


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--published", default="2026-10-15..2026-12-31")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--per-advisory", type=int, default=10)
    args = parser.parse_args()
    seen = set()
    if args.output.exists():
        for line in args.output.read_text("utf-8").splitlines():
            seen.add(json.loads(line)["advisory"])
    advisories = json.loads(
        subprocess.run(
            [
                "gh",
                "api",
                "--paginate",
                "--slurp",
                f"/advisories?type=reviewed&published={args.published}&per_page=100",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout
    )
    advisories = [item for page in advisories for item in page]
    with args.output.open("a", encoding="utf-8") as out:
        for advisory in advisories:
            key = advisory["ghsa_id"]
            if key in seen:
                continue
            excluded = advisory_repos(advisory)
            package = (advisory.get("vulnerabilities") or [{}])[0].get("package") or {}
            hits = {}
            identifiers = [f'"{value}"' for value in (advisory.get("cve_id"), key) if value]
            time.sleep(2.1)
            found = gh(f"/search/commits?q={quote(' OR '.join(identifiers))}&per_page=50")
            for item in (found or {}).get("items", []):
                hits.setdefault((item["repository"]["full_name"], item["sha"]), item)
            rows = []
            for (repo, sha), item in hits.items():
                if repo.lower() in excluded or item["repository"].get("fork") or FEEDS.search(repo):
                    continue
                author = (item.get("author") or {}).get("login", "") + item["commit"]["author"][
                    "name"
                ]
                if BOTS.search(author):
                    continue
                if len(rows) >= args.per_advisory:
                    break
                detail = gh(f"/repos/{repo}/commits/{sha}")
                if not detail or len(detail.get("parents", [])) != 1:
                    continue
                if len(detail.get("files", [])) > MAX_FILES:
                    continue
                kind, manifests, other = classify(detail.get("files", []))
                rows.append(
                    {
                        "advisory": key,
                        "cve": advisory.get("cve_id"),
                        "ecosystem": package.get("ecosystem"),
                        "package": package.get("name"),
                        "published": advisory.get("published_at"),
                        "repo": repo,
                        "sha": sha,
                        "parent": detail["parents"][0]["sha"],
                        "date": item["commit"]["committer"]["date"],
                        "message": item["commit"]["message"].splitlines()[0][:200],
                        "kind": kind,
                        "manifests": manifests[:20],
                        "other_files": other[:40],
                    }
                )
            if not rows:
                rows = [
                    {"advisory": key, "cve": advisory.get("cve_id"), "kind": "no_downstream_hit"}
                ]
            for row in rows:
                out.write(json.dumps(row) + "\n")
            out.flush()


if __name__ == "__main__":
    main()
