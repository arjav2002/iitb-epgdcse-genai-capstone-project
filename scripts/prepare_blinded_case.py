import argparse
import json
import os
import re
import shutil
import stat
import subprocess
from datetime import date
from pathlib import Path, PurePosixPath


def git(root: Path, *arguments: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(root), *arguments], text=True, encoding="utf-8"
    ).strip()


def checked_relative(value: str) -> Path:
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or "\\" in value
        or ":" in value
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise ValueError(f"Invalid source path: {value}")
    if not path.parts or any(part.startswith(".") for part in path.parts):
        raise ValueError(f"Hidden source path is not permitted: {value}")
    return Path(*path.parts)


def prepare(spec_path: Path, destination: Path) -> dict:
    """Make one pre-fix repository folder; evaluator-only data stays outside that folder."""
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if destination.exists():
        raise ValueError("Choose a new destination; existing trial data is never overwritten.")
    if not re.fullmatch(
        r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?", spec["repo"]
    ):
        raise ValueError("Use one public GitHub HTTPS repository URL without credentials.")
    fix = spec.get("fix_commit")
    pinned = fix if fix else spec.get("snapshot_commit")
    if not isinstance(pinned, str) or not re.fullmatch(r"[a-f0-9]{40}", pinned):
        raise ValueError("Pin the complete fixing commit SHA, or a snapshot commit SHA.")
    temporal = spec["temporal_holdout"]
    cutoff = date.fromisoformat(temporal["latest_agent_cutoff"])
    public = "fix_public_on" if fix else "decision_public_on"
    for field in ("cve_published_on", public):
        if date.fromisoformat(temporal[field]) <= cutoff:
            raise ValueError(f"{field} must be after the latest documented agent cutoff.")
    destination.mkdir(parents=True)
    evaluator = destination / "evaluator"
    evaluator.mkdir()
    subject = destination / "repo"
    subprocess.run(
        ["git", "clone", "--no-checkout", "--filter=blob:none", spec["repo"], str(subject)],
        check=True,
    )
    fix_committed_on = None
    if fix:
        parents = git(subject, "rev-list", "--parents", "-n", "1", fix).split()
        if len(parents) != 2:
            raise ValueError("Use an unambiguous single-parent fixing commit.")
        parent = parents[1]
        if parent != spec.get("snapshot_commit", spec.get("parent_commit")):
            raise ValueError("The fixing commit parent differs from the frozen specification.")
        fix_committed_on = git(subject, "show", "-s", "--format=%cs", fix)
        if date.fromisoformat(fix_committed_on) <= cutoff:
            raise ValueError("The actual fixing commit must be after the agent cutoff.")
    else:
        parent = git(subject, "rev-parse", "--verify", f"{pinned}^{{commit}}")
    subprocess.run(
        ["git", "-C", str(subject), "-c", "core.symlinks=false", "checkout", "--detach", parent],
        check=True,
    )
    tree = git(subject, "ls-tree", "-r", parent).splitlines()
    if any(line.startswith("160000 ") for line in tree):
        raise ValueError("This trial does not initialize submodules.")
    inert_symlinks = [line.split("\t", 1)[1] for line in tree if line.startswith("120000 ")]
    if any((subject / path).is_symlink() for path in inert_symlinks):
        raise ValueError("Snapshot symbolic links must be inert text, not live links.")
    if fix:
        patch = git(subject, "show", "--format=fuller", "--no-ext-diff", fix)
        (evaluator / "withheld_fix.patch").write_text(patch + "\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(subject), "remote", "remove", "origin"], check=True)
    if git(subject, "remote"):
        raise ValueError("A remote remains in the isolated checkout.")
    git_dir = subject / ".git"
    if not git_dir.is_dir() or git_dir.is_symlink():
        raise ValueError("Expected the Git directory owned by this new disposable clone.")
    if os.name == "nt":
        for path in git_dir.rglob("*"):
            if path.is_file():
                path.chmod(stat.S_IREAD | stat.S_IWRITE)
    shutil.rmtree(git_dir)
    if any(path.name == ".git" for path in subject.rglob(".git")):
        raise ValueError("Git metadata remains in the frozen checkout.")
    provenance = {
        "repo": spec["repo"],
        "cve": spec["cve"],
        "fix_commit": fix,
        "parent_commit": parent,
        "temporal_holdout": {**temporal, "fix_committed_on": fix_committed_on},
        "reference": spec.get("reference"),
        "inert_symlink_paths": inert_symlinks,
        "original_checkout_has_git": git_dir.exists(),
        "expected": spec.get("expected"),
        "limits": [
            "The system receives only the raw CVE record and the repo folder.",
            "The raw CVE record can identify the project and can name or link the fix.",
            "No Git history or remote exists in the pre-fix checkout.",
            "Training-data contamination cannot be ruled out.",
            "This is a development pilot, not an independently authored held-out benchmark.",
            "Downloaded repository code is never executed.",
        ],
    }
    (evaluator / "provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    return {
        "cve": spec["cve"],
        "git_history_removed": not git_dir.exists(),
        "repo": str(subject),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Prepare one disposable pre-fix repository folder."
    )
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    arguments = parser.parse_args()
    print(json.dumps(prepare(arguments.spec, arguments.destination), indent=2))


if __name__ == "__main__":
    main()
