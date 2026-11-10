import argparse
import hashlib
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
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if destination.exists():
        raise ValueError("Choose a new destination; existing trial data is never overwritten.")
    if not re.fullmatch(
        r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?", spec["repo"]
    ):
        raise ValueError("Use one public GitHub HTTPS repository URL without credentials.")
    if not re.fullmatch(r"[a-f0-9]{40}", spec["fix_commit"]):
        raise ValueError("Pin the complete fixing commit SHA.")
    if not 1 <= len(spec["files"]) <= 16:
        raise ValueError("Provide 1 to 16 selected source files for this minimal trial.")
    names = [entry["anonymous"].casefold() for entry in spec["files"]]
    if len(set(names)) != len(names):
        raise ValueError("Anonymous evidence paths must be unique.")
    for entry in spec["files"]:
        checked_relative(entry["original"])
        checked_relative(entry["anonymous"])
    temporal = spec["temporal_holdout"]
    cutoff = date.fromisoformat(temporal["latest_agent_cutoff"])
    for field in ("cve_published_on", "fix_public_on"):
        if date.fromisoformat(temporal[field]) <= cutoff:
            raise ValueError(f"{field} must be after the latest documented agent cutoff.")
    destination.mkdir(parents=True)
    evaluator = destination / "evaluator"
    evaluator.mkdir()
    subject = evaluator / "pre_fix_checkout"
    subprocess.run(
        ["git", "clone", "--no-checkout", "--filter=blob:none", spec["repo"], str(subject)],
        check=True,
    )
    fix = spec["fix_commit"]
    parents = git(subject, "rev-list", "--parents", "-n", "1", fix).split()
    if len(parents) != 2:
        raise ValueError("Use an unambiguous single-parent fixing commit.")
    parent = parents[1]
    if parent != spec["parent_commit"]:
        raise ValueError("The fixing commit parent differs from the frozen source manifest.")
    fix_committed_on = git(subject, "show", "-s", "--format=%cs", fix)
    if date.fromisoformat(fix_committed_on) <= cutoff:
        raise ValueError("The actual fixing commit must be after the agent cutoff.")
    subprocess.run(
        ["git", "-C", str(subject), "-c", "core.symlinks=false", "checkout", "--detach", parent],
        check=True,
    )
    tracked = git(subject, "ls-tree", "-r", "--name-only", parent).splitlines()
    tree = git(subject, "ls-tree", "-r", parent).splitlines()
    if any(line.startswith("160000 ") for line in tree):
        raise ValueError("This minimal trial does not initialize submodules.")
    inert_symlinks = [line.split("\t", 1)[1] for line in tree if line.startswith("120000 ")]
    selected_paths = {entry["original"] for entry in spec["files"]} | {spec["license_path"]}
    if selected_paths.intersection(inert_symlinks):
        raise ValueError("Selected evidence and its licence must not be symbolic links.")
    if any((subject / path).is_symlink() for path in inert_symlinks):
        raise ValueError("Snapshot symbolic links must be inert text, not live links.")
    patch = git(subject, "show", "--format=fuller", "--no-ext-diff", fix)
    (evaluator / "withheld_fix.patch").write_text(patch + "\n", encoding="utf-8")
    license_path = subject / checked_relative(spec["license_path"])
    if not license_path.is_file():
        raise ValueError("The pinned pre-fix snapshot must contain its licence.")
    shutil.copyfile(license_path, evaluator / "SOURCE_LICENSE")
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

    input_dir = destination / "input"
    source_dir = input_dir / "source"
    source_dir.mkdir(parents=True)
    files = []
    path_map = []
    for entry in spec["files"]:
        original = entry["original"]
        if original not in tracked:
            raise ValueError("Agent evidence must come from the pinned tracked source.")
        raw = (subject / checked_relative(original)).read_text(encoding="utf-8")
        if len(raw.encode("utf-8")) > 100_000:
            raise ValueError("Selected source files must be at most 100 KB each.")
        redacted = raw
        for token in spec.get("identity_tokens", []):
            redacted = redacted.replace(token, "[withheld-origin]")
        relative = checked_relative(entry["anonymous"])
        target = source_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(redacted, encoding="utf-8")
        data = target.read_bytes()
        files.append(
            {
                "path": relative.as_posix(),
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
        path_map.append(
            {
                "original": original,
                "anonymous": relative.as_posix(),
                "original_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                "redactions": redacted != raw,
            }
        )
    case = spec["case"]
    (input_dir / "case.json").write_text(json.dumps(case, indent=2) + "\n", encoding="utf-8")
    manifest = {"files": files}
    (input_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    provenance = {
        "repo": spec["repo"],
        "cve": spec["cve"],
        "fix_commit": fix,
        "parent_commit": parent,
        "temporal_holdout": {**temporal, "fix_committed_on": fix_committed_on},
        "file_map": path_map,
        "inert_symlink_paths": inert_symlinks,
        "original_checkout_has_git": git_dir.exists(),
        "expected": spec["expected"],
        "limits": [
            "The supplied CVE and source can identify the project; this is a fix-withheld trial.",
            "No Git history or remote exists in the pre-fix checkout.",
            "Evaluated tools may access only manifest-listed files under input/source.",
            "The original licence is retained but excluded from model-readable files.",
            "Training-data contamination cannot be ruled out.",
            "This is a development pilot, not an independently authored held-out benchmark.",
            "Downloaded repository code is never executed.",
        ],
    }
    (evaluator / "provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    return {
        "case_id": case["case_id"],
        "files": len(files),
        "source_bytes": sum(entry["size_bytes"] for entry in files),
        "git_history_removed": not git_dir.exists(),
        "input": str(input_dir),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Prepare one disposable blinded public-source case."
    )
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    arguments = parser.parse_args()
    print(json.dumps(prepare(arguments.spec, arguments.destination), indent=2))


if __name__ == "__main__":
    main()
