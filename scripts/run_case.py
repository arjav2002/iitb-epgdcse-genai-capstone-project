"""Prepare and run any case in the evaluation set by its ID.

The case folder `cases/<id>` supplies the CVE record and the specification.
The pre-fix folder is prepared once into `<work>/cases/<id>` and then reused.
Each run writes to a new folder `<work>/runs/<id>-<run-name>`.
"""

import argparse
import importlib.util
import os
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_preparer():
    spec = importlib.util.spec_from_file_location(
        "prepare_blinded_case", ROOT / "scripts" / "prepare_blinded_case.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", help="A folder name under cases/.")
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--trial-config", type=Path, default=ROOT / "configs" / "trial-free.toml")
    parser.add_argument("--work", type=Path, default=ROOT / "artifacts")
    parser.add_argument("--resume", help="An earlier run name for this case to continue.")
    parser.add_argument(
        "--env-file", type=Path, help="Load variables from this file into this process only."
    )
    args = parser.parse_args()
    case = ROOT / "cases" / args.case
    if not (case / "case.json").is_file():
        parser.error(f"No case.json in {case}")
    prepared = args.work / "cases" / args.case
    if not (prepared / "repo").is_dir():
        load_preparer().prepare(case / "case.json", prepared)
    if args.env_file:
        from dotenv import dotenv_values

        os.environ.update({k: v for k, v in dotenv_values(args.env_file).items() if v})
    runs = args.work / "runs"
    command = [
        "capstone",
        "trial",
        "--cve",
        str(case / "cve-record.json"),
        "--repo",
        str(prepared / "repo"),
        "--trial-config",
        str(args.trial_config),
        "--output",
        str(runs / f"{args.case}-{args.run_name}"),
    ]
    if args.resume:
        report = runs / f"{args.case}-{args.resume}" / "report.json"
        command += ["--resume-report", str(report), "--restart-pending-node"]
    sys.argv = command
    runpy.run_module("capstone.cli", run_name="__main__")


if __name__ == "__main__":
    main()
