"""Compatibility entry point; evaluation delegates orchestration to the engine."""

from pathlib import Path

import httpx

from capstone.modules.deliberation.services.source_workflow import TrialFailure as TrialFailure


async def run_trial(
    cve: Path | str,
    repository: Path,
    config_path: Path,
    output_dir: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resume_report: Path | None = None,
    restart_pending_node: bool = False,
):
    from capstone.core.runtime import run_case

    result = await run_case(
        cve,
        repository,
        config_path,
        output_dir,
        transport=transport,
        resume_report=resume_report,
        restart_pending_node=restart_pending_node,
    )
    return result.report
