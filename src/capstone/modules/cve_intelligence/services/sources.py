from urllib.parse import urlsplit

import httpx
from pydantic import Field, ValidationError

from capstone.core.models import StrictModel
from capstone.core.security import DomainError
from capstone.modules.cve_intelligence.intake import CVEId

RED_HAT_API = "https://access.redhat.com/hydra/rest/securitydata/cve"
TAVILY_API = "https://api.tavily.com/search"
OFFICIAL_DOMAINS = ("access.redhat.com", "nvd.nist.gov", "cve.org", "cisa.gov")


class RedHatRecord(StrictModel):
    name: CVEId
    details: list[str] = Field(min_length=1)
    package_state: list[dict[str, str]] = Field(default_factory=list)
    affected_release: list[dict[str, str | None]] = Field(default_factory=list)


async def red_hat_record(client: httpx.AsyncClient, cve_id: str) -> RedHatRecord | None:
    try:
        response = await client.get(f"{RED_HAT_API}/{cve_id}.json")
        if response.status_code == 404:
            return None
        response.raise_for_status()
        body = response.json()
        record = RedHatRecord.model_validate(
            {key: body[key] for key in RedHatRecord.model_fields if key in body}
        )
        if record.name != cve_id:
            raise ValueError("Unexpected CVE identifier.")
    except httpx.HTTPError as error:
        raise DomainError("RED_HAT_UNAVAILABLE", "Red Hat lookup failed.", True) from error
    except (ValidationError, TypeError, ValueError) as error:
        raise DomainError("RED_HAT_RESPONSE", "Red Hat returned an invalid record.") from error
    return record


async def official_references(client: httpx.AsyncClient, cve_id: str, key: str) -> list[dict]:
    if not key:
        raise DomainError("SEARCH_NOT_CONFIGURED", "A Tavily key is required for live search.")
    try:
        response = await client.post(
            TAVILY_API,
            headers={"Authorization": f"Bearer {key}"},
            json={
                "query": cve_id,
                "search_depth": "basic",
                "max_results": 5,
                "include_domains": list(OFFICIAL_DOMAINS),
                "include_answer": False,
                "include_raw_content": False,
                "auto_parameters": False,
            },
        )
        response.raise_for_status()
        rows = response.json()["results"]
        if not isinstance(rows, list):
            raise ValueError("Expected a list of search results.")
        leads = []
        for row in rows[:5]:
            url = row["url"]
            parts = urlsplit(url)
            if (
                parts.scheme == "https"
                and parts.username is None
                and any(
                    parts.hostname == domain or (parts.hostname or "").endswith(f".{domain}")
                    for domain in OFFICIAL_DOMAINS
                )
            ):
                leads.append(
                    {"url": url, "title": str(row.get("title", ""))[:200], "verified": False}
                )
        return leads
    except httpx.HTTPError as error:
        raise DomainError("SEARCH_UNAVAILABLE", "Tavily search failed.", True) from error
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        raise DomainError("SEARCH_RESPONSE", "Tavily returned invalid search results.") from error
