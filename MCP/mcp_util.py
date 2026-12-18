"""Small reply helpers. Each read tool picks its own fields and calls these where needed."""
import re


def page(rows: list, offset: int = 0, limit: int = 10) -> tuple:
    """Rows offset..offset+limit, and {total, next_offset}; next_offset is None on the last page."""
    offset, limit = max(0, int(offset or 0)), max(1, min(int(limit or 10), 100))
    end = offset + limit
    return rows[offset:end], {"total": len(rows), "next_offset": end if end < len(rows) else None}


def text_page(text: str, offset: int = 0, size: int = 800) -> tuple:
    """Characters offset..offset+size of text, and {chars, next_offset}."""
    text, offset = text or "", max(0, int(offset or 0))
    end = offset + size
    return text[offset:end], {"chars": len(text), "next_offset": end if end < len(text) else None}


def tidy(text):
    """Text with each run of whitespace made one space."""
    return re.sub(r"\s+", " ", text).strip() if isinstance(text, str) else text
