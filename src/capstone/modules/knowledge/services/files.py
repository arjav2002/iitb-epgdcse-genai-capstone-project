import hashlib
import io
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from docx import Document
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from capstone.core.config import FileConfig
from capstone.core.security import DomainError


def read_allowed_file(config: FileConfig, root_id: str, relative_path: str) -> dict:
    root_name = config.roots.get(root_id)
    if root_name is None:
        raise DomainError("ROOT_NOT_ALLOWED", "Choose a configured file root.")
    supplied = Path(relative_path)
    if supplied.is_absolute() or any(part.startswith(".") for part in supplied.parts):
        raise DomainError("PATH_NOT_ALLOWED", "Use a non-hidden relative file path.")
    root = Path(root_name).resolve()
    path = (root / supplied).resolve()
    if not path.is_relative_to(root) or path.suffix.lower() not in config.extensions:
        raise DomainError("PATH_NOT_ALLOWED", "The path or file type is not allowed.")
    try:
        if not root.is_dir() or not path.is_file():
            raise DomainError("FILE_UNAVAILABLE", "The configured file is not available.")
        if path.stat().st_size > config.max_bytes:
            raise DomainError("FILE_TOO_LARGE", "The file exceeds the configured size limit.")
        with path.open("rb") as handle:
            content = handle.read(config.max_bytes + 1)
        if len(content) > config.max_bytes:
            raise DomainError("FILE_TOO_LARGE", "The file exceeds the configured size limit.")
        suffix = path.suffix.lower()
        if suffix == ".pdf":
            reader = PdfReader(io.BytesIO(content))
            if reader.is_encrypted or len(reader.pages) > 200:
                raise DomainError(
                    "INVALID_DOCUMENT", "Use an unencrypted PDF with at most 200 pages."
                )
            text = "\n\n".join(page.extract_text() or "" for page in reader.pages)
        elif suffix == ".docx":
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                if (
                    len(archive.infolist()) > 2000
                    or sum(entry.file_size for entry in archive.infolist()) > 20_000_000
                ):
                    raise DomainError("INVALID_DOCUMENT", "The document expands beyond its limit.")
            document = Document(io.BytesIO(content))
            text = "\n\n".join(
                [paragraph.text for paragraph in document.paragraphs]
                + [
                    " | ".join(cell.text for cell in row.cells)
                    for table in document.tables
                    for row in table.rows
                ]
            )
        else:
            text = content.decode("utf-8")
        if not text.strip() or len(text) > 2_000_000:
            raise DomainError(
                "INVALID_DOCUMENT", "The document has no usable text or is too large."
            )
        return {
            "source": f"{root_id}:{supplied}",
            "date": datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat(),
            "version": hashlib.sha256(content).hexdigest(),
            "text": text,
        }
    except (OSError, UnicodeDecodeError, PdfReadError, zipfile.BadZipFile) as error:
        raise DomainError("INVALID_DOCUMENT", "The file could not be read safely.") from error
