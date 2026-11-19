# Starter threat model

Untrusted inputs include decision text, local documents, records, and model output.
Trust boundaries are the API, role tool router, MCP servers, database, and approval gate.
The starter records decisions only; it cannot change live infrastructure.


File reads require configured roots and supported formats.
Resolved paths must stay under the root. Do not allow untrusted users to modify
root directories or symlinks while files are being read.


Model tools have per-role allowlists and bounded calls.
Records use administrator-approved named SQL in read-only transactions.
The action server requires a separate credential and verifies signed approval.


Approval binds the canonical payload hash, case, tenant, reviewer, expiry, and nonce.
Changing a payload requires validation and new approval.
Database constraints prevent duplicate write effects.


Sources are marked as data. Basic input/output checks, citation quotes, and
secret scrubbing are present. Quote matching does not prove semantic support.
The injection pattern filter is not a complete prompt-injection defense.


HTTP servers require tokens. The API currently has one local reviewer identity.
Before a real pilot, add proper login, user/tenant authorization, role-specific
database credentials, classifiers, rate limits, and adversarial evaluation.
