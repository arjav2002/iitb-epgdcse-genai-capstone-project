# Memory policy

Short-term state uses tenant-and-case-scoped Postgres checkpoints.
Model context is bounded by `context_chars`; older reviews and memory are trimmed
before evidence. Checkpoints retain the full workflow record for resume.


Long-term memory is optional. Only a human-approved decision or a reviewed lesson
can enter retrieval. Each entry has conditions, source, time, and approval state.
Records without matching conditions are not supplied as advice to a new case.


Lessons are advice, not policy. Model text cannot override code rules or approval.
Pending and rejected lessons are not retrieved. Source records remain tenant-scoped.
The current starter supports one configured local reviewer and tenant.


The default long-term retention is 90 days. Expired entries are removed on access.
The memory DELETE endpoint removes advice, but retains the decision audit.
To correct a lesson, delete it and submit a replacement for fresh review.


Checkpoint and audit retention is not automated yet. Before real data use, add
the chosen retention schedule, authorized erasure, derived-index invalidation,
and a reviewed policy for private identifiers and original files.
