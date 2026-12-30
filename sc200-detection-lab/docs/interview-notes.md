# Interview Cheat Sheet

**Problem:** turn observable endpoint behaviours into reviewable detections and
repeatable tests, while preventing a pattern match from becoming a malicious verdict.

**Flow:** normalised synthetic process event → pySigma-parsed rule conditions →
offline string/boolean evaluator → match → Python asset/IP enrichment → analyst review.

**What is implemented?** Five original Sigma rules, 30 independent labelled cases,
local evaluation, error-handled enrichment and investigation notes. No SIEM tenant
or endpoint action is needed to reproduce the local evidence.

**Why Sigma?** Portable, readable detection-as-code with log-source metadata and
ATT&CK tags. A backend and correct processing pipeline are still needed to deploy.

**What was tested?** Parsing, exact match sets, mixed case, missing fields, wrong
executable/source, legitimate matching contexts, malformed inputs and both CLIs.
All fixture commands are text only. Nothing is executed from the event command line.

**Does 30/30 mean perfect detection?** No. It means exact expectations passed on 30
synthetic cases across 150 rule-event comparisons. Five legitimate contexts still
produce alerts. Real-world false-positive rate and recall were not measured.

**How do you handle the benign matches?** Validate provenance and approval, create
narrow contextual filters only where justified, and retain suspicious near-match tests.

**Why not automatically label a comsvcs alert credential dumping?** Process creation
does not identify the target PID as LSASS or establish successful memory access.

**What does enrichment add?** Local ownership/criticality, advisory priority and
optional IP scope/watchlist context. Unknowns stay unknown. No external reputation
query or response action is performed.

**What would fail in deployment?** Missing telemetry, field/schema mismatch, backend
case/token differences, truncated command lines, privilege/licence gaps, overbroad
suppressions and event-identifier/deduplication errors.

**Personal contribution:** review and run the code, modify fixtures, explain rules,
and perform your own tuning before claiming personal execution. This is a practical
study artefact, not a certification credential or production-employment history.
