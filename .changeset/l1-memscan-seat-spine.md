---
"fathom": minor
---

Memory-scan family (scan_new / scan_next / scan_results / scan_aob) over the new seat-session spine: runtime tools take a seat-session handle, never a bare PID, and refuse targets outside the isolated seat. Scan sessions persist as deterministic artefacts.
