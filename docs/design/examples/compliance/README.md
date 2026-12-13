# Example compliance mappings

These are examples, not defaults (audit-report design §10). A mapping is a
judgement about an organisation's own control set, so the tool ships none
and never claims that a control is met. Copy a file, adapt it to your
controls, and pass it as the input with role `compliance-mapping`. The
report then lists each control with its evidence and an `evidence_status`
(`met`, `failing`, `incomplete`, `absent`).

Evidence ids are property ids from the reference audit report
(`../reference-audit-report.json`):

- `I1`–`I7` and `R1`: the invariants (`spikes/policy-language/inputs/invariants.md`);
- `I6.<target>`: translation soundness on each target.

| File | Framework | Controls |
|---|---|---|
| `soc2.yaml` | SOC 2 Trust Services Criteria | CC6.1, CC6.3 |
| `iso27001-2022.yaml` | ISO/IEC 27001:2022 Annex A | A.5.15, A.5.18, A.8.3 |
| `nist-800-53.yaml` | NIST SP 800-53 Rev. 5 | AC-3, AC-6, AC-6(10) |

NIST AC-6(10), "Prohibit non-privileged users from executing privileged
functions", replaces AC-6(9) from the original proposal. AC-6(9) is
"Log use of privileged functions", which verification does not evidence.
I5 proves AC-6(10).
