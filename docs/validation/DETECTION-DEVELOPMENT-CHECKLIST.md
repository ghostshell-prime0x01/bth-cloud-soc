
# BTH Cloud SOC — Detection Development Checklist

## Detection Identification
- [ ] Assign detection ID and descriptive name
- [ ] Define security objective and threat scenario
- [ ] Identify telemetry source and required fields
- [ ] Map relevant MITRE ATT&CK techniques

## Detection Engineering
- [ ] Define thresholds and correlation conditions
- [ ] Document assumptions and false positives
- [ ] Build Python reference model
- [ ] Generate synthetic test events
- [ ] Implement automated regression tests
- [ ] Test boundaries, missing fields, and event ordering
- [ ] Write KQL candidate
- [ ] Review KQL against Python reference behavior

## Evidence and Documentation
- [ ] Capture regression test output and exit status
- [ ] Document known limitations
- [ ] Update detection documentation
- [ ] Update EVIDENCE-REGISTER.md
- [ ] Review Git changes
- [ ] Commit and push offline candidate

## Azure Validation — Deferred
- [ ] Verify actual table schema and field mappings
- [ ] Execute KQL in Log Analytics
- [ ] Generate controlled test telemetry
- [ ] Verify detection results and false positives
- [ ] Measure query performance
- [ ] Configure Sentinel analytics rule
- [ ] Validate incident generation and deduplication
- [ ] Capture screenshots and live evidence
- [ ] Update deployment and validation status
```

Save using `Ctrl + O`, `Enter`, then `Ctrl + X`.

Afterward, we'll start **WIN-003 — Suspicious Privileged Group Membership Changes**, beginning with Event IDs 4728, 4732, and 4756.

Our immediate objective is to complete the entire offline detection library, then tackle the remaining Version 2 engineering work that doesn't require Azure.

The broader direction remains **V1 historical reconstruction → V2 reproducible infrastructure and validated detections → future modular BTH security platform**. The 15-rule target and Phases 6–10 give us a proposed working plan, which we can refine as the project develops. <MemoryCite />

**Next checkpoint:** Tell me **“Detection checklist saved”**, and we'll begin WIN-003's technical specification.
