# LIN-002 | Successful SSH authentication after repeated failures

A successful OpenSSH authentication matches when at least five distinct failed authentication records share its destination host, account, and SSH client IP in the preceding 10 minutes. The failure interval is open at both ends. A failure exactly 10 minutes before the success or at the same timestamp is excluded. Each qualifying success produces one result with the failure count, first and last failure times, and the original success message.

## Microsoft Sentinel setup

Run the query every five minutes with a 15-minute query lookback. Alert when the query returns results. The query evaluates successes in the most recent five minutes, excluding the start and including the end. It uses `TimeGenerated` for ordering. Confirm collection delay and timestamp precision in the target workspace before relying on these schedule settings.

The query reads `Syslog` and recognizes OpenSSH `Failed … for … from … port …` and `Accepted … for … from … port …` messages from `sshd`, `sshd-auth`, and `sshd-session`. It accepts IPv4 and IPv6 client addresses and handles the optional `invalid user` marker. Generic PAM failure messages are excluded to avoid counting both a PAM message and an OpenSSH failure for the same attempt.

The host key uses trimmed, lowercase `HostName` with `Computer` as a fallback. The account is case-sensitive. The client IP comes from the message and is compared as lowercase text, so equivalent IPv6 spellings must be consistent in the source. Authentication method and client port may change between attempts. Duplicate normalized records with the same timestamp, process ID and original message count once. [Microsoft Sentinel Syslog table schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)

## Validation

Run `python3 -B detections/linux/tests/test_lin002.py -v` from the workspace root. The local Python model uses the query's parser and settings with synthetic Syslog rows. It covers exact-threshold and below-threshold counts, time boundaries, duplicate rows, each grouping key, IPv6, process and hostname variants, and unrelated or unusable records. The exact-threshold test also checks the alert evidence.

Sentinel execution and distribution-specific message coverage remain unverified. LIN-001 uses decoded journal records for offline validation. LIN-002 targets the Sentinel Syslog schema. The manual's proposed Linux coverage describes this correlation and calls out message format variation.

When a KQL environment is available, generate a standalone query with
`python3 -B detections/linux/tests/build_fixture.py`. It supplies an inline
`Syslog` table and a fixed clock to the detection. The expected result is one
row for `lab-match`, with `FailureCount = 5`, `FirstFailure = 11:59:55 UTC`,
`LastFailure = 11:59:59 UTC`, and `SuccessTime = 12:00:00 UTC` on 2026-01-01.
The other hosts exercise four failures, a fifth failure from a different IP,
and a fifth failure exactly 10 minutes before success.
