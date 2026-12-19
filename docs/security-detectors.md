# Security detectors

`e3d-netdoctor report` runs a set of deterministic, rule-based security detectors over the
same capture it uses for the slowdown diagnosis. No AI call is involved in detection — the
same capture always produces the same findings — and every finding says what it saw and what
else could explain it.

> **These are indicators worth investigating, not proof of compromise.** A 30-second capture
> only sees what happened during those 30 seconds. "No findings" does not mean the network is
> clean.

Only analyze traffic on networks you are authorized to monitor.

## How it shows up in a report

- A **Security Indicators** section in the Markdown, HTML and JSON reports (`findings.security`).
- If any finding is **high** severity, the verdict headline becomes **Suspicious traffic**.
  The performance read (`Likely Upstream/ISP`, etc.) is kept under
  `findings.verdict.performanceVerdict`, so nothing about the slowdown diagnosis is lost.
- Lower-severity findings are listed but do not change the headline verdict.

Each finding has:

| Field | Meaning |
|---|---|
| `detector` | Which rule fired (e.g. `arp-spoofing`) |
| `title` | Human-readable name |
| `severity` | `high` / `medium` / `low` — how bad it is *if true* |
| `confidence` | `High` / `Medium` / `Low` — how sure the rule is, given a short capture |
| `mitre` | Coarse MITRE ATT&CK technique IDs (a rule either maps to one or it doesn't; nothing is inferred) |
| `rationale` | The evidence in plain English, including benign explanations |
| `evidence` | Structured details (addresses, ports, counts) for agents to quote |

Example (`findings.security.findings[0]`):

```json
{
  "id": "arp-conflict:192.168.1.1",
  "detector": "arp-spoofing",
  "title": "ARP spoofing: one IP claimed by multiple MACs",
  "severity": "high",
  "confidence": "High",
  "mitre": ["T1557.002"],
  "rationale": "192.168.1.1 was announced by 2 different MAC addresses (...). Two devices answering for one IP is the signature of ARP cache poisoning (or a duplicate-IP misconfiguration / failover pair).",
  "evidence": { "ip": "192.168.1.1", "macs": [{ "mac": "aa:aa:aa:aa:aa:01", "packets": 1 }, { "mac": "aa:aa:aa:aa:aa:66", "packets": 1 }] }
}
```

## The detectors

### High confidence — cheap, near-deterministic signals

| Detector | Fires when | MITRE |
|---|---|---|
| **ARP spoofing** | One IP is announced by 2+ MAC addresses; or one MAC sends 10+ gratuitous ARPs | T1557.002 |
| **Rogue DHCP** | 2+ different DHCP servers send Offers/ACKs | T1557.003 |
| **Cleartext credentials** | FTP `PASS`; Telnet traffic; HTTP Basic `Authorization`; an HTTP form body with a password-style field (`password`, `passwd`, `pwd`, …) | T1040, T1552 |
| **Weak TLS** | A server negotiates SSL 3.0 (high), TLS 1.0 or TLS 1.1 (medium) | T1040 |
| **Expired certificate** | A server presents a certificate whose notAfter date is before the capture time | T1557 |
| **Blocklist hit** | A contacted IP, DNS name or TLS SNI matches your `--blocklist` file (domains match subdomains too) | T1071 |

### High–medium confidence

| Detector | Fires when | MITRE |
|---|---|---|
| **Port scan** | One source sends SYNs to 15+ distinct ports on one host, with 20+ unanswered attempts | T1046 |
| **Host sweep** | One source probes one port on 15+ distinct hosts, with 20+ unanswered attempts | T1046 |
| **Lateral-movement fan-out** | One internal host opens SMB/RDP/SSH/WinRM/MSRPC/NetBIOS connections to 5+ distinct internal hosts | T1021, T1046 |
| **LLMNR / NBT-NS poisoning** | One host answers LLMNR/NBT-NS queries for 2+ different names from 2+ different askers (the Responder pattern) | T1557.001 |
| **Self-signed certificate** | A server sends exactly one certificate whose issuer and subject names are identical (low severity; common on internal devices) | T1557 |

### Low confidence — shipped, but labeled as weak on purpose

A short capture cannot confirm these. They appear as low-confidence leads, and none of them
can make the verdict "Suspicious traffic" by themselves (their severity is medium or low).

| Detector | Fires when | Why it's weak |
|---|---|---|
| **Beaconing** | 6+ connections to one external host:port at regular intervals (jitter ≤ 15%, mean interval ≥ 1 s) | Polling apps and keepalives look identical |
| **DNS tunneling pattern** | 15+ unique subdomains under one parent domain with high average entropy (≥ 3.5 bits/char) or very long labels. Entropy alone never fires it | CDNs and anti-abuse services use random-looking names |
| **Heavy TXT/NULL querying** | 10+ TXT/NULL DNS queries from one client | Legitimate for some mail/anti-spam lookups |
| **Multiple external resolvers** | One device queries 2+ external DNS resolvers directly | Normal for some browsers and VPNs |
| **New destinations** | With `--baseline`, a device contacts 3+ external addresses absent from the earlier capture | CDNs rotate addresses constantly |

### Deliberately not built

- **JA3/SNI-mismatch scoring** — needs a maintained fingerprint feed and is brittle under TLS 1.3.
- **ICMP tunneling** — rare, and noisy.
- **Volume-only exfiltration** — with no baseline, "a lot of bytes" is not evidence of anything.

These choices came out of a multi-model review of the planned detector list; the weak-on-a-
short-capture ratings above reflect its consensus.

## Command-line flags

All on `e3d-netdoctor report <pcap>`:

| Flag | Effect |
|---|---|
| `--blocklist <file>` | Text file, one IP or domain per line (`#` comments; `*.example.com` and `example.com` both match subdomains). Deterministic — no network lookups |
| `--narrative` | Write the report summary with an AI model using your own `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY`). Free, no e3d credits. Sends the structured findings summary (not raw packets); combine with `--redact`. Errors out if no key is set; falls back to the template if the provider call fails |
| `--save-baseline <file>` | Write this capture's per-device external destinations as JSON |
| `--baseline <file>` | Compare this capture to a saved baseline; only devices present in the baseline are compared |
| `--no-security` | Skip the detectors (and the second `tshark` pass) entirely |

`paid-report` runs the detectors too, and the AI narrative is told about high-severity
findings and instructed never to present them as proof of compromise. The blocklist and
baseline flags are currently `report`-only.

## Privacy

- **Credential values are never read into a report.** Passwords, usernames, Basic-auth
  strings and Telnet keystrokes are reduced to a yes/no flag at parse time; only the fact
  that a cleartext exchange happened is recorded.
- With `--redact`, finding details (addresses, MACs, domains, the rationale text) are
  withheld; only the detector, severity, confidence and MITRE IDs remain, so a redacted
  report is safe to share.
- Parsing is local. Raw packets are never sent anywhere, including to the AI narrative.

## How it works

1. The existing `tshark` pass extracts IP-level records (ports, SYN/ACK flags, timestamps).
2. A second, filtered `tshark` pass extracts ARP, DHCP, DNS/LLMNR/NBT-NS, TLS handshake,
   FTP, Telnet and HTTP-auth fields. If this pass fails, the slowdown report still completes
   and a warning notes that the security detectors ran on IP traffic only.
3. Pure functions in `src/securityDetectors.js` turn those records into findings. Thresholds
   are defined in one place (`SECURITY_DEFAULTS`).
