# Centipede v0.4.0 | Preliminary Application Security & Functional Assessment

**Analyst:** Ali Abbas  
**Assessment dates:** 19–20 December 2026  
**Software:** Centipede v0.4.0 (Pozware)  
**Environment:** VMware Workstation, isolated LAN segment  
**Assessment status:** Initial testing complete; further security validation out of scope

> [!IMPORTANT]
> This is a limited, permission-based assessment of an independently developed application. It is **not** a penetration test, formal code audit, security certification, or proof that the software is free of vulnerabilities. Screenshots and findings should only be published with the developer's permission.

## Overview

I evaluated Centipede, a Windows network self-audit application, in a controlled virtual lab. The aim was to practise an evidence-based cybersecurity workflow: verify a downloaded installer, observe endpoint activity, establish known network conditions, compare the application's findings against independent checks, and document limitations.

**Key outcome:** Centipede detected two deliberately reachable services on a Debian target, then correctly reported the closure of one service in a subsequent scan. Initial antivirus screening found no threats, but comprehensive security testing was not performed.

## Objectives

- Verify installer integrity against a developer-provided SHA-256 digest.
- Perform initial Microsoft Defender screening.
- Observe installation/runtime activity using Process Monitor.
- Configure and verify a private VMware test network.
- Compare network-scan results against independently verified service availability.
- Test whether changes to accessible services are reflected between scans.
- Record useful feedback while distinguishing observations from confirmed defects.

## Lab environment

| VM | IPv4 address | Role |
| --- | --- | --- |
| Windows 11 | `10.10.10.10/24` | Centipede scanner and PowerShell connectivity checks |
| Kali Linux | `10.10.10.20/24` | Connectivity verification; not a full scan target |
| Debian 12 | `10.10.10.30/24` | Controlled service test target |
| Ubuntu 24.04 | `10.10.10.40/24` | Connectivity verification; not a full scan target |

**Network:** `Centipede-Isolated-Lab` (VMware LAN segment), static IPs, no configured default gateway. The VMs successfully communicated within the segment. The test plan required no additional NAT/Bridged adapters to be connected during scanning. A successful ping by itself is not proof of isolation.

**Tools:** PowerShell (`Get-FileHash`, `Test-NetConnection`), Microsoft Defender, Process Monitor, VMware Workstation, Linux `ip`, `ss`, `curl`, UFW, `tcpdump`, and Python's built-in HTTP server.

> **Evidence placeholder:** `evidence/01-vmware-lab-settings.png`  
> *VMware LAN segment and network-adapter settings (redact host details).*

## Scope and permission

Testing was undertaken with the developer's agreement and limited to a personally controlled lab. The Centipede target scope was restricted to the Debian VM at `10.10.10.30/32`. No home-network devices or third-party systems were intended targets. No exploitation, credential attacks or stress testing were conducted.

## Methodology and findings

### 1. Installer integrity (PASS)

I calculated the SHA-256 digest of the extracted `Centipede-Setup.exe` using PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 -Path "C:\Users\Ali\Downloads\Centipede-Setup-0.4.0\Centipede-Setup.exe"
```

**Digest:**

```text
DEAC81ACE27B5744A57719E8251DF14FB44DF5122AB1B5C81A9CEFE27F7BA59E
```

It matched the digest supplied by the developer (case-insensitive comparison). **This verifies consistency with the developer's reference file, not whether that file is safe.**

> **Evidence placeholder:** `evidence/02-sha256-matching-hash.png`  
> *PowerShell digest and developer comparison; redact usernames if desired.*

### 2. Antivirus and installer reputation (SCREENING COMPLETED)

Microsoft Defender custom scan: **1 file scanned, 0 threats detected**. Windows SmartScreen displayed an **unknown publisher** warning on the host. Inside the offline VM, SmartScreen could not be reached. These messages were recorded as installer/reputation observations, not evidence of malware.

> **Evidence placeholder:** `Coming soon`  
> *Defender scan status.*
>
> **Evidence placeholder:**  
> *Installer warning (protect personal details).*
> 
> ![Evidence](https://github.com/AlAbbas-cloud/Centipede-v0.4.0/blob/main/Running%20.png)

### 3. Endpoint runtime observation (INITIAL REVIEW)

Process Monitor captured **387,747 total system events** in one runtime session. Filtering revealed Centipede-related file, Registry and process activity; event counts are not counts of security issues.

- Two `Centipede.exe` process instances and Edge WebView2 child processes were observed.
- Writes to a temporary `_MEI...` folder were consistent with, but did not confirm, PyInstaller-style packaging.
- A separate temporary-file write and Registry writes involving Windows internet-zone settings were observed. Their purpose and impact were not fully established.

**Conclusion:** No observed event established malicious behaviour. This was not exhaustive endpoint analysis or an installation-diff audit.

> **Evidence placeholder:** `evidence/05-procmon-process-tree.png`  
> *Process tree with application and WebView2 processes.*
>
> **Evidence placeholder:** `evidence/06-procmon-file-registry-activity.png`  
> *Filtered filesystem/Registry events; omit unrelated private paths.*

### 4. Controlled service discovery

Initially, Centipede returned **0 open services** for Debian. Debian's UFW default-deny incoming policy restricted TCP access. I then established a known test service and allowed the Windows scanner to reach it with a narrowly scoped firewall rule.

**Test HTTP listener (Debian):**

```bash
mkdir -p ~/centipede-test
cd ~/centipede-test
python3 -m http.server 8080 --bind 10.10.10.30
```

**Independent check (Windows):**

```powershell
Test-NetConnection -ComputerName 10.10.10.30 -Port 8080
```

The eventual result was `TcpTestSucceeded : True`. Debian also returned `HTTP/1.0 200 OK` to a local `curl` request. TCP 22 was independently made reachable for the test as well.

**Prior packet capture:** A Centipede scan produced inbound TCP SYN attempts to ports `80`, `443`, `22`, `445`, and `3389` (two observed attempts per port), but no attempt to `8080` was seen in that particular capture. A later scan *did* identify `8080`, so that capture cannot establish fixed port coverage or a scanner defect. The capture filter observed only scanner-to-Debian TCP packets, not responses.

> **Evidence placeholder:** `evidence/07-tcpdump-syn-ports.png`  
> *Filtered TCP SYN capture showing observed destination ports.*
>
> **Evidence placeholder:** `evidence/08-tcp-8080-test-success.png`  
> *PowerShell `TcpTestSucceeded : True` for port 8080.*

### 5. Service identification (CONTROLLED FUNCTIONAL PASS)

In **Scan #5**, Centipede reported:

| Host | TCP port | Service | Reported version |
| --- | ---: | --- | --- |
| `10.10.10.30` | 22 | `openssh` | OpenSSH 9.6p1 |
| `10.10.10.30` | 8080 | `simplehttp` | SimpleHTTP 0.6 |

The HTTP identification was consistent with the observed Python server response. The SSH version string was not independently validated against the installed package in this assessment.

> **Evidence placeholder:** `evidence/09-scan-5-services.png`  
> *Centipede listing both open services.*
>
> **Evidence placeholder:** `evidence/10-scan-5-report.png`  
> *PDF report excerpt, with scope and service details.*

### 6. Service change detection (CONTROLLED FUNCTIONAL PASS)

After stopping the test HTTP server with `Ctrl+C`, I ran **Scan #6** against the same Debian target.

| Measurement | Scan #5 | Scan #6 |
| --- | --- | --- |
| Services reported | 2 | 1 |
| TCP 22 / OpenSSH | Present | Present |
| TCP 8080 / SimpleHTTP | Present | Absent |

Centipede's **Changes since last scan** panel expressly stated:

```text
- closed 10.10.10.30:8080 (simplehttp)
```

This supports a **pass for the tested change-detection scenario**. It does not verify all service or change-detection cases.

> **Evidence placeholder:** `evidence/11-scan-6-closed-port-change.png`  
> *Services screen showing the closed-8080 history entry.*
>
> **Evidence placeholder:** `evidence/12-scan-6-report.png`  
> *PDF report excerpt showing only OpenSSH.*

## Result summary

| Area | Outcome | Important qualification |
| --- | --- | --- |
| Installer SHA-256 | Match | Not a malware-safety guarantee |
| Defender screening | No threats detected | One-file scan only |
| Runtime process/file/Registry review | Observations recorded | No exhaustive security conclusion |
| Isolated lab connectivity | Working | Network topology must remain isolated |
| Known service discovery | Passed for two services | Limited target and ports |
| Service change detection | Passed for one closure | Not a complete regression suite |
| PDF export | Worked | Report accuracy tested only for these scenarios |
| CVE correlation | Not validated | Offline test environment; zero CVEs inconclusive |

## Potential improvements and unresolved questions

1. **Installer trust:** Consider documenting the unsigned/unknown-publisher experience and investigating code signing.
2. **Scan transparency:** Document the ports/methods scanned, or expose configurable scan profiles if appropriate.
3. **Dashboard state:** An earlier scan displayed a 'No scan yet' message despite a scan timestamp; it did not recur in later screenshots. Reproduction required before treating it as a confirmed bug.
4. **CVE enrichment:** Evaluate the NVD feature with an approved test setup and explicitly report unavailable lookups separately from zero matches.
5. **Endpoint behaviour:** Confirm the purpose of observed temporary extraction and Registry operations with the developer.

## Limitations

This project did **not** include source-code review, authentication testing, exploitation, stress/performance testing, exhaustive port scanning, a complete installation-change comparison, or comprehensive endpoint and packet analysis. Kali and Ubuntu participated in connectivity checks but were not independently assessed as scan targets. No CVE findings were independently verified. **No confirmed vulnerability was identified in the testing performed; security cannot be guaranteed.**

## Learning outcomes

- Built and troubleshot a private, multi-OS VMware lab.
- Distinguished IP reachability from TCP service accessibility and firewall filtering.
- Used SHA-256 hashing and antivirus screening as separate checks.
- Filtered Process Monitor telemetry and interpreted TCP SYN capture evidence.
- Designed positive and negative functional tests using known service states.
- Wrote findings with explicit scope, evidence, uncertainty and limitations.

## Repository evidence guide

Create an `evidence/` directory and add only screenshots you have permission to share. The filenames referenced above are **placeholders**, not files already included in this README. Redact usernames, local paths, credentials, API keys and any identifying data before committing. Avoid publishing full raw logs or third-party code without permission.

## Conclusion

Within the defined test scope, Centipede v0.4.0 detected two reachable services and correctly marked one as closed on the next scan. The exercise demonstrates an evidence-led testing workflow while preserving the distinction between **successful functional tests** and **unproven overall application security**.

---

*Independent learning project. Not an endorsement, security certification or comprehensive penetration test.*
