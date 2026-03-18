# GitHub Issues - Ready to Create

Copy each issue into GitHub to create them.

---

## ISSUE #1: [P1] Design - AppleScript Behavioral Analysis Engine

**Title:** [P1] Design - AppleScript Behavioral Analysis Engine

**Description:**
Every macOS infostealer (AMOS, Poseidon, Banshee) uses the same credential harvesting pattern via osascript. Current EDR tools cannot see script content—there is no macOS equivalent to Windows AMSI.

**Current Detection Rate:** 10%  
**Target Detection Rate:** ≥95%

**Requirements:**
- Design Unified Log subscription to com.apple.appleevents subsystem
- Design real-time Apple Event streaming and parsing
- Design behavioral pattern detection (display dialog + hidden answer)
- Design correlation with ES_EVENT_TYPE_NOTIFY_EXEC
- Design Keychain access detection (security CLI with -wa flag)
- Design false positive filtering (Alfred, Keyboard Maestro, Automator)

**Success Criteria:**
- ✅ Detects 95%+ of AMOS family samples
- ✅ Alert generated within 100ms
- ✅ <0.1% false positive rate on legitimate automation

**Related Docs:** docs/AMOSKYS_Threat_Landscape_Kill_Chain_Analysis.md (Section 1.1, 2.2, 3.1)

---

## ISSUE #2: [P1] Implementation - Unified Log Real-Time Parser

**Title:** [P1] Implementation - Unified Log Real-Time Parser

**Description:**
Build the real-time Unified Log parsing engine that subscribes to com.apple.appleevents at debug level and streams Apple Events.

**Technical Requirements:**
- Stream logs via `log stream --level debug --subsystem com.apple.appleevents`
- Parse binary .tracev3 format in real time
- Extract: source process, target app, event class, event ID, parameters, timestamp
- Maintain event queue (max 10,000 events, circular buffer)
- Implement backpressure handling for high-volume periods

**Success Criteria:**
- ✅ Parse ≥100K events/second without dropping
- ✅ Memory overhead <50MB per 1M events
- ✅ Latency <10ms from log write to parsing complete

**Depends On:** Issue #1 (design approval required first)

---

## ISSUE #3: [P1] Implementation - Apple Event Pattern Detection

**Title:** [P1] Implementation - Apple Event Pattern Detection

**Description:**
Implement behavioral pattern detection for credential harvesting using Apple Event streams from Issue #2 parser.

**Detection Patterns:**
1. Credential Dialog Pattern: osascript → display dialog → Keychain access → security CLI
2. Browser Data Harvesting: osascript → file open (Chrome/Safari DB) → compression → exfil
3. SSH Key Harvesting: osascript → read ~/.ssh/ → compression → curl POST

**Success Criteria:**
- ✅ Detects ≥95% of AMOS samples
- ✅ Detects ≥90% of Poseidon samples
- ✅ Detects ≥85% of Banshee samples
- ✅ <0.1% false positive rate

**Testing:** Run against 20+ real samples from Red Canary Malet dataset

**Depends On:** Issue #2 (must be merged first)

---

## ISSUE #4: [P2] Design - Cross-Application Link Provenance Architecture

**Title:** [P2] Design - Cross-Application Link Provenance Architecture

**Description:**
34%+ of phishing arrives outside email (iMessage, Teams, Slack, Discord) with ZERO inline security scanning. Need to trace complete chain: link → browser → download → execution.

**Current Detection Rate:** 5%  
**Target Detection Rate:** 80%+

**Requirements:**
- Design XPC event correlation: Messages/Teams/Slack → Safari
- Design browser URL launch detection
- Design download file correlation: URL → .dmg → extension
- Design execution chain: .dmg mount → .app launch → compromise
- Design temporal correlation (60-second window)
- Design false positive filtering

**Success Criteria:**
- ✅ Complete provenance chain reconstruction
- ✅ Temporal accuracy ±100ms
- ✅ <5% false positive rate

---

## ISSUE #5: [P2] Implementation - ES Framework Event Correlation Engine

**Title:** [P2] Implementation - ES Framework Event Correlation Engine

**Description:**
Build event correlation engine connecting XPC spawning, process creation, file downloads, and execution across 60-second time window.

**Technical Requirements:**
- Subscribe to ES_EVENT_TYPE_NOTIFY_XPC_CONNECT for messaging apps
- Track ES_EVENT_TYPE_NOTIFY_EXEC for Safari/Chrome with URL parameters
- Track ES_EVENT_TYPE_NOTIFY_CREATE for file downloads with quarantine
- Track ES_EVENT_TYPE_NOTIFY_MOUNT for DMG mount events
- Build directed acyclic graph (DAG) of event dependencies
- Implement query interface for correlation queries

**Success Criteria:**
- ✅ Reconstruct complete kill chains with ≥99% accuracy
- ✅ Memory: <100MB per 10K tracked events
- ✅ Query latency: <50ms per correlation query

**Depends On:** Issue #4 (design approval)

---

## ISSUE #6: [P2] Implementation - Messaging App URL Reputation

**Title:** [P2] Implementation - Messaging App URL Reputation

**Description:**
Implement URL reputation checking for links arriving via non-email channels.

**Requirements:**
- Integrate with URL reputation APIs (URLhaus, Google Safe Browsing, VirusTotal)
- Cache reputation data (avoid rate limits)
- Alert on: known malicious domains, recently registered (<30 days), typosquatting, cert mismatches
- Support offline operation (cached data)

**Success Criteria:**
- ✅ Detect ≥80% of known malicious domains
- ✅ <10% false positive rate
- ✅ Cache hit rate: ≥95%

---

## ISSUE #7: [P3] Design - C2 Detection via Beaconing & TLS Fingerprinting

**Title:** [P3] Design - C2 Detection via Beaconing & TLS Fingerprinting

**Description:**
Infostealers exfiltrate via curl to C2 servers. Current detection fails: reputation bypassed, ports useless (80/443), volume masked. Need behavioral C2 detection.

**Requirements:**
- Design connection beaconing analysis (inter-arrival time distribution)
- Design TLS fingerprinting (JA3/JA4 hashes)
- Design process context correlation (unsigned binary → new domain)
- Design temporal anomaly detection (unusual hours/processes)
- Design exfiltration volume monitoring (large POST from non-browser)

**Success Criteria:**
- ✅ Detect C2 beaconing within first 5 connections (vs 30+ current)
- ✅ <2% false positive rate
- ✅ TLS fingerprint database: ≥10K known-good signatures

---

## ISSUE #8: [P3] Implementation - ES Socket Event Parser

**Title:** [P3] Implementation - ES Socket Event Parser

**Description:**
Stream ES_EVENT_TYPE_NOTIFY_SOCKET_CONNECT events and extract connection telemetry.

**Technical Requirements:**
- Extract: source process (PID, path, signature), destination IP:port, connection state
- Capture TLS handshake parameters
- Correlate with DNS resolution (query → response)
- Build connection history database

**Success Criteria:**
- ✅ Parse all socket connections without dropping
- ✅ TLS parameters captured for ≥95% of connections
- ✅ DNS correlation accuracy ≥98%

---

## ISSUE #9: [P3] Implementation - Beaconing Detection Algorithm

**Title:** [P3] Implementation - Beaconing Detection Algorithm

**Description:**
Implement beaconing analysis using socket event streams from Issue #8.

**Requirements:**
- Inter-arrival time distribution (regular vs random)
- Jitter pattern analysis (realistic vs malware)
- Connection success rate (retry patterns)
- Payload size distribution
- Alert confidence scoring

**Success Criteria:**
- ✅ Detects beaconing within 5 connections
- ✅ <2% false positive rate
- ✅ Tested against 20+ C2 servers

**Depends On:** Issue #8

---

## ISSUE #10: [P4] Design - Behavioral Baselines for System Modifications

**Title:** [P4] Design - Behavioral Baselines for System Modifications

**Description:**
Current persistence monitoring just tracks file changes. But not all changes are suspicious. Need statistical baselines to distinguish normal from malware.

**Requirements:**
- Design baseline learning (7-30 days)
- Design normal change patterns
- Design anomaly scoring
- Design process context correlation (signed vs unsigned)
- Design temporal anomaly detection

**Success Criteria:**
- ✅ Baseline learning: 7-30 days
- ✅ Distinguish Homebrew from malware: ≥99% accuracy
- ✅ <0.1% false positive rate

---

## ISSUE #11: [P4] Implementation - Persistence Baseline Engine

**Title:** [P4] Implementation - Persistence Baseline Engine

**Description:**
Build statistical baseline engine for persistence patterns.

**Technical Requirements:**
- Learn normal modification patterns (first 7-30 days)
- Detect deviations using statistical tests
- Correlation with process context (signed vs unsigned)
- Temporal anomaly detection

**Success Criteria:**
- ✅ Baseline learning complete in 7-30 days
- ✅ ≥99% accuracy distinguishing Homebrew from malware
- ✅ <0.1% false positive rate

**Depends On:** Issue #10

---

## ISSUE #12: [P5] Design - Quarantine Attribute Monitoring

**Title:** [P5] Design - Quarantine Attribute Monitoring

**Description:**
Gatekeeper protection depends on com.apple.quarantine extended attribute. Attackers remove it. Need to detect removal and track quarantine bypasses.

**Requirements:**
- Monitor ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR for com.apple.quarantine
- Correlate with process: Finder (legitimate) vs xattr CLI (suspicious)
- Track archive extraction: unzip, tar, ditto
- Monitor ES_EVENT_TYPE_NOTIFY_EXEC for quarantine-less files

**Success Criteria:**
- ✅ Detect 100% of quarantine removal attempts
- ✅ <0.1% false positive rate

---

## ISSUE #13: [P5] Implementation - Extended Attribute Monitoring

**Title:** [P5] Implementation - Extended Attribute Monitoring

**Description:**
Implement ES event filtering and correlation for extended attributes.

**Technical Requirements:**
- Filter ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR events
- Correlate with source process
- Track quarantine history per file
- Alert on suspicious patterns

**Success Criteria:**
- ✅ Detect 100% of quarantine removal
- ✅ <0.1% false positive rate
- ✅ <10ms latency per event

**Depends On:** Issue #12

