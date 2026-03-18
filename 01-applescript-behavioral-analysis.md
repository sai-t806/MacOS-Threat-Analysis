# Detection Specification: AppleScript Behavioral Analysis

**Status:** Design Phase  
**Linked GitHub Issue:** #1  
**Linked Threat Analysis:** [Section 1.1 Stage 3](../AMOSKYS_Threat_Landscape_Kill_Chain_Analysis.md#stage-3-the-fake-password-dialog-osascript) | [Section 2.2](../AMOSKYS_Threat_Landscape_Kill_Chain_Analysis.md#22-the-applescript-inspection-gap) | [Section 3.1](../AMOSKYS_Threat_Landscape_Kill_Chain_Analysis.md#31-priority-1-applescript-behavioral-analysis)

---

## Executive Summary

Every macOS infostealer relies on a credential harvesting pattern using `osascript`. Current EDR solutions are blind to this because:

1. The ES Framework truncates/omits inline script content
2. There is no macOS equivalent to Windows AMSI
3. Even when the process executes, the behavioral context (what the script *did*) is invisible

This specification describes how AMOSKYS will detect 95%+ of credential harvesting attempts by combining:
- **Real-time Unified Log parsing** of Apple Events (what the script did)
- **ES Framework EXEC events** (when/where the script ran)
- **Behavioral pattern matching** (characteristic sequences of operations)

---

## Threat Context

### Attack Pattern (Documented in Analysis)

```applescript
osascript -e 'display dialog "macOS needs your password\n  to continue" 
  default answer "" with hidden answer\n  buttons {"Continue"} 
  default button 1 with icon caution'
```

**Attack Flow:**
```
1. User receives malicious .dmg (iMessage, email, etc.)
2. .dmg mounted as virtual disk
3. .app extracted and launched (Gatekeeper bypassed)
4. Malware process executes osascript with credential dialog
5. User enters password (appears to be legitimate OS prompt)
6. osascript captures password to stdout
7. Malware pipes password to: sudo -S (privilege escalation)
                              security find-generic-password -wa (Keychain access)
8. All browser passwords/SSH keys/crypto wallets stolen
9. Data compressed and exfiltrated via curl
```

### Why Current Tools Fail

| Current Tool | Visibility | Why It Fails |
|---|---|---|
| CrowdStrike Falcon (macOS) | ✓ Sees osascript EXEC event | ✗ No script content; can't correlate with password capture |
| SentinelOne (macOS) | ✓ Sees osascript EXEC event | ✗ No script content; no behavioral correlation |
| Jamf Protect | ✓ Sees osascript EXEC event | ✗ No AppleScript behavioral analysis |
| Microsoft Defender | ✓ Sees osascript EXEC event | ✗ No Unified Log integration on macOS |

**AMOSKYS Approach:** Use Unified Log Apple Events to see *what the script did* (display dialog, Keychain access, file operations), then correlate with ES EXEC to link to source process.

---

## Detection Architecture

### Component 1: Unified Log Event Stream

**Subsystem:** `com.apple.appleevents`  
**Level:** Debug (required for visibility)  
**Source:** Kernel-provided Apple Events log stream

**Streaming Mechanism:**
```bash
log stream --level debug --subsystem com.apple.appleevents \
  --predicate 'process == "osascript"'
```

**Log Entry Example:**
```
Timestamp    [com.apple.appleevents] osascript(12345) → System Events
Event Type   kAEAnswer (user confirmed dialog)
Parameters   button index 1 (user clicked "Continue")
```

### Component 2: ES Framework EXEC Events

**Event Type:** `ES_EVENT_TYPE_NOTIFY_EXEC`  
**Process:** osascript  
**Argument Capture:** Command-line args including script (via `-e` flag)

**ES Event Example:**
```json
{
  "event_type": "ES_EVENT_TYPE_NOTIFY_EXEC",
  "process": {
    "path": "/usr/bin/osascript",
    "pid": 12345,
    "ppid": 67890,
    "uid": 501,
    "is_platform_binary": true,
    "signing_id": "com.apple.osascript"
  },
  "args": [
    "/usr/bin/osascript",
    "-e",
    "display dialog \"macOS needs your password...\" with hidden answer"
  ],
  "timestamp": 1709251234567890
}
```

### Component 3: Behavioral Pattern Detection

**Pattern 1: Credential Dialog + Keychain Access**

```
Timeline:
  T0: osascript exec event
  T0+50ms: Apple Event: kAEAnswer (dialog confirmed)
  T0+200ms: security CLI exec: find-generic-password -wa
  T0+300ms: ES event: open() on ~/Library/Keychains/login.keychain-db

Confidence Score Formula:
  base_score = 0.95 (credential dialog)
  + 0.05 (Keychain access within 500ms)
  = 1.0 (but capped at 0.99 to allow for unknown unknowns)
```

**Pattern 2: Credential Dialog + Browser Password Theft**

```
Timeline:
  T0: osascript exec event
  T0+50ms: Apple Event: kAEAnswer
  T0+200ms: ES event: open() on ~/Library/Application Support/Google/Chrome/Default/Login Data
  T0+250ms: ES event: open() on ~/Library/Safari/History.db
  T0+300ms: ditto exec (archive creation)
  T0+400ms: curl exec (exfiltration)

Confidence Score:
  base_score = 0.95 (credential dialog)
  + 0.04 (browser password DBs accessed)
  + 0.005 (archive creation + exfiltration)
  = 0.995 → capped at 0.99
```

**Pattern 3: Multiple Credential Dialogs (Phishing Loop)**

```
Timeline:
  T0: osascript #1 with credential dialog
  T0+3s: osascript #2 with credential dialog (user re-entered, thinking first was wrong)
  T0+6s: osascript #3 with credential dialog

Confidence Score:
  base_score = 0.95 (first dialog)
  + 0.04 (second dialog within 5s = higher confidence in phishing)
  + 0.005 (third dialog = certainty)
  = 0.995 → capped at 0.99
```

---

## Detection Requirements

### Requirement 1: Unified Log Subscription

**System Call:**
```swift
let logStore = try OSLogStore(scope: .currentProcessIdentifier)
let predicate = NSPredicate(
  format: "subsystem == 'com.apple.appleevents' AND level >= OSLogLevel.debug"
)
let context = OSLogEnumerationOptions.forward
let enumerator = try logStore.getEntries(matching: predicate, options: context)

for entry in enumerator {
  // Stream Apple Events in real time
  processAppleEvent(entry)
}
```

**Expected Event Volume:**
- Idle macOS: 10–50 events/second
- Moderate usage (browsing, email): 100–500 events/second
- Heavy usage (development, video editing): 1000–5000 events/second
- Malware activity (rapid credential harvesting): 5000+ events/second

**Memory Budget:** <50MB for 10K buffered events

### Requirement 2: Apple Event Parsing

**Parse Fields:**
- `timestamp` (nanosecond precision)
- `sender_pid` (source process)
- `target_app` (recipient)
- `event_class` (e.g., `kCoreEventClass`)
- `event_id` (e.g., `kAEAnswer` for dialog confirmation)
- `parameters` (event-specific data)

**Critical Events to Monitor:**
| Event | Significance |
|---|---|
| `kAEAnswer` | Dialog was presented and user clicked button |
| `kAESetData` to clipboard | Credential stealer may be writing to clipboard |
| File access on Keychain paths | Browser/SSH key theft in progress |
| Process creation (security, curl, ditto) | Data exfiltration sequence starting |

### Requirement 3: Osascript-Specific Parsing

**Detect Script Content via Arguments:**

Even when full script is truncated, we can detect patterns:
```
osascript -e 'display dialog...' 
  → keyword "display" + "dialog" + "password" or "hidden"

osascript -e 'with hidden answer'
  → keyword "hidden" "answer" → credential input confirmed

osascript -l JavaScript
  → JXA script; parse differently than AppleScript
```

**Argument Extraction Fallback:**
If ES EXEC args truncated, fallback to procfs inspection:
```bash
cat /proc/[pid]/cmdline  # May require elevated privileges
```

### Requirement 4: Temporal Correlation Engine

**Query Pattern:** "What happened in the 2 seconds after osascript launched?"

```python
def correlate_events(osascript_exec_event, time_window_ms=2000):
    """
    Given osascript EXEC event at time T0, find all related events
    in time window [T0, T0 + time_window_ms]
    """
    
    related_events = []
    
    # Look for Apple Events from same PID
    for ae in apple_events:
        if (ae.sender_pid == osascript_exec_event.pid and 
            ae.timestamp <= osascript_exec_event.timestamp + time_window_ms):
            related_events.append(ae)
    
    # Look for child process creation (security, curl, ditto)
    for exec_ev in exec_events:
        if (exec_ev.ppid == osascript_exec_event.pid and
            exec_ev.timestamp <= osascript_exec_event.timestamp + time_window_ms):
            related_events.append(exec_ev)
    
    # Look for file operations (Keychain, browser DBs)
    for file_ev in open_events:
        if (file_ev.uid == osascript_exec_event.uid and
            file_ev.timestamp <= osascript_exec_event.timestamp + time_window_ms and
            is_sensitive_path(file_ev.path)):
            related_events.append(file_ev)
    
    return related_events
```

**Sensitivity Criteria:**
```python
SENSITIVE_PATHS = {
    '~/Library/Keychains/': 'keychain_access',
    '~/Library/Application Support/Google/Chrome': 'chrome_passwords',
    '~/Library/Safari/History.db': 'safari_data',
    '~/.ssh/': 'ssh_keys',
    '~/.gnupg/': 'gpg_keys',
    '~/Library/Application Support/Firefox/': 'firefox_data',
}

EXFIL_INDICATORS = {
    '/usr/bin/curl': 'network_exfil',
    '/usr/bin/ditto': 'data_compression',
    '/usr/bin/zip': 'data_compression',
    '/usr/bin/tar': 'data_compression',
}
```

### Requirement 5: False Positive Filtering

**Legitimate Use Cases to Whitelist:**

| Tool | Pattern | Action |
|---|---|---|
| **Alfred** | osascript with `display dialog` + user interaction logs show typing | Suppress (Alfred is legitimate automation) |
| **Keyboard Maestro** | osascript from `/Library/Application Support/Keyboard Maestro` | Suppress |
| **Automator** | osascript from system Automator runtime | Suppress |
| **Applescript Editor** | osascript from `com.apple.applescripteditor` | Suppress (user is testing script) |
| **System Preferences** | osascript for accessibility features | Suppress if signed by Apple |

**Whitelist Rules:**
```python
WHITELIST_PROCESSES = {
    '/Applications/Alfred.app/Contents/MacOS/Alfred': 'alfred',
    '/Library/Application Support/Keyboard Maestro': 'km',
    '/Applications/Automator.app': 'automator',
    '/Applications/AppleScript Editor.app': 'scripteditor',
}

def is_whitelisted(osascript_event):
    """Check if osascript launch is from whitelisted automation tool"""
    
    parent_process = get_parent_process(osascript_event.ppid)
    
    for whitelist_path, tool_name in WHITELIST_PROCESSES.items():
        if parent_process.path.startswith(whitelist_path):
            # Additional check: is parent process code-signed by Apple?
            if is_apple_signed(parent_process):
                return True, tool_name
    
    return False, None
```

---

## Alert Schema

```json
{
  "alert_id": "ae-cred-harvest-001",
  "timestamp": 1709251234567890,
  "severity": "critical",
  "confidence": 0.99,
  "threat_type": "credential_harvesting",
  "title": "Credential Harvesting via AppleScript Detected",
  "description": "Process launched osascript with credential dialog, followed by Keychain access and data exfiltration patterns",
  
  "evidence": {
    "primary_event": {
      "type": "osascript_exec",
      "process_path": "/usr/bin/osascript",
      "process_pid": 12345,
      "parent_pid": 67890,
      "parent_process": "/Applications/SteilerApp.app/Contents/MacOS/SteilerApp",
      "args_truncated": "display dialog 'macOS needs your password' with hidden answer",
      "timestamp": 1709251234567890
    },
    
    "supporting_events": [
      {
        "event_type": "apple_event",
        "event_id": "kAEAnswer",
        "description": "User confirmed dialog",
        "timestamp_offset_ms": 45
      },
      {
        "event_type": "file_open",
        "path": "~/Library/Keychains/login.keychain-db",
        "timestamp_offset_ms": 210
      },
      {
        "event_type": "exec",
        "process": "/usr/bin/security",
        "args": "find-generic-password",
        "timestamp_offset_ms": 250
      },
      {
        "event_type": "file_create",
        "path": "/tmp/out.zip",
        "timestamp_offset_ms": 1200
      },
      {
        "event_type": "socket_connect",
        "dest_ip": "1.2.3.4",
        "dest_port": 80,
        "process": "/usr/bin/curl",
        "timestamp_offset_ms": 1400
      }
    ]
  },
  
  "recommended_actions": [
    "Block process execution",
    "Terminate all child processes",
    "Quarantine Keychain databases",
    "Review browser password change history",
    "Scan for data exfiltration"
  ]
}
```

---

## Testing & Validation

### Test Case 1: AMOS Sample Detection

**Test Setup:**
- Run AMOS infostealer sample in isolated macOS VM
- Trigger credential harvesting sequence
- Verify AMOSKYS detects within 100ms

**Expected Output:**
```
Alert: credential_harvesting
Confidence: 0.99
Time to detect: 67ms
Evidence chain: osascript → dialog → keychain → exfil
```

**Acceptance Criteria:**
- ✅ Alert fires
- ✅ Confidence ≥0.95
- ✅ Alert within 100ms
- ✅ Complete evidence chain captured

### Test Case 2: False Positive - Alfred Automation

**Test Setup:**
- Create Alfred workflow that uses osascript with dialog
- Trigger workflow
- Verify AMOSKYS does NOT alert

**Expected Output:**
```
Event: osascript_exec
Classification: whitelisted (alfred_automation)
Action: suppress_alert
```

### Test Case 3: ClickFix Scenario

**Test Setup:**
- Simulate ClickFix attack:
  1. Malicious webpage writes payload to clipboard
  2. User pastes into Terminal
  3. Bash script downloads AMOS stealer
  4. Stealer launches osascript credential dialog

**Expected Output:**
```
Alert Chain:
  1. clipboard_write (js_to_clipboard)
  2. terminal_paste_from_clipboard
  3. bash_execute_from_clipboard
  4. curl_download (signature check: unsigned, new domain)
  5. osascript_exec (credential_harvesting)

Overall confidence: 0.99
Threat: ClickFix + infostealer
```

---

## Performance Requirements

| Metric | Requirement | Rationale |
|---|---|---|
| **Alert Latency** | <100ms | Timely response allows blocking before damage |
| **Memory Overhead** | <50MB | Typical endpoint running dozens of apps |
| **CPU Overhead** | <2% on idle system | Should not degrade user experience |
| **Unified Log Parsing** | ≥100K events/sec | Handle heavy system activity |
| **False Positive Rate** | <0.1% | Avoid alert fatigue |

---

## Implementation Phases

### Phase 1: Apple Event Streaming (Week 1–2)
- Implement Unified Log subscription
- Test event capture at scale
- Validate event quality

### Phase 2: Pattern Detection (Week 3–4)
- Implement behavioral pattern matching
- Confidence scoring algorithm
- Whitelist rule engine

### Phase 3: Integration (Week 5–6)
- Integrate with ES Framework for cross-correlation
- Build alert pipeline
- End-to-end testing

### Phase 4: Validation (Week 7–8)
- Test against real malware samples
- Measure detection rate & false positive rate
- Performance optimization

---

## Success Criteria

By end of implementation:

✅ Detect ≥95% of AMOS family credential harvesting  
✅ Detect ≥90% of Poseidon credential harvesting  
✅ Detect ≥85% of Banshee credential harvesting  
✅ <0.1% false positive rate on legitimate automation tools  
✅ Alert latency <100ms  
✅ Memory overhead <50MB  
✅ CPU overhead <2% idle system  

---

## Related Specifications

- [Issue #2: Unified Log Parser](./02-unified-log-parser.md)
- [Issue #3: Apple Event Pattern Detection](./03-apple-event-patterns.md)
- [Detection Spec: Cross-App Link Provenance](./02-cross-app-link-provenance.md)
- [Detection Spec: Keychain Access Detection](./keychain-access-detection.md)

---

**Specification Version:** 1.0  
**Status:** Ready for Implementation  
**Last Updated:** March 2026
