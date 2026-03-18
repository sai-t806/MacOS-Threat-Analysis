//
// AppleEventPatternDetector.swift
// MacOS Threat Analysis - Pattern Recognition
//
// Implements Issue #3: Implementation - Apple Event Pattern Detection
// Linked Threat: Section 1.1 Stage 3-4 (credential harvesting + data theft)
//
// Detects behavioral patterns associated with infostealer malware
// Pattern matching for AMOS, Poseidon, Banshee families
//

import Foundation

class AppleEventPatternDetector {
    
    // MARK: - Detection Patterns
    
    enum DetectionPattern: String {
        case credentialDialog = "osascript_display_dialog_hidden_answer"
        case keychainAccess = "security_find_generic_password_wa"
        case browserDataTheft = "sqlite_open_chrome_safari_db"
        case sshKeyTheft = "read_ssh_keys_directory"
        case dataCompression = "ditto_compression_tmp"
        case networkExfil = "curl_post_c2_server"
    }
    
    // MARK: - Pattern Detection
    
    func detectPattern(_ events: [UnifiedLogParser.AppleEvent]) -> [DetectionResult] {
        var results: [DetectionResult] = []
        
        // Pattern 1: Credential Dialog
        if detectCredentialDialogPattern(events) {
            results.append(DetectionResult(
                pattern: .credentialDialog,
                confidence: 0.95,
                malwareFamily: "AMOS/Poseidon/Banshee",
                stage: "Stage 3: Credential Harvesting",
                action: "ALERT"
            ))
        }
        
        // Pattern 2: Browser Password Theft
        if detectBrowserDataTheft(events) {
            results.append(DetectionResult(
                pattern: .browserDataTheft,
                confidence: 0.90,
                malwareFamily: "AMOS/Poseidon/Banshee",
                stage: "Stage 4: Data Harvesting",
                action: "ALERT"
            ))
        }
        
        // Pattern 3: SSH Key Theft
        if detectSSHKeyTheft(events) {
            results.append(DetectionResult(
                pattern: .sshKeyTheft,
                confidence: 0.85,
                malwareFamily: "AMOS/Poseidon/Banshee",
                stage: "Stage 4: Data Harvesting",
                action: "ALERT"
            ))
        }
        
        // Pattern 4: Data Compression + Exfiltration
        if detectExfiltrationChain(events) {
            results.append(DetectionResult(
                pattern: .networkExfil,
                confidence: 0.99,
                malwareFamily: "AMOS/Poseidon/Banshee",
                stage: "Stage 5: Exfiltration",
                action: "CRITICAL_ALERT"
            ))
        }
        
        return results
    }
    
    private func detectCredentialDialogPattern(_ events: [UnifiedLogParser.AppleEvent]) -> Bool {
        // Look for: osascript + display dialog + hidden answer
        for event in events {
            if event.sourceProcess.contains("osascript") &&
               event.parameters["interaction"] == "display_dialog" &&
               event.parameters["input_type"] == "hidden_password" {
                return true
            }
        }
        return false
    }
    
    private func detectBrowserDataTheft(_ events: [UnifiedLogParser.AppleEvent]) -> Bool {
        // Look for: Chrome/Safari DB access after credential dialog
        for i in 1..<events.count {
            if events[i-1].parameters["interaction"] == "display_dialog" &&
               (events[i].sourceProcess.contains("Chrome") ||
                events[i].sourceProcess.contains("Safari")) {
                return true
            }
        }
        return false
    }
    
    private func detectSSHKeyTheft(_ events: [UnifiedLogParser.AppleEvent]) -> Bool {
        // Look for: Access to ~/.ssh/ directory
        for event in events {
            if event.parameters["path"]?.contains(".ssh") == true {
                return true
            }
        }
        return false
    }
    
    private func detectExfiltrationChain(_ events: [UnifiedLogParser.AppleEvent]) -> Bool {
        // Look for: ditto + curl chain
        var hasDitto = false
        var hasCurl = false
        
        for event in events {
            if event.sourceProcess.contains("ditto") { hasDitto = true }
            if event.sourceProcess.contains("curl") { hasCurl = true }
        }
        
        return hasDitto && hasCurl
    }
    
    // MARK: - Result Structure
    
    struct DetectionResult {
        let pattern: DetectionPattern
        let confidence: Double
        let malwareFamily: String
        let stage: String
        let action: String
        
        func summary() -> String {
            return """
            Pattern: \(pattern.rawValue)
            Confidence: \(String(format: "%.0f%%", confidence * 100))
            Malware: \(malwareFamily)
            Stage: \(stage)
            Action: \(action)
            """
        }
    }
}
