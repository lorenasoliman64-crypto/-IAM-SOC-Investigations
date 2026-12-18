# 🚨 SOC Level 2 Incident Triage: Trojanized Application & Infostealer Response

## 📌 Executive Summary
During an active SOC shift, an **Escalated Alert** was received from Tier 1 regarding suspicious process execution on a developer workstation (**`LPT-1601`**). Investigation revealed that a trojanized binary masquerading as **`Claude Desktop`** spawned **`PowerShell`** commands to download and execute an **Infostealer** malware. Through rapid containment, credential rotation, and endpoint eradication, the threat was neutralized before lateral movement occurred.

---

## 🔍 Investigation & Timeline Reconstruction
Following the **SOC L2 Triage Methodology**, the investigation was conducted in three structured phases:

1. **Initial Scoping (First 5 Minutes):**
   * Reviewed ongoing malware execution processes and network connections to assess immediate severity.
   * Investigated past activity to identify the initial infection vector, revealing the binary was downloaded from an imposter domain (`claude.top`).
2. **Timeline Construction & IOC Collection:**
   * Reconstructed the chronological attack sequence (`Process Creation -> PowerShell Execution -> Payload Drop`) and gathered Indicators of Compromise (IOCs).
3. **Verdict:**
   * Confirmed the incident as a **True Positive** involving an **Infostealer** targeting developer credentials, API keys, and active session tokens.

---

## 🛡️ Incident Response Actions (Executed in Order)
To align with **IAM and Incident Response best practices**, the following 5 steps were executed sequentially:

1. **Containment:** Immediately isolated the compromised workstation (`LPT-1601`) from the corporate network to halt active data exfiltration.
2. **Identity & Credential Protection (IAM Priority):** Rotated all potentially compromised passwords, API keys, and active session tokens to prevent unauthorized cloud/network access.
3. **Eradication:** Removed the Infostealer binary, dropped files, and persistence mechanisms from the infected host.
4. **Recovery:** Lifted host isolation after verification and notified the affected developer and internal IT/SOC teams.
5. **Post-Incident Monitoring:** Placed the user account and workstation under enhanced monitoring to detect any residual malicious activity.

---

## 💡 Lessons Learned & Security Improvements
To prevent recurrence and strengthen the organization's security posture, four key improvements were recommended:
* **Web Filtering:** Implement strict web filtering policies to block lookalike and newly registered domains.
* **Proactive Threat Hunting:** Sweep all other corporate workstations for the collected IOCs to ensure no other endpoints were affected.
* **Detection Engineering:** Build an early-stage SIEM/EDR detection rule alerting on anomalous downloads followed by PowerShell execution.
* **Team Feedback:** Provide constructive feedback to Tier 1 analysts to improve alert escalation notes.

---

## 🛠️ Skills & Concepts Demonstrated
* **Incident Response Lifecycle:** Containment, Eradication, Recovery, and Lessons Learned.
* **IAM Security:** Credential & Token Rotation (`Infostealer` mitigation), Identity Monitoring.
* **SOC Operations:** Alert Triage, Attack Timeline Reconstruction, Threat Hunting, and False/True Positive Analysis.
