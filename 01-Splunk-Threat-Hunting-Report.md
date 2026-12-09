# 🛡️ Threat Hunting & Identity Anomaly Detection with Splunk (SPL)

## 📌 Executive Summary
This investigation demonstrates hands-on log analysis, timeline reconstruction, and statistical anomaly detection using **Splunk Search Processing Language (SPL)**. By analyzing Windows/Sysmon logs and VPN authentication records, I identified unauthorized account creation, high-risk process execution, and compromised user credentials exhibiting anomalous geographic and time-based login behavior.

---

## 🎯 Investigation Objectives & Key Findings

### 1. Unauthorized Account Creation & Timeline Reconstruction (`Sysmon Logs`)
* **Objective:** Reconstruct the chronological sequence of process execution events to identify persistence mechanisms and unauthorized identity changes.
* **SPL Query Used:**
  ```spl
  index=windowslogs EventID=1
  | table _time ParentProcessId ProcessId ParentCommandLine CommandLine
  | reverse
  ```
* **Key Finding:** Detected the creation of a rogue local user account named **`A1berto`** (typosquatting the legitimate user `Alberto`) via command-line execution (`net user`), exposing cleartext credentials in the process logs.
* **IAM / SOC Takeaway:** Enforcing strict command-line auditing and alerting on `EventID=1` combined with account creation events (`4720`) prevents attackers from establishing hidden backdoor accounts.

---

### 2. Threat Intelligence Enrichment & Risk Scoring (`Lookup Tables`)
* **Objective:** Enrich raw process execution logs with external threat intelligence (`image_riskscore`) to prioritize high-risk binaries.
* **SPL Query Used:**
  ```spl
  index=windowslogs
  | lookup image_riskscore Image OUTPUT RiskScore
  | stats count by Image RiskScore
  | sort - RiskScore
  ```
* **Key Finding:** Correlated running executables against risk scores to immediately isolate the highest-risk binary operating within the environment for containment.

---

### 3. VPN Identity Anomaly Detection — Geographic Outliers (`vpnlogs`)
* **Objective:** Identify compromised user accounts logging in from unusual countries compared to their historical baseline.
* **SPL Query Used:**
  ```spl
  index=vpnlogs
  | eventstats count as logins_by_user by user
  | eventstats count as logins_by_user_country by user src_country
  | eval country_freq=logins_by_user_country/logins_by_user
  | where country_freq < 0.1
  | table _time user src_ip src_country country_freq
  ```
* **Key Finding:** Isolated 2 high-confidence outliers out of 2,000 VPN authentication events (`kbrown` and a secondary compromised user) where login frequency from a specific country dropped below the **10% (`0.1`) threshold**, indicating potential credential theft or unauthorized VPN usage.

---

### 4. Behavioral Baseline & Time-Based Anomaly Detection (`Z-Score Analysis`)
* **Objective:** Detect off-hours account access by calculating each user's typical login hour and standard deviation.
* **SPL Query Used:**
  ```spl
  index=vpnlogs
  | eval hour=tonumber(strftime(_time, "%H")) + tonumber(strftime(_time, "%M"))/60
  | eventstats avg(hour) as typical_hour stdev(hour) as stdev_hour by user
  | eval zscore=abs(hour - typical_hour) / stdev_hour
  | where zscore > 3
  | eval hour=round(hour, 2), typical_hour=round(typical_hour, 2), stdev_hour=round(stdev_hour, 2), zscore=round(zscore, 2)
  | table _time user src_ip src_country hour typical_hour stdev_hour zscore
  | sort - zscore
  ```
* **Key Finding:** Flagged anomalous logins with `zscore > 3`, including a suspicious authentication event at **03:00 AM**, demonstrating how statistical baselining catches attackers operating outside normal business hours.

---

## 🛠️ Skills & Tools Demonstrated
* **SIEM & Querying:** Splunk Enterprise, SPL (`stats`, `eventstats`, `eval`, `where`, `lookup`, `regex`, `join`, `timechart`).
* **IAM & SOC Concepts:** Identity Lifecycle Monitoring, Typosquatting Account Detection, Behavioral Baselining, Outlier/Anomaly Detection.
* **Log Sources:** Windows Event Logs, Sysmon (`EventID 1`), VPN Authentication Logs.
