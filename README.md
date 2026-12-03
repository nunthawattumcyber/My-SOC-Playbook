# 🛡️ SOC Analyst Playbook & Incident Response Automation

A practical, dual-OS Security Operations Center (SOC) playbook and automation script repository aligned with the **NIST Cybersecurity Framework (CSF)**, **NIST SP 800-61 (Incident Response)**, and the **Google Cybersecurity Professional Certificate (Coursera)**.

## 📂 Repository Structure (โครงสร้างคลังความรู้และสคริปต์)

| Directory | Focus Area | Coursera Alignment |
| :--- | :--- | :--- |
| **`01-Windows-PowerShell/`** | Windows endpoint triage, persistence hunting, event log analysis, and firewall containment scripts (`.ps1`). | Courses 2, 3, 5, 6 (Enterprise Windows Defense) |
| **`02-Linux-Bash/`** | Linux command-line triage, permissions audit, network inspection, and log parsing cheat sheet (`.md`). | Course 4: *Tools of the Trade: Linux and SQL* |
| **`03-SQL-Log-Queries/`** | Structured SQL queries for filtering security logs, failed logins, and network anomalies. | Course 4: *Tools of the Trade: Linux and SQL* |
| **`04-Python-Automation/`** | Python scripts for automated log parsing, IOC extraction, and API threat intelligence lookups. | Course 7: *Automate Cybersecurity Tasks with Python* |

## 🎯 Incident Response Methodology (PICERL Framework)
All commands and scripts in this playbook follow standard SOC operational phases:
1. **Preparation:** Environment setup, execution policies, and baseline hardening.
2. **Identification (Triage):** Live inspection of processes, network connections, persistence mechanisms, and logs.
3. **Containment:** Rapid isolation and blocking of malicious IPs, processes, or compromised accounts.
4. **Eradication & Recovery:** Patch verification and system restoration.

---
*Disclaimer: All scripts are intended for authorized security auditing, educational labs, and defensive SOC operations only.*
