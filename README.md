# 🛡️ SOC Analyst Playbook & Incident Response Automation

A practical, dual-OS Security Operations Center (SOC) playbook and automation script repository aligned with the **NIST Cybersecurity Framework (CSF)**, **NIST SP 800-61 (Incident Response)**, and **MITRE ATT&CK** defensive operations.

## 📂 Repository Structure (โครงสร้างคลังความรู้และสคริปต์)

| Directory | Focus Area | SOC Operational Function |
| :--- | :--- | :--- |
| **`01-Windows-PowerShell/`** | Windows endpoint triage, persistence hunting, event log analysis, and firewall containment scripts (`.ps1`). | Endpoint Detection & Response (EDR) / Host Forensics |
| **`02-Linux-Bash/`** | Linux command-line triage, permissions audit, network inspection, and log parsing cheat sheet (`.md`). | Server Hardening & Linux Incident Triage |
| **`03-SQL-Log-Queries/`** | Structured SQL queries for filtering security logs, failed logins, and network anomalies. | SIEM Log Investigation & Threat Hunting |
| **`04-Python-Automation/`** | Python scripts for automated log parsing, IOC extraction, and API threat intelligence lookups. | Security Orchestration & Automation (SOAR) |

## 🎯 Incident Response Methodology (PICERL Framework)
All commands and scripts in this playbook follow standard SOC operational phases:
1. **Preparation:** Environment setup, execution policies, and baseline hardening.
2. **Identification (Triage):** Live inspection of processes, network connections, persistence mechanisms, and logs.
3. **Containment:** Rapid isolation and blocking of malicious IPs, processes, or compromised accounts.
4. **Eradication & Recovery:** Patch verification and system restoration.

---
*Disclaimer: All scripts are intended for authorized security auditing, educational labs, and defensive SOC operations only.*
