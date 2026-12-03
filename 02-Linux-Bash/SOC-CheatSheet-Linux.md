# 🐧 Linux Endpoint Security & SOC Playbook (Bash / CLI)
> **Standard Alignment:** NIST SP 800-61 / SANS Incident Response Framework (PICERL)  
> **Coursera Alignment:** Google Cybersecurity — Course 4 (*Tools of the Trade: Linux and SQL*)  
> **Target Environment:** Ubuntu / Debian / Kali Linux / Enterprise Linux Servers

---

## Phase 1: Preparation & Shell Environment (การเตรียมความพร้อมและสิทธิ์ระบบ)

| Task (ภารกิจ) | Linux (Bash) | Windows (PowerShell Equivalent) |
| :--- | :--- | :--- |
| **เช็กเวอร์ชัน OS และ Kernel** | `uname -a && cat /etc/os-release` | `$PSVersionTable.PSVersion` |
| **เช็กผู้ใช้ปัจจุบันและสิทธิ์ (UID)** | `whoami && id` | `whoami` |
| **รันคำสั่งด้วยสิทธิ์สูงสุด (Admin/Root)** | `sudo <command>` | *Run PowerShell as Administrator* |
| **ให้สิทธิ์รันไฟล์สคริปต์ (`.sh`)** | `chmod +x script.sh && ./script.sh` | `Set-ExecutionPolicy Bypass -Scope Process` |

---

## Phase 2: Identification — Security Posture & Hardening (ตรวจสอบเกราะป้องกันและแพตช์)

| Task (ภารกิจ) | Linux (Bash) | Windows (PowerShell Equivalent) |
| :--- | :--- | :--- |
| **เช็กสถานะ Firewall (UFW)** | `sudo ufw status verbose` | `Get-NetFirewallProfile \| Select Name, Enabled` |
| **อัปเดตแพตช์ความปลอดภัยล่าสุด** | `sudo apt update && sudo apt list --upgradable` | `Get-HotFix \| Sort InstalledOn -Desc -First 5` |
| **เช็กสิทธิ์ไฟล์สำคัญ (เช่น `/etc/shadow`)** | `ls -l /etc/passwd /etc/shadow` | `Get-Acl <Path>` |

---

## Phase 3: Identification — Live Endpoint Triage (คัดกรองภัยคุกคามที่กำลังทำงาน)

| Task (ภารกิจ) | Linux (Bash) | Windows (PowerShell Equivalent) |
| :--- | :--- | :--- |
| **เช็กบัญชีผู้ใช้ทั้งหมดในเครื่อง** | `cat /etc/passwd \| grep -v "nologin"` | `Get-LocalUser \| Select Name, Enabled, LastLogon` |
| **เช็กคนที่มีสิทธิ์สูงสุด (`sudo` / `root`)** | `grep -Po '^sudo.+:\K.*$' /etc/group` | `Get-LocalGroupMember -Group "Administrators"` |
| **ดูโปรแกรม (Process) ที่กำลังรันอยู่** | `ps aux --sort=-%cpu \| head -n 15` | `Get-Process \| Sort CPU -Desc -First 15` |
| **ล่าการเชื่อมต่อเน็ตและพอร์ตที่เปิดอยู่** | `sudo ss -tupn` (หรือ `netstat -antup`) | `Get-NetTCPConnection -State Established` |
| **คำนวณค่า SHA-256 Hash ของไฟล์** | `sha256sum /path/to/suspicious_file` | `Get-FileHash -Path "C:\path\file" -Algorithm SHA256` |

---

## Phase 4: Identification — Persistence Hunting (ค้นหาจุดฝังตัวอัตโนมัติ)

| Task (ภารกิจ) | Linux (Bash) | Windows (PowerShell Equivalent) |
| :--- | :--- | :--- |
| **เช็กงานตั้งเวลาอัตโนมัติ (Cron Jobs)** | `crontab -l && ls -la /etc/cron*` | `Get-ScheduledTask` |
| **เช็ก Service ที่รันอยู่เบื้องหลัง** | `systemctl list-units --type=service --state=running` | `Get-Service \| Where Status -eq "Running"` |
| **เช็กคำสั่งที่รันอัตโนมัติตอนล็อกอิน** | `cat ~/.bashrc ~/.profile` | `Get-CimInstance Win32_StartupCommand` |

---

## Phase 5: Threat Hunting — Linux Log Analysis (แกะรอยจากบันทึกเหตุการณ์)

| Task (ภารกิจ) | Linux (Bash) | Windows (PowerShell Equivalent) |
| :--- | :--- | :--- |
| **ล่าประวัติเดารหัสผ่าน (Failed SSH/Logon)** | `sudo grep "Failed password" /var/log/auth.log` | `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625}` |
| **เช็กประวัติการล็อกอินสำเร็จ** | `last -n 10` (หรือ `grep "Accepted" /var/log/auth.log`) | `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624}` |
| **แกะรอยประวัติการพิมพ์คำสั่งย้อนหลัง** | `cat ~/.bash_history` | `Get-WinEvent ... ID=4104` |
| **ดู Log ระบบแบบเรียลไทม์** | `sudo tail -f /var/log/syslog` | `Get-WinEvent -LogName System -MaxEvents 10` |

---

## Phase 6: Containment — Active Incident Response (การระงับเหตุเบื้องต้น)

| Task (ภารกิจ) | Linux (Bash) | Windows (PowerShell Equivalent) |
| :--- | :--- | :--- |
| **สั่งปิดโปรแกรมอันตรายทันทีด้วยเลข PID** | `sudo kill -9 <PID>` | `Stop-Process -Id <PID> -Force` |
| **สั่งบล็อก IP อันตรายผ่าน Firewall** | `sudo ufw deny from <IP> to any` | `New-NetFirewallRule -Direction Outbound -RemoteAddress <IP> -Action Block` |
| **สั่งล็อกบัญชีผู้ใช้ที่ถูกแฮกทันที** | `sudo usermod -L <Username>` | `Disable-LocalUser -Name "<Username>"` |
