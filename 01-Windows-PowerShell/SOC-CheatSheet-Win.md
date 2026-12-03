# 🛡️ Windows Endpoint Security & SOC Playbook (PowerShell)
> **Standard Alignment:** NIST SP 800-61 / SANS Incident Response Framework (PICERL)  
> **Coursera Alignment:** Google Cybersecurity — Courses 2, 3, 5, 6 (Enterprise Windows Defense)  
> **Target Environment:** Windows 10 / Windows 11 / Windows Server (PowerShell 5.1+)

---

## Phase 1: Preparation & Execution Control (การเตรียมความพร้อมและนโยบายระบบ)
* **Check PowerShell Version (เช็กเวอร์ชัน PowerShell):**
  `$PSVersionTable.PSVersion`
* **Check Script Execution Policy (ตรวจสอบนโยบายการรันสคริปต์):**
  `Get-ExecutionPolicy -List`
* **Allow Scripts for Current Session Only (เปิดสิทธิ์รันสคริปต์ชั่วคราวเฉพาะหน้าต่างนี้ - ปลอดภัยสูงสุด):**
  `Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process`
* **Allow Local Signed/Self-Written Scripts Permanently (เปิดสิทธิ์รันสคริปต์ที่เขียนเองถาวร):**
  `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`
* **Navigate to Desktop Supporting OneDrive (เข้าโฟลเดอร์ Desktop รองรับ OneDrive):**
  `cd ([Environment]::GetFolderPath("Desktop"))`

---

## Phase 2: Identification — Security Posture & Hardening (การตรวจสอบเกราะป้องกันและช่องโหว่)
* **Verify Windows Defender Antivirus Status (เช็กสถานะแอนติไวรัสและการอัปเดตล่าสุด):**
  `Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated`
* **Force Antivirus Signature Update [Admin] (บังคับอัปเดตฐานข้อมูลไวรัสทันที):**
  `Update-MpSignature`
* **Verify Windows Firewall Profiles (เช็กสถานะกำแพงกันไฟทุกโปรไฟล์):**
  `Get-NetFirewallProfile | Select-Object Name, Enabled`
* **Check Recent Windows Security Patches (เช็กประวัติอัปเดตแพตช์อุดช่องโหว่ล่าสุด):**
  `Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object HotFixID, Description, InstalledOn -First 5`
* **Audit UAC Security Settings [Must be 1 & 5] (เช็กระบบแจ้งเตือนสิทธิ์ Admin):**
  `Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" | Select-Object EnableLUA, ConsentPromptBehaviorAdmin`

---

## Phase 3: Identification — Live Endpoint Triage (การคัดกรองภัยคุกคามที่กำลังทำงาน)
* **Audit Local User Accounts (ตรวจสอบบัญชีผู้ใช้ทั้งหมดในเครื่อง):**
  `Get-LocalUser | Select-Object Name, Enabled, LastLogon`
* **Audit Local Administrators Group (เช็กรายชื่อผู้มีสิทธิ์ Admin สูงสุด):**
  `Get-LocalGroupMember -Group "Administrators"`
* **Inspect Running Processes & Executable Paths (เช็กเส้นทางโฟลเดอร์ของโปรแกรมที่กำลังรัน):**
  `Get-Process | Select-Object Name, Id, CPU, Path | Sort-Object CPU -Descending -First 15`
* **Inspect Active TCP Connections & Owning Processes (ล่าการเชื่อมต่อเน็ตและโปรแกรมเจ้าของพอร์ต):**
  `Get-NetTCPConnection -State Established | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, @{Name="Process";Expression={(Get-Process -Id $_.OwningProcess).ProcessName}}`
* **Inspect Local DNS Cache (ดูประวัติชื่อโดเมนที่เครื่องเพิ่งติดต่อไป):**
  `Get-DnsClientCache | Select-Object Entry, Data`
* **Generate SHA-256 File Hash for Malware Check (คำนวณค่า Hash ไฟล์ต้องสงสัยเพื่อเช็กใน VirusTotal):**
  `Get-FileHash -Path "C:\Path\To\SuspiciousFile.exe" -Algorithm SHA256`

---

## Phase 4: Identification — Persistence Hunting (การค้นหาจุดฝังตัวอัตโนมัติของมัลแวร์)
* **Check Startup Programs (ตรวจสอบโปรแกรมที่สั่งรันอัตโนมัติตอนเปิดเครื่อง):**
  `Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User`
* **Check Non-Microsoft Scheduled Tasks (ตรวจสอบงานตั้งเวลาอัตโนมัติที่สร้างเพิ่มเข้ามา):**
  `Get-ScheduledTask | Where-Object { $_.State -eq "Ready" -and $_.TaskPath -notlike "\Microsoft\*" } | Select-Object TaskName, TaskPath, State`
* **Check Running Background Services (ตรวจสอบ Service ที่กำลังทำงานอยู่เบื้องหลัง):**
  `Get-Service | Where-Object { $_.Status -eq "Running" } | Select-Object Name, DisplayName, StartType`

---

## Phase 5: Threat Hunting — Windows Event Logs (การแกะรอยจากบันทึกเหตุการณ์ - ต้องรันแบบ Admin)
* **Hunt Failed Logons / Brute-Force [Event ID 4625] (ล่าประวัติการเดารหัสผ่านที่ล้มเหลว):**
  `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 10 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, Message`
* **Audit Successful Logons & Logon Types [Event ID 4624] (เช็กประวัติการล็อกอินสำเร็จ):**
$DirWin = Join-Path ([Environment]::GetFolderPath("Desktop")) "My-SOC-Playbook\01-Windows-PowerShell"

@'
# 🛡️ Windows Endpoint Security & SOC Playbook (PowerShell)
> **Standard Alignment:** NIST SP 800-61 / SANS Incident Response Framework (PICERL)  
> **Coursera Alignment:** Google Cybersecurity — Courses 2, 3, 5, 6 (Enterprise Windows Defense)  
> **Target Environment:** Windows 10 / Windows 11 / Windows Server (PowerShell 5.1+)

---

## Phase 1: Preparation & Execution Control (การเตรียมความพร้อมและนโยบายระบบ)
* **Check PowerShell Version (เช็กเวอร์ชัน PowerShell):**
  `$PSVersionTable.PSVersion`
* **Check Script Execution Policy (ตรวจสอบนโยบายการรันสคริปต์):**
  `Get-ExecutionPolicy -List`
* **Allow Scripts for Current Session Only (เปิดสิทธิ์รันสคริปต์ชั่วคราวเฉพาะหน้าต่างนี้ - ปลอดภัยสูงสุด):**
  `Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process`
* **Allow Local Signed/Self-Written Scripts Permanently (เปิดสิทธิ์รันสคริปต์ที่เขียนเองถาวร):**
  `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`
* **Navigate to Desktop Supporting OneDrive (เข้าโฟลเดอร์ Desktop รองรับ OneDrive):**
  `cd ([Environment]::GetFolderPath("Desktop"))`

---

## Phase 2: Identification — Security Posture & Hardening (การตรวจสอบเกราะป้องกันและช่องโหว่)
* **Verify Windows Defender Antivirus Status (เช็กสถานะแอนติไวรัสและการอัปเดตล่าสุด):**
  `Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated`
* **Force Antivirus Signature Update [Admin] (บังคับอัปเดตฐานข้อมูลไวรัสทันที):**
  `Update-MpSignature`
* **Verify Windows Firewall Profiles (เช็กสถานะกำแพงกันไฟทุกโปรไฟล์):**
  `Get-NetFirewallProfile | Select-Object Name, Enabled`
* **Check Recent Windows Security Patches (เช็กประวัติอัปเดตแพตช์อุดช่องโหว่ล่าสุด):**
  `Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object HotFixID, Description, InstalledOn -First 5`
* **Audit UAC Security Settings [Must be 1 & 5] (เช็กระบบแจ้งเตือนสิทธิ์ Admin):**
  `Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" | Select-Object EnableLUA, ConsentPromptBehaviorAdmin`

---

## Phase 3: Identification — Live Endpoint Triage (การคัดกรองภัยคุกคามที่กำลังทำงาน)
* **Audit Local User Accounts (ตรวจสอบบัญชีผู้ใช้ทั้งหมดในเครื่อง):**
  `Get-LocalUser | Select-Object Name, Enabled, LastLogon`
* **Audit Local Administrators Group (เช็กรายชื่อผู้มีสิทธิ์ Admin สูงสุด):**
  `Get-LocalGroupMember -Group "Administrators"`
* **Inspect Running Processes & Executable Paths (เช็กเส้นทางโฟลเดอร์ของโปรแกรมที่กำลังรัน):**
  `Get-Process | Select-Object Name, Id, CPU, Path | Sort-Object CPU -Descending -First 15`
* **Inspect Active TCP Connections & Owning Processes (ล่าการเชื่อมต่อเน็ตและโปรแกรมเจ้าของพอร์ต):**
  `Get-NetTCPConnection -State Established | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, @{Name="Process";Expression={(Get-Process -Id $_.OwningProcess).ProcessName}}`
* **Inspect Local DNS Cache (ดูประวัติชื่อโดเมนที่เครื่องเพิ่งติดต่อไป):**
  `Get-DnsClientCache | Select-Object Entry, Data`
* **Generate SHA-256 File Hash for Malware Check (คำนวณค่า Hash ไฟล์ต้องสงสัยเพื่อเช็กใน VirusTotal):**
  `Get-FileHash -Path "C:\Path\To\SuspiciousFile.exe" -Algorithm SHA256`

---

## Phase 4: Identification — Persistence Hunting (การค้นหาจุดฝังตัวอัตโนมัติของมัลแวร์)
* **Check Startup Programs (ตรวจสอบโปรแกรมที่สั่งรันอัตโนมัติตอนเปิดเครื่อง):**
  `Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User`
* **Check Non-Microsoft Scheduled Tasks (ตรวจสอบงานตั้งเวลาอัตโนมัติที่สร้างเพิ่มเข้ามา):**
  `Get-ScheduledTask | Where-Object { $_.State -eq "Ready" -and $_.TaskPath -notlike "\Microsoft\*" } | Select-Object TaskName, TaskPath, State`
* **Check Running Background Services (ตรวจสอบ Service ที่กำลังทำงานอยู่เบื้องหลัง):**
  `Get-Service | Where-Object { $_.Status -eq "Running" } | Select-Object Name, DisplayName, StartType`

---

## Phase 5: Threat Hunting — Windows Event Logs (การแกะรอยจากบันทึกเหตุการณ์ - ต้องรันแบบ Admin)
* **Hunt Failed Logons / Brute-Force [Event ID 4625] (ล่าประวัติการเดารหัสผ่านที่ล้มเหลว):**
  `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 10 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, Message`
* **Audit Successful Logons & Logon Types [Event ID 4624] (เช็กประวัติการล็อกอินสำเร็จ):**
  `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624} -MaxEvents 5 | Select-Object TimeCreated, @{Name="TargetUser";Expression={$_.Properties[5].Value}}, @{Name="LogonType";Expression={$_.Properties[8].Value}}`
* **Hunt PowerShell Script Block Execution [Event ID 4104] (แกะรอยคำสั่ง PowerShell ที่ถูกรันย้อนหลัง):**
  `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; ID=4104} -MaxEvents 5 | Select-Object TimeCreated, Message`
* **Detect Audit Log Clearing [Event ID 1102] (ตรวจจับการแอบล้างหลักฐาน Log):**
  `Get-WinEvent -FilterHashtable @{LogName='Security'; ID=1102} -MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Message`

---

## Phase 6: Containment — Active Incident Response (การระงับเหตุเบื้องต้น - ต้องรันแบบ Admin)
* **Terminate Malicious Process by ID (สั่งปิดโปรแกรมอันตรายทันทีด้วยเลข PID):**
  `Stop-Process -Id <PID> -Force`
* **Block Malicious IP Address via Firewall (สั่งบล็อก IP อันตรายทั้งขาเข้าและขาออก):**
  `New-NetFirewallRule -DisplayName "SOC_Block_IP" -Direction Outbound -RemoteAddress <IP> -Action Block`
* **Disable Compromised Local User Account (สั่งปิดการใช้งานบัญชีผู้ใช้ที่ถูกแฮกทันที):**
  `Disable-LocalUser -Name "<Username>"`
