<#
.SYNOPSIS
    Automated Endpoint Security Triage & Evidence Collection Script (v2.0)
.DESCRIPTION
    Performs rapid security posture assessment and live threat triage on Windows endpoints.
    Automatically exports forensic evidence to a timestamped report file.
    Framework Alignment: NIST SP 800-61 / SANS Incident Response (Identification Phase)
#>

$DesktopPath = [Environment]::GetFolderPath("Desktop")
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportFile = "$DesktopPath\TriageReport_$($env:COMPUTERNAME)_$Timestamp.txt"

Start-Transcript -Path $ReportFile -Append | Out-Null

Write-Host "==================================================================" -ForegroundColor Green
Write-Host "  SOC ENDPOINT SECURITY TRIAGE REPORT | HOST: $env:COMPUTERNAME" -ForegroundColor Green
Write-Host "  Generated at: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')" -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Green

Write-Host "`n--- [1] DEFENDER & FIREWALL POSTURE (สถานะเกราะป้องกันพื้นฐาน) ---" -ForegroundColor Cyan
Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated | Format-List
Get-NetFirewallProfile | Select-Object Name, Enabled | Format-Table -AutoSize

Write-Host "--- [2] LOCAL USERS & PRIVILEGED ACCOUNTS (บัญชีผู้ใช้และสิทธิ์ Admin) ---" -ForegroundColor Cyan
Get-LocalUser | Select-Object Name, Enabled, LastLogon | Format-Table -AutoSize
Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass | Format-Table -AutoSize

Write-Host "--- [3] SUSPICIOUS PROCESS & PATH AUDIT (ตรวจสอบเส้นทางโปรแกรมที่รันอยู่) ---" -ForegroundColor Cyan
Get-Process | Where-Object { $_.Path -ne $null } | Select-Object Name, Id, Path -First 15 | Format-Table -AutoSize

Write-Host "--- [4] ACTIVE NETWORK CONNECTIONS (การเชื่อมต่อเครือข่ายปัจจุบัน) ---" -ForegroundColor Cyan
Get-NetTCPConnection -State Established | Select-Object LocalPort, RemoteAddress, RemotePort, @{Name="Process";Expression={(Get-Process -Id $_.OwningProcess).ProcessName}} | Format-Table -AutoSize

Write-Host "--- [5] PERSISTENCE: STARTUP & SCHEDULED TASKS (จุดฝังตัวอัตโนมัติ) ---" -ForegroundColor Cyan
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command | Format-List
Get-ScheduledTask | Where-Object { $_.State -eq "Ready" -and $_.TaskPath -notlike "\Microsoft\*" } | Select-Object TaskName, TaskPath, State | Format-Table -AutoSize

Write-Host "--- [6] PATCH & HARDENING STATUS (แพตช์ล่าสุดและการตั้งค่าความปลอดภัย) ---" -ForegroundColor Cyan
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object HotFixID, Description, InstalledOn -First 3 | Format-Table -AutoSize
Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" | Select-Object EnableLUA, ConsentPromptBehaviorAdmin | Format-List

Stop-Transcript | Out-Null
Write-Host "`n[SUCCESS] บันทึกรายงานหลักฐานเรียบร้อยแล้วที่: $ReportFile" -ForegroundColor Yellow
