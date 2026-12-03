<#
.SYNOPSIS
    Incident Response Containment Script - Block Malicious IP Address
.DESCRIPTION
    Creates Inbound and Outbound Windows Firewall block rules for a specified IP.
    Framework Alignment: SANS Incident Response (Containment Phase)
    Note: Requires Administrative privileges (Run as Administrator).
#>

$TargetIP = Read-Host "Enter suspicious IP address to block / กรอก IP ต้องสงสัยที่ต้องการบล็อก (e.g., 198.51.100.1)"

if ([string]::IsNullOrWhiteSpace($TargetIP)) {
    Write-Host "[ERROR] Aborted: No IP address provided / ยกเลิก: ไม่ได้ระบุ IP" -ForegroundColor Red
    exit
}

$RuleName = "SOC_Containment_Block_$TargetIP"
Write-Host "[ACTION] Creating Firewall block rules for $TargetIP ..." -ForegroundColor Yellow

New-NetFirewallRule -DisplayName "$RuleName (Inbound)" -Direction Inbound -RemoteAddress $TargetIP -Action Block | Out-Null
New-NetFirewallRule -DisplayName "$RuleName (Outbound)" -Direction Outbound -RemoteAddress $TargetIP -Action Block | Out-Null

Write-Host "[SUCCESS] Traffic to/from $TargetIP is now BLOCKED / บล็อกการเชื่อมต่อเรียบร้อยแล้ว!" -ForegroundColor Green
Write-Host "------------------------------------------------------------------"
Write-Host "Rollback Command (คำสั่งยกเลิกการบล็อกในอนาคต):" -ForegroundColor Cyan
Write-Host "Remove-NetFirewallRule -DisplayName '$RuleName*'" -ForegroundColor White
