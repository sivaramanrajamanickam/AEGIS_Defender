#Requires -Version 5.1
<#
 AEGIS host collector - Windows 10 / 11.
 READ-ONLY: it changes nothing on the computer and sends nothing anywhere. It writes one JSON file.
 Run as Administrator for the complete picture (BitLocker, Secure Boot, TPM, SMB). Without admin, those items are
 listed under "not_assessed" - never guessed.
 Usage:  powershell -NoProfile -ExecutionPolicy Bypass -File collect_windows.ps1 -Out report.json [-CheckUpdates]
#>
param([string]$Out = "", [switch]$CheckUpdates)
$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$notAssessed = New-Object System.Collections.ArrayList
function Reg($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null } }
function NA($what, $why) { [void]$notAssessed.Add(@{ check = $what; reason = $why }) }

$r = [ordered]@{}
$r.meta = [ordered]@{ collector = "aegis-windows"; version = 1; collected = (Get-Date).ToString("o"); hostname = $env:COMPUTERNAME; is_admin = $isAdmin; ps_version = $PSVersionTable.PSVersion.ToString() }

# --- OS ---------------------------------------------------------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$r.os = [ordered]@{ caption = $os.Caption; version = $os.Version; build = [int]$os.BuildNumber; ubr = $cv.UBR; display_version = $cv.DisplayVersion;
                    edition = $cv.EditionID; last_boot = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString("o") } else { $null } }

# --- firewall ---------------------------------------------------------------------------------------------------------
$r.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = "$($_.Name)"; enabled = "$($_.Enabled)"; default_inbound = "$($_.DefaultInboundAction)" } })

# --- antivirus / Defender -----------------------------------------------------------------------------------------------
$mp = Get-MpComputerStatus
$r.defender = if ($mp) { [ordered]@{ present = $true; service = $mp.AMServiceEnabled; antivirus = $mp.AntivirusEnabled; realtime = $mp.RealTimeProtectionEnabled;
        signature_age_days = $mp.AntivirusSignatureAge; engine_version = "$($mp.AMEngineVersion)"; product_version = "$($mp.AMProductVersion)"; tamper_protected = $mp.IsTamperProtected; quick_scan_age_days = $mp.QuickScanAge; full_scan_age_days = $mp.FullScanAge } } else { [ordered]@{ present = $false } }
$r.antivirus_products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [ordered]@{ name = $_.displayName; state = $_.productState } })
$r.threat_history = @(Get-MpThreatDetection | Select-Object -First 25 | ForEach-Object { [ordered]@{ threat_id = $_.ThreatID; when = if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToString("o") } else { $null };
        resources = @($_.Resources | Select-Object -First 3); action_success = $_.ActionSuccess } })
$r.threat_names = @(Get-MpThreat | Select-Object -First 25 | ForEach-Object { [ordered]@{ threat_id = $_.ThreatID; name = $_.ThreatName; severity = $_.SeverityID; active = $_.IsActive } })

# --- disk encryption / boot ------------------------------------------------------------------------------------------------
if ($isAdmin) {
    $r.bitlocker = @(Get-BitLockerVolume | ForEach-Object { [ordered]@{ mount = $_.MountPoint; status = "$($_.VolumeStatus)"; protection = "$($_.ProtectionStatus)"; type = "$($_.VolumeType)" } })
    $sb = $null; try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $sb = $null }
    $r.secure_boot = $sb
    $tpm = Get-Tpm
    $r.tpm = if ($tpm) { [ordered]@{ present = $tpm.TpmPresent; ready = $tpm.TpmReady } } else { $null }
    $smb = Get-SmbServerConfiguration
    $r.smb = if ($smb) { [ordered]@{ smb1 = $smb.EnableSMB1Protocol; require_signing = $smb.RequireSecuritySignature; encrypt_data = $smb.EncryptData } } else { $null }
} else {
    NA "BitLocker disk encryption" "needs Administrator"; NA "Secure Boot" "needs Administrator"; NA "TPM" "needs Administrator"; NA "SMB server configuration (live)" "needs Administrator"
    $r.smb = [ordered]@{ smb1 = $null; require_signing = $null; encrypt_data = $null }
}
$r.smb.smb1_registry = Reg "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "SMB1"
$r.smb.require_signing_registry = Reg "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "RequireSecuritySignature"

# --- remote access / policy registry -------------------------------------------------------------------------------------------------
$r.rdp = [ordered]@{ deny_connections = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections";
                     nla = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication";
                     port = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "PortNumber" }
$r.uac = [ordered]@{ enable_lua = Reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA";
                     consent_admin = Reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ConsentPromptBehaviorAdmin";
                     filter_admin_token = Reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "FilterAdministratorToken" }
$r.credential_protection = [ordered]@{ lsa_ppl = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL"; wdigest = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential";
                     lm_compat = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel"; no_lm_hash = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "NoLMHash";
                     restrict_anonymous = Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymous" }
$r.name_resolution = [ordered]@{ llmnr_policy = Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast";
                     netbios_enabled_adapters = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | Where-Object { $_.TcpipNetbiosOptions -ne 2 } | ForEach-Object { $_.Description }) }
$r.autoplay = [ordered]@{ no_drive_type_autorun = Reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun" }
$r.powershell_logging = [ordered]@{ script_block = Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging" }

# --- accounts ----------------------------------------------------------------------------------------------------------------------------
$r.local_users = @(Get-LocalUser | ForEach-Object { [ordered]@{ name = $_.Name; enabled = $_.Enabled; password_required = $_.PasswordRequired; password_expires = if ($_.PasswordExpires) { $_.PasswordExpires.ToString("o") } else { $null };
        last_logon = if ($_.LastLogon) { $_.LastLogon.ToString("o") } else { $null }; sid = "$($_.SID)" } })
$r.local_admins = @(Get-LocalGroupMember -SID "S-1-5-32-544" | ForEach-Object { [ordered]@{ name = "$($_.Name)"; type = "$($_.ObjectClass)"; source = "$($_.PrincipalSource)" } })

# --- updates --------------------------------------------------------------------------------------------------------------------------------
$hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
$r.updates = [ordered]@{ last_hotfix = if ($hf) { $hf.InstalledOn.ToString("yyyy-MM-dd") } else { $null }; last_hotfix_id = if ($hf) { $hf.HotFixID } else { $null };
                         wuauserv_start = Reg "HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv" "Start"; auto_update_disabled = Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" "NoAutoUpdate"; pending = $null }
if ($CheckUpdates) {
    try {
        $s = New-Object -ComObject Microsoft.Update.Session
        $res = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0")
        $r.updates.pending = @($res.Updates | Select-Object -First 40 | ForEach-Object { [ordered]@{ title = $_.Title; severity = $_.MsrcSeverity } })
    } catch { NA "Pending Windows updates" "update search failed (offline or Windows Update blocked)" }
} else { NA "Pending Windows updates" "run with -CheckUpdates to query Windows Update (needs internet)" }

# --- network exposure -------------------------------------------------------------------------------------------------------------------------
$procs = @{}; $procPath = @{}; Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName; if ($_.Path) { $procPath[[int]$_.Id] = $_.Path } }
$r.listening = @(Get-NetTCPConnection -State Listen | ForEach-Object { [ordered]@{ proto = "tcp"; address = "$($_.LocalAddress)"; port = [int]$_.LocalPort; process = $procs[[int]$_.OwningProcess]; path = $procPath[[int]$_.OwningProcess] } })
$r.listening += @(Get-NetUDPEndpoint | Where-Object { $_.LocalAddress -notin @("127.0.0.1", "::1") } | Select-Object -First 200 | ForEach-Object { [ordered]@{ proto = "udp"; address = "$($_.LocalAddress)"; port = [int]$_.LocalPort; process = $procs[[int]$_.OwningProcess]; path = $procPath[[int]$_.OwningProcess] } })
$r.connections = @(Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notin @("127.0.0.1", "::1") } | Select-Object -First 500 | ForEach-Object {
        [ordered]@{ local_address = "$($_.LocalAddress)"; local_port = [int]$_.LocalPort; remote_address = "$($_.RemoteAddress)"; remote_port = [int]$_.RemotePort; process = $procs[[int]$_.OwningProcess]; path = $procPath[[int]$_.OwningProcess] } })
if (-not $isAdmin) { NA "Owning program for some network connections" "needs Administrator (other users' processes show no name)" }
$r.shares = @(Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object { $n = $_.Name; [ordered]@{ name = $n; path = $_.Path;
        access = @(Get-SmbShareAccess -Name $n | ForEach-Object { "$($_.AccountName):$($_.AccessRight):$($_.AccessControlType)" }) } })

# --- persistence / autoruns / services ------------------------------------------------------------------------------------------------------------
$runKeys = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
             "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")
$autoruns = New-Object System.Collections.ArrayList
foreach ($k in $runKeys) { $p = Get-ItemProperty -Path $k; if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object { [void]$autoruns.Add([ordered]@{ where = $k; name = $_.Name; command = "$($_.Value)" }) } } }
$r.autoruns = @($autoruns)
$r.scheduled_tasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled" } | Select-Object -First 80 | ForEach-Object {
        [ordered]@{ name = $_.TaskName; path = $_.TaskPath; user = "$($_.Principal.UserId)"; run_level = "$($_.Principal.RunLevel)"; actions = @($_.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) } })
$r.services_unquoted = @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^\s*"' -and $_.PathName -match '^[A-Za-z]:\\[^"]*\s[^"]*\.exe' -and $_.PathName -notmatch '^[A-Za-z]:\\Windows\\' } |
        Select-Object -First 30 | ForEach-Object { [ordered]@{ name = $_.Name; path = $_.PathName; account = $_.StartName; start = $_.StartMode } })

# --- installed software (name/version only) ---------------------------------------------------------------------------------------------------------------
$uk = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*")
$r.software = @(Get-ItemProperty -Path $uk | Where-Object { $_.DisplayName } | Sort-Object DisplayName -Unique | Select-Object -First 400 | ForEach-Object { [ordered]@{ name = $_.DisplayName; version = $_.DisplayVersion; publisher = $_.Publisher } })

$r.not_assessed = @($notAssessed)
$json = $r | ConvertTo-Json -Depth 6 -Compress
if ($Out) {
    $full = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path (Get-Location).Path $Out }
    [System.IO.File]::WriteAllText($full, $json, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "AEGIS: wrote $full"
} else { $json }
