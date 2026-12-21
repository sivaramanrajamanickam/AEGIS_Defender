<#
 AEGIS - installs the free scanner tools on Windows (no admin rights needed except for Nmap).
 Downloads the official Windows release of each tool from its GitHub releases page into  <project>\tools\bin
 and checks the SHA-256 against the checksums file the authors publish (a tool with no published checksum is
 installed with a clear warning). Nothing is run during install. AEGIS adds tools\bin to its own PATH.
 Usage:  powershell -ExecutionPolicy Bypass -File windows\install_tools.ps1 [-Only nuclei,katana] [-Force]
#>
param([string[]]$Only = @(), [switch]$Force, [switch]$SkipNmap)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Split-Path -Parent $PSScriptRoot
$bin  = Join-Path $root 'tools\bin'
$tmp  = Join-Path ([IO.Path]::GetTempPath()) ('aegis_tools_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $bin, $tmp | Out-Null
$hdr = @{ 'User-Agent' = 'aegis-installer'; 'Accept' = 'application/vnd.github+json' }
if ($env:GITHUB_TOKEN) { $hdr['Authorization'] = "Bearer $($env:GITHUB_TOKEN)" }   # only raises the API rate limit on CI

# name, repo, asset regex (Windows 64-bit), exe inside the archive, final exe name
$tools = @(
  @{ n='nuclei';       r='projectdiscovery/nuclei';    a='^nuclei_.*_windows_amd64\.zip$';    e='nuclei.exe';       o='nuclei.exe' },
  @{ n='subfinder';    r='projectdiscovery/subfinder'; a='^subfinder_.*_windows_amd64\.zip$'; e='subfinder.exe';    o='subfinder.exe' },
  @{ n='httpx';        r='projectdiscovery/httpx';     a='^httpx_.*_windows_amd64\.zip$';     e='httpx.exe';        o='httpx-toolkit.exe' },  # renamed: avoids the Python 'httpx' command
  @{ n='katana';       r='projectdiscovery/katana';    a='^katana_.*_windows_amd64\.zip$';    e='katana.exe';       o='katana.exe' },
  @{ n='gau';          r='lc/gau';                     a='^gau_.*_windows_amd64\.zip$';       e='gau.exe';          o='gau.exe' },
  @{ n='gitleaks';     r='gitleaks/gitleaks';          a='^gitleaks_.*_windows_x64\.zip$';    e='gitleaks.exe';     o='gitleaks.exe' },
  @{ n='trivy';        r='aquasecurity/trivy';         a='^trivy_.*_windows-64bit\.zip$';     e='trivy.exe';        o='trivy.exe' },
  @{ n='waybackurls';  r='tomnomnom/waybackurls';      a='^waybackurls-windows-amd64-.*\.tgz$'; e='waybackurls.exe';  o='waybackurls.exe'; opt=$true }
)
if ($Only.Count -gt 0) { $tools = $tools | Where-Object { $Only -contains $_.n } }

$ok = @(); $warn = @(); $bad = @()
foreach ($t in $tools) {
  $dest = Join-Path $bin $t.o
  if ((Test-Path $dest) -and -not $Force) { $ok += "$($t.n) (already installed)"; continue }
  try {
    Write-Host "  $($t.n): finding latest release..."
    $rel   = Invoke-RestMethod -Uri "https://api.github.com/repos/$($t.r)/releases/latest" -Headers $hdr
    $asset = $rel.assets | Where-Object { $_.name -match $t.a } | Select-Object -First 1
    if (-not $asset) {
      if ($t.opt) { $warn += "$($t.n): its authors publish no Windows build ($($rel.tag_name)); skipped. gau reads the same Wayback archive, so nothing is lost."; continue }
      throw "no Windows 64-bit asset in release $($rel.tag_name)"
    }
    $file = Join-Path $tmp $asset.name
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $file -UseBasicParsing
    $sumAsset = $rel.assets | Where-Object { $_.name -match 'checksums?\.txt$|_checksums\.txt$|SHA256SUMS' } | Select-Object -First 1
    $verified = $false
    if ($sumAsset) {
      $sumFile = Join-Path $tmp $sumAsset.name
      Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumFile -UseBasicParsing
      $line = Get-Content $sumFile | Where-Object { $_ -match [regex]::Escape($asset.name) + '\s*$' } | Select-Object -First 1
      if ($line) {
        $want = ($line -split '\s+')[0].ToLower()
        $got  = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
        if ($want -ne $got) { throw "CHECKSUM MISMATCH - file discarded (expected $want, got $got)" }
        $verified = $true
      }
    }
    $x = Join-Path $tmp ($t.n + '_x'); New-Item -ItemType Directory -Force -Path $x | Out-Null
    if ($asset.name -like '*.zip') { Expand-Archive -Path $file -DestinationPath $x -Force }
    else { & tar.exe -xzf $file -C $x; if ($LASTEXITCODE -ne 0) { throw 'tar could not unpack the archive' } }
    $exe = Get-ChildItem -Path $x -Recurse -Filter $t.e | Select-Object -First 1
    if (-not $exe) { throw "$($t.e) not found inside $($asset.name)" }
    Copy-Item $exe.FullName $dest -Force
    if ($verified) { $ok += "$($t.n) $($rel.tag_name) (checksum verified)" }
    else { $warn += "$($t.n) $($rel.tag_name): installed, but the authors publish no checksum for it, so the download could not be verified"; $ok += "$($t.n) $($rel.tag_name)" }
  } catch { $bad += "$($t.n): $($_.Exception.Message)" }
}

# Nmap needs its own installer (driver); winget is the safest route.
if (-not $SkipNmap -and ($Only.Count -eq 0 -or $Only -contains 'nmap')) {
  $nm = (Get-Command nmap -ErrorAction SilentlyContinue) -or (Test-Path 'C:\Program Files (x86)\Nmap\nmap.exe') -or (Test-Path 'C:\Program Files\Nmap\nmap.exe')
  if ($nm) { $ok += 'nmap (already installed)' }
  elseif (Get-Command winget -ErrorAction SilentlyContinue) {
    try { winget install -e --id Insecure.Nmap --accept-package-agreements --accept-source-agreements --silent | Out-Host; $ok += 'nmap (winget)' }
    catch { $bad += "nmap: $($_.Exception.Message)" }
  } else { $bad += 'nmap: winget not available - install from https://nmap.org/download.html' }
}

Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
Write-Host ''
Write-Host '  Installed / present:'; $ok | ForEach-Object { Write-Host "    [OK] $_" }
if ($warn) { Write-Host '  Warnings:'; $warn | ForEach-Object { Write-Host "    [!]  $_" } }
if ($bad)  { Write-Host '  FAILED (AEGIS still works without these; they show as "not installed"):'; $bad | ForEach-Object { Write-Host "    [X]  $_" } }
Write-Host ''
Write-Host '  Not installable natively on Windows: Semgrep and testssl.sh (run them with the GitHub Actions scan, or in WSL),'
Write-Host '  OWASP ZAP (needs Docker Desktop, or use the GitHub Actions scan).'
if ($bad) { exit 1 } else { exit 0 }
