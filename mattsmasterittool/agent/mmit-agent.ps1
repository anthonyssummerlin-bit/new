# Matt's Master IT Tool agent for Windows - pure PowerShell 5.1+, no Python. Runs once per invocation (scheduled task every minute).
param([string]$Server, [string]$KeyFile = "$env:ProgramData\MMITAgent\agent.key", [string]$Enroll = "", [switch]$Insecure)
$Version = "2.4.1"
$Caps = @("agent_update")   # 2.4.0: click-only self-update job (SHA-256 verified, atomic replace)
# -Insecure (self-signed lab cert): a compiled policy, because a scriptblock callback fails with 'no Runspace' under remoting/RMM/scheduled runs
if ($Insecure) { Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class MmitTrustAll : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }' -ErrorAction SilentlyContinue; [System.Net.ServicePointManager]::CertificatePolicy = New-Object MmitTrustAll }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 } catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
function Ident {
  $os = Get-CimInstance Win32_OperatingSystem; $bios = Get-CimInstance Win32_BIOS
  $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' } | Select-Object -First 1).IPAddress
  @{ hostname = $env:COMPUTERNAME; ip = $ip; os = "$($os.Caption) $($os.Version)"; platform = "windows"; version = $Version; caps = $Caps; serial = $bios.SerialNumber; vendor = (Get-CimInstance Win32_ComputerSystem).Manufacturer }
}
function Post($path, $body, $key) {
  $h = @{}; if ($key) { $h["X-Agent-Token"] = $key }
  Invoke-RestMethod -UseBasicParsing -Method Post -Uri ($Server.TrimEnd('/') + $path) -Headers $h -ContentType "application/json; charset=utf-8" -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Compress -Depth 6)))
}
function SaveKey($k) { New-Item -ItemType Directory -Force (Split-Path $KeyFile) | Out-Null; Set-Content -Path $KeyFile -Value $k -NoNewline
  icacls (Split-Path $KeyFile) /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null }
$key = if (Test-Path $KeyFile) { (Get-Content $KeyFile -Raw).Trim() } else { "" }
if (-not $key) {
  if (-not $Enroll) { throw "No agent key: run with -Enroll <token>" }
  $b = Ident; $b.token = $Enroll; $r = Post "/api/agent/enroll" $b $null; $key = $r.agent_key; SaveKey $key; Write-Output "Enrolled as asset $($r.asset_id)"
}
$os = Get-CimInstance Win32_OperatingSystem
$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$mem = [math]::Round(100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize), 1)
$c = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"; $disk = [math]::Round(100 * (1 - $c.FreeSpace / $c.Size), 1)
$up = (Get-Date) - $os.LastBootUpTime
# Watched services: defaults + the list MMIT returned last time (operator-added names). Only installed services are reported.
$WatchFile = Join-Path (Split-Path $KeyFile) "watch-services.txt"
$watch = @("CertSvc", "cloudflared", "DNS", "NTDS", "W3SVC", "WinRM")
if (Test-Path $WatchFile) { $watch += @(Get-Content $WatchFile | Where-Object { $_ -match '^[A-Za-z0-9_.$ -]{1,80}$' }) }
$svcs = @(); foreach ($n in ($watch | Sort-Object -Unique)) { $s = Get-Service -Name $n -ErrorAction SilentlyContinue
  if ($s) { $svcs += @{ name = $s.Name; display = $s.DisplayName; status = "$($s.Status)".ToLower(); start_type = "$($s.StartType)" } } }
# Certificates (2.2.0): leaf certs in LocalMachine\My, public metadata only (the cert's public bytes, never the private key).
# Tags certs bound in HTTP.sys (IIS sites, WinRM HTTPS) by endpoint. CA certs and certs expired > 30 days are skipped.
$bind = @{}; $ep = ""
try { foreach ($l in (netsh http show sslcert)) { if ($l -match '^\s*(IP:port|Hostname:port|Central Certificate Store)\s*:\s*(\S+)') { $ep = $Matches[2] }
  elseif ($l -match '^\s*Certificate Hash\s*:\s*([0-9a-fA-F]{40})') { $h = $Matches[1].ToUpper(); $tag = if ($ep -match ':5986$') { "WinRM $ep" } else { "HTTPS $ep" }; $bind[$h] = @($bind[$h]) + $tag } } } catch {}
$certs = @(); $cut = (Get-Date).AddDays(-30)
foreach ($x in (Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue)) {
  if ($x.NotAfter -lt $cut) { continue }
  $bc = $x.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
  if ($bc -and $bc.CertificateAuthority) { continue }
  $certs += @{ store = "LocalMachine\My"; thumbprint = $x.Thumbprint; der_b64 = [Convert]::ToBase64String($x.RawData); binding = ((@($bind[$x.Thumbprint]) | Where-Object { $_ }) -join ", "); has_private_key = [bool]$x.HasPrivateKey }
  if ($certs.Count -ge 50) { break } }
# Inventory (2.3.0): OS details, installed programs (registry Uninstall keys, 64- and 32-bit), pending Windows Updates (WUA COM searcher,
# read-only, in a background job with a timeout) and reboot-required flags. Sent at most hourly (state file) or when MMIT asks, so the
# one-minute heartbeat stays small. patch_apply only runs when this host opted in (patching-enabled file from the installer).
$StateDir = Split-Path $KeyFile; $InvStamp = Join-Path $StateDir "inventory.last"; $PatchOptIn = Join-Path $StateDir "patching-enabled"; $NL = [string][char]10
function RebootRequired { (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') }
function Programs {
  $out = @(); $seen = @{}
  foreach ($p in @(@{k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; a='x64'}, @{k='HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; a='x86'})) {
    foreach ($e in (Get-ItemProperty $p.k -ErrorAction SilentlyContinue)) {
      if (-not $e.DisplayName -or $e.SystemComponent -eq 1 -or $e.ParentKeyName) { continue }
      $id = "$($e.DisplayName)|$($e.DisplayVersion)|$($p.a)"; if ($seen[$id]) { continue }; $seen[$id] = 1
      $out += @{ name = "$($e.DisplayName)".Trim(); version = "$($e.DisplayVersion)"; publisher = "$($e.Publisher)"; arch = $p.a } } }
  $out }
function PendingUpdates([int]$TimeoutSec = 240) {
  $j = Start-Job { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $r = $s.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    foreach ($u in $r.Updates) { $cats = @($u.Categories | ForEach-Object { $_.Name })
      [pscustomobject]@{ name = $u.Title; kb = (@($u.KBArticleIDs) | ForEach-Object { "KB$_" }) -join ","; severity = "$($u.MsrcSeverity)"
        security = [bool]("$($u.MsrcSeverity)" -or ($cats -contains 'Security Updates') -or ($cats -contains 'Critical Updates')); categories = ($cats -join ", ") } } }
  if (Wait-Job $j -Timeout $TimeoutSec) { $res = @(Receive-Job $j -ErrorAction SilentlyContinue); Remove-Job $j -Force; return ,@($res | ForEach-Object { @{ name = $_.name; kb = $_.kb; severity = $_.severity; security = $_.security; available = $_.kb; current = ""; source = $_.categories } }) }
  Stop-Job $j; Remove-Job $j -Force; return $null }
function Inventory {
  $o = Get-CimInstance Win32_OperatingSystem; $pend = PendingUpdates
  @{ os = @{ family = "windows"; name = "$($o.Caption)"; version = "$($o.Version)"; build = "$($o.BuildNumber)"; kernel = "$($o.Version)"; arch = "$($o.OSArchitecture)" }
     packages = @(Programs); pending = @(if ($pend) { $pend } else { @() }); pending_error = $(if ($null -eq $pend) { "Windows Update search timed out" } else { "" })
     reboot_required = [bool](RebootRequired); patch_apply_enabled = [bool](Test-Path $PatchOptIn); collected = (Get-Date -Format "yyyy-MM-dd HH:mm:ss") } }
# Self-update (2.4.0): only runs because an admin clicked "Update agent" in MMIT (agent_update job). Download with this agent's key,
# refuse on any SHA-256 / version / PowerShell syntax mismatch (the running script is never touched then), keep .bak-<old version>,
# swap in atomically with File.Replace; the next scheduled run (within a minute) starts the new version.
function SelfUpdate($job, [string]$ScriptPath) {
  $want = "$($job.sha256)".ToUpper(); $tv = "$($job.target_version)"; $rel = "$($job.path)"; if (-not $rel) { $rel = "/api/agent/script/windows" }
  if ($want -notmatch '^[0-9A-F]{64}$') { return @{ status = "Refused"; output = "agent_update job has no valid sha256; nothing changed" } }
  if (-not $rel.StartsWith("/api/agent/script/") -or $rel.Contains("..")) { return @{ status = "Refused"; output = "agent_update path must be under /api/agent/script/; nothing changed" } }
  $tmp = "$ScriptPath.new"; $bak = "$ScriptPath.bak-$Version"
  try { Invoke-WebRequest -UseBasicParsing -Uri ($Server.TrimEnd('/') + $rel) -Headers @{ "X-Agent-Token" = $key } -OutFile $tmp -TimeoutSec 60 }
  catch { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; return @{ status = "Failed"; output = "download failed ($($_.Exception.Message)); agent $Version unchanged" } }
  $got = (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToUpper()
  if ($got -ne $want) { Remove-Item $tmp -Force; return @{ status = "Failed"; exit_code = 2; output = "SHA-256 mismatch: expected $want, got $got; update refused, agent $Version unchanged" } }
  $txt = [IO.File]::ReadAllText($tmp)
  if ($tv -and $txt -notmatch ('(?m)^\$Version = "' + [regex]::Escape($tv) + '"')) { Remove-Item $tmp -Force; return @{ status = "Failed"; exit_code = 3; output = "downloaded script is not version $tv; update refused, agent $Version unchanged" } }
  $tok = $null; $perr = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($txt, [ref]$tok, [ref]$perr)
  if ($perr -and $perr.Count -gt 0) { Remove-Item $tmp -Force; return @{ status = "Failed"; exit_code = 4; output = "downloaded script failed the PowerShell syntax check ($($perr[0].Message)); update refused, agent $Version unchanged" } }
  try { [IO.File]::Replace($tmp, $ScriptPath, $bak) }
  catch { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; return @{ status = "Failed"; exit_code = 5; output = "could not replace $ScriptPath ($($_.Exception.Message)); agent $Version unchanged" } }
  return @{ status = "Done"; exit_code = 0; output = "Agent updated $Version -> $tv (SHA-256 $got verified, syntax OK). Backup: $bak. The next scheduled run starts the new version." } }
function RunJob($job) {
  switch ($job.type) {
    "refresh_inventory" { $inv = Inventory; return @{ status = "Done"; inventory = $inv; output = "Inventory refreshed: $(@($inv.packages).Count) programs, $(@($inv.pending).Count) pending updates ($(@($inv.pending | Where-Object { $_.security }).Count) security), reboot required: $($inv.reboot_required)" } }
    "patch_dry_run" { $p = PendingUpdates; if ($null -eq $p) { return @{ status = "Failed"; output = "Windows Update search timed out" } }
      $lines = @("DRY RUN (search only, nothing downloaded or installed): $(@($p).Count) update(s) would be installed, $(@($p | Where-Object { $_.security }).Count) security.")
      foreach ($u in $p) { $lines += "  $($u.kb)  $($u.name)$(if ($u.security) { '  [security]' })" }
      return @{ status = "Done"; exit_code = 0; output = ($lines -join $NL); pending = @($p) } }
    "patch_apply" {
      if (-not (Test-Path $PatchOptIn)) { return @{ status = "Refused"; output = "Patching is not enabled on this host. Re-run the agent installer with MMIT_ENABLE_PATCHING=1." } }
      $log = @()
      try { $ses = New-Object -ComObject Microsoft.Update.Session; $r = $ses.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $col = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $r.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$col.Add($u); $log += "queued: $($u.Title)" }
        if ($col.Count -eq 0) { return @{ status = "Done"; exit_code = 0; output = "No updates to install." } }
        $d = $ses.CreateUpdateDownloader(); $d.Updates = $col; $dr = $d.Download(); $log += "download result: $($dr.ResultCode)"
        $i = $ses.CreateUpdateInstaller(); $i.Updates = $col; $ir = $i.Install(); $log += "install result: $($ir.ResultCode) (2 = succeeded, 3 = succeeded with errors)"
        for ($k = 0; $k -lt $col.Count; $k++) { $log += "  $($col.Item($k).Title): $($ir.GetUpdateResult($k).ResultCode)" }
        $rb = [bool](RebootRequired)
        if ($rb -and $job.reboot_policy -eq "reboot_if_required") { shutdown.exe /r /t 300 /c "MMIT patch run: reboot required"; $log += "Reboot scheduled in 5 minutes (policy: reboot if required)." }
        elseif ($rb) { $log += "Reboot required; not rebooting (policy: $($job.reboot_policy))." }
        return @{ status = $(if ($ir.ResultCode -in 2, 3) { "Done" } else { "Failed" }); exit_code = [int]$ir.ResultCode; output = ($log -join $NL); reboot_required = $rb }
      } catch { return @{ status = "Failed"; output = (($log + "error: $($_.Exception.Message)") -join $NL) } } }
    "agent_update" { return SelfUpdate $job $PSCommandPath }
    default { return @{ status = "Failed"; output = "unknown job type $($job.type)" } } } }
$sendInv = (-not (Test-Path $InvStamp)) -or ((Get-Item $InvStamp).LastWriteTime -lt (Get-Date).AddMinutes(-60))
$b = Ident; $b.services = $svcs; $b.certs = $certs; $b.cpu = $cpu; $b.mem = $mem; $b.disk = $disk; $b.uptime = "{0}d {1}h {2}m" -f $up.Days, $up.Hours, $up.Minutes
if ($sendInv) { try { $b.inventory = Inventory; Set-Content -Path $InvStamp -Value (Get-Date -Format o) } catch { Write-Output "inventory failed: $($_.Exception.Message)" } }
$r = Post "/api/agent/ingest" $b $key
if ($r.send_inventory -and -not $sendInv) { Remove-Item $InvStamp -ErrorAction SilentlyContinue }
foreach ($job in @($r.jobs | Select-Object -First 5)) { if (-not $job) { continue }
  try { $res = RunJob $job } catch { $res = @{ status = "Failed"; output = "$($_.Exception.Message)" } }
  $res.job_id = $job.id; [void](Post "/api/agent/job-result" $res $key) }
if ($r.watch_services) { Set-Content -Path $WatchFile -Value (@($r.watch_services) -join [Environment]::NewLine) }
if ($r.new_agent_key) { SaveKey $r.new_agent_key; Write-Output "Agent key rotated" }
Write-Output "status: $($r.status)"
