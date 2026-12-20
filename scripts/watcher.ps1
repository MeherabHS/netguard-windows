# NetGuard watcher - runs as SYSTEM every 2 minutes (scheduled task "NetGuard Watcher").
# Kept deliberately light (target well under 100 MB): no firewall/eventing modules and
# no C# compilation on the normal path - registry reads, wevtutil and netsh only.
#  1. Keeps Windows Firewall blocking outbound by default (unless `netguard off`).
#  2. Records every program whose outbound connection was blocked (Security event 5157)
#     into blocked.json, for review with `netguard blocked` / `netguard approve`.
#  3. When an approved program updates into a new folder (same file name, same valid
#     publisher signature), allows the new path automatically.
# Dot-sourcing (`. .\watcher.ps1 -Root <dir>`) only defines the functions, for tests\test-watcher.ps1.
param([string]$Root = 'C:\ProgramData\NetGuard')
$ErrorActionPreference = 'SilentlyContinue'
$logFile = Join-Path $Root 'watcher.log'
function Log($m) { Add-Content -LiteralPath $logFile -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $m) }
# PS 5.1 returns a JSON array as ONE object; re-enumerate so callers get the items.
function Read-Json($p) { if (Test-Path -LiteralPath $p) { try { $o = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json; return @($o | ForEach-Object { $_ }) } catch { } } return @() }

# --- 1. enforce (registry check; netsh only when something must be fixed) ---
function Invoke-Enforce {
  if (Test-Path -LiteralPath (Join-Path $Root 'disabled.flag')) { return }
  $bad = $false
  foreach ($p in 'DomainProfile', 'StandardProfile', 'PublicProfile') {
    $v = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$p"
    if ($v.EnableFirewall -ne 1 -or $v.DefaultOutboundAction -ne 1) { $bad = $true }
  }
  if ($bad) {
    & netsh.exe advfirewall set allprofiles state on | Out-Null
    & netsh.exe advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound | Out-Null
    Log 're-enforced outbound Block on all profiles'
  }
}

# --- device path -> drive letter (map saved by `netguard refreshmap`) -------
function Get-DevMap($path) {
  $map = @{}
  foreach ($m in (Read-Json $path)) { $map[$m.device.ToLower()] = $m.letter }
  return $map
}
function To-DosPath($p, $devMap) {
  if (-not $p) { return $p }
  foreach ($k in $devMap.Keys) { if ($p.ToLower().StartsWith($k + '\')) { return $devMap[$k] + $p.Substring($k.Length) } }
  return $p
}
function Signer($path) {
  if (-not (Test-Path -LiteralPath $path)) { return '' }
  $s = Get-AuthenticodeSignature -LiteralPath $path
  if ($s.Status -eq 'Valid') { return ($s.SignerCertificate.Subject -replace '^CN="?([^",]+)"?.*', '$1') }
  return ''
}

# --- 2. collect blocked outbound attempts (wevtutil, newer than last run) ----
# $QueryNewest returns the newest 5157 event as XML; only called on the first run.
function Get-StartRecordId($state, [scriptblock]$QueryNewest) {
  $lastId = if ($state) { [long]$state.lastRecordId } else { 0 }
  if ($lastId -eq 0) {
    # First run: start from the newest event instead of the whole log history.
    $newest = & $QueryNewest
    if ($newest -match '<EventRecordID>(\d+)</EventRecordID>') { $lastId = [long]$Matches[1] - 200 }
  }
  return $lastId
}
# $raw is the concatenated `wevtutil qe ... /f:xml` output. Returns MaxId and the outbound Events.
function Parse-BlockedEvents([string]$raw, $devMap, [long]$lastId) {
  $maxId = $lastId
  $events = @()
  foreach ($chunk in ($raw -split '</Event>')) {
    if ($chunk -notmatch '<EventRecordID>(\d+)</EventRecordID>') { continue }
    $id = [long]$Matches[1]; if ($id -gt $maxId) { $maxId = $id }
    if ($chunk -notmatch "Name='Direction'>%%14593<") { continue }                 # outbound only
    if ($chunk -notmatch "Name='Application'>([^<]+)<") { continue }
    $path = To-DosPath $Matches[1] $devMap
    if ($path -eq 'System') { continue }
    $dest = if ($chunk -match "Name='DestAddress'>([^<]*)<") { $Matches[1] } else { '' }
    $port = if ($chunk -match "Name='DestPort'>([^<]*)<") { $Matches[1] } else { '' }
    $when = if ($chunk -match "SystemTime='([^']+)'") { ([datetime]$Matches[1]).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { (Get-Date).ToString('yyyy-MM-dd HH:mm') }
    $events += [pscustomobject]@{ path = $path; dest = $dest; port = $port; when = $when }
  }
  return [pscustomobject]@{ MaxId = $maxId; Events = $events }
}
# Merges events into $blocked (hashtable keyed by lower-case path), in place.
function Update-Blocked($blocked, $events, [scriptblock]$Signer) {
  foreach ($ev in $events) {
    $key = $ev.path.ToLower()
    if ($blocked.ContainsKey($key)) {
      $b = $blocked[$key]; $b.count = [int]$b.count + 1; $b.last = $ev.when; $b.lastDest = "$($ev.dest):$($ev.port)"
    } else {
      $blocked[$key] = [pscustomobject]@{ path = $ev.path; name = [System.IO.Path]::GetFileName($ev.path); signer = (& $Signer $ev.path); count = 1; first = $ev.when; last = $ev.when; lastDest = "$($ev.dest):$($ev.port)" }
    }
  }
}

# --- 3. follow updates of approved apps (netsh: no firewall module needed) ---
# A path that is already approved but still blocked is hit by a deliberate Block rule
# (e.g. BITS/WebDAV inside svchost.exe), not an update: adding another Allow rule would
# not help and used to add a duplicate rule on every run.
# Removes auto-allowed entries from $blocked in place; returns the new approved list.
function Invoke-AutoAllow($blocked, $approved, [scriptblock]$Signer, [scriptblock]$AddRule) {
  $approved = @($approved)
  $approvedPaths = @{}
  foreach ($a in $approved) { if ($a.path) { $approvedPaths[$a.path.ToLower()] = $true } }
  foreach ($key in @($blocked.Keys)) {
    $b = $blocked[$key]
    if (-not $b.signer -or $approvedPaths.ContainsKey($key)) { continue }
    $match = $approved | Where-Object { $_.name -ieq $b.name -and $_.signer -and $_.signer -eq $b.signer } | Select-Object -First 1
    if ($match -and (& $Signer $b.path) -eq $match.signer) {
      & $AddRule $b.name $b.path
      $approved += [pscustomobject]@{ path = $b.path; name = $b.name; signer = $b.signer; approvedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm'); how = 'auto-update' }
      $approvedPaths[$key] = $true
      $blocked.Remove($key); Log "auto-allowed updated app $($b.path) (signer $($b.signer))"
    }
  }
  return $approved
}

function Save-State($dir, $approved, $blocked, [long]$maxId) {
  $approved | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $dir 'approved.json') -Encoding UTF8
  @($blocked.Values | Sort-Object last -Descending) | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $dir 'blocked.json') -Encoding UTF8
  [pscustomobject]@{ lastRecordId = $maxId; lastRun = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir 'state.json') -Encoding UTF8
}

# --- main (skipped when dot-sourced) -----------------------------------------
if ($MyInvocation.InvocationName -ne '.') {
  Invoke-Enforce
  $devMap = Get-DevMap (Join-Path $Root 'devmap.json')
  $state = @(Read-Json (Join-Path $Root 'state.json')) | Select-Object -First 1
  $lastId = Get-StartRecordId $state { (& wevtutil.exe qe Security /q:'*[System[(EventID=5157)]]' /f:xml /c:1 /rd:true) -join '' }
  $blocked = @{}
  foreach ($e in (Read-Json (Join-Path $Root 'blocked.json'))) { $blocked[$e.path.ToLower()] = $e }
  $approved = @(Read-Json (Join-Path $Root 'approved.json'))
  $raw = (& wevtutil.exe qe Security "/q:*[System[(EventID=5157) and (EventRecordID>$lastId)]]" /f:xml /c:1000) -join ''
  $parsed = Parse-BlockedEvents $raw $devMap $lastId
  Update-Blocked $blocked $parsed.Events ${function:Signer}
  $approved = @(Invoke-AutoAllow $blocked $approved ${function:Signer} {
    param($name, $path)
    & netsh.exe advfirewall firewall add rule name="NetGuard: $name (auto-updated)" dir=out action=allow program="$path" enable=yes | Out-Null
  })
  Save-State $Root $approved $blocked $parsed.MaxId
}
