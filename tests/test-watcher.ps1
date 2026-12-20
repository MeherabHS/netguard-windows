<#
Unit tests for scripts\watcher.ps1. Safe to run anywhere, no elevation needed:
  - works only in a temp folder, never in C:\ProgramData\NetGuard
  - never runs the watcher's main body (the script is dot-sourced, which only defines functions)
  - netsh.exe / wevtutil.exe are shadowed by recording stubs, so no firewall rule can be added
  - signatures and "add firewall rule" are injected as fake scriptblocks
Run: powershell -NoProfile -ExecutionPolicy Bypass -File tests\test-watcher.ps1
#>
$watcher = Join-Path $PSScriptRoot '..\scripts\watcher.ps1'
$tmpBase = Join-Path $env:TEMP ('netguard-watcher-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$dotRoot = Join-Path $tmpBase 'dot'
New-Item -ItemType Directory -Path $dotRoot -Force | Out-Null

# Safety net: any call to the real tools would land here instead.
$extCalls = New-Object System.Collections.Generic.List[string]
function netsh.exe { $extCalls.Add('netsh ' + ($args -join ' ')) }
function wevtutil.exe { $extCalls.Add('wevtutil ' + ($args -join ' ')) }

. $watcher -Root $dotRoot
$ErrorActionPreference = 'Stop'   # the watcher sets SilentlyContinue; tests want loud errors

$pass = 0; $fail = 0
function Test($name, [scriptblock]$body) {
  try { & $body; "PASS  $name"; $script:pass++ }
  catch { "FAIL  $name -- $($_.Exception.Message)"; $script:fail++ }
}
function Assert($cond, $msg) { if (-not $cond) { throw $msg } }
function Eq($actual, $expected, $msg) { if ($actual -ne $expected) { throw "$msg (expected '$expected', got '$actual')" } }
function New-Root { $d = Join-Path $tmpBase ([guid]::NewGuid().ToString('N').Substring(0, 8)); New-Item -ItemType Directory -Path $d | Out-Null; $d }

$T = '2026-12-20T10:15:30.0577916Z'   # same shape as real wevtutil SystemTime
$Tlocal = ([datetime]$T).ToLocalTime().ToString('yyyy-MM-dd HH:mm')
function New-Event([long]$id, [string]$app, [string]$dir = '%%14593', [string]$dest = '203.0.113.7', [string]$port = '443', [string]$time = $T) {
  "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/><EventID>5157</EventID><Version>1</Version><Level>0</Level><Task>12810</Task><Opcode>0</Opcode><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='$time'/><EventRecordID>$id</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='100'/><Channel>Security</Channel><Computer>PC</Computer><Security/></System><EventData><Data Name='ProcessID'>1234</Data><Data Name='Application'>$app</Data><Data Name='Direction'>$dir</Data><Data Name='SourceAddress'>192.168.1.10</Data><Data Name='SourcePort'>50123</Data><Data Name='DestAddress'>$dest</Data><Data Name='DestPort'>$port</Data><Data Name='Protocol'>6</Data><Data Name='FilterRTID'>0</Data><Data Name='LayerName'>%%14611</Data><Data Name='LayerRTID'>48</Data></EventData></Event>"
}
$devMap = @{ '\device\harddiskvolume3' = 'C:'; '\device\harddiskvolume30' = 'E:' }

# Fake signatures by lower-case path, and a recorder for "add firewall rule".
$sigs = @{}
$FakeSigner = { param($p) $s = $sigs[([string]$p).ToLower()]; if ($s) { $s } else { '' } }
$rules = New-Object System.Collections.Generic.List[object]
$FakeAddRule = { param($name, $path) $rules.Add([pscustomobject]@{ name = $name; path = $path }) }
function Reset-Fakes { $sigs.Clear(); $rules.Clear() }
function New-Blocked($path, $signer, $count = 1) {
  [pscustomobject]@{ path = $path; name = [System.IO.Path]::GetFileName($path); signer = $signer; count = $count; first = '2026-12-01 09:00'; last = '2026-12-01 09:00'; lastDest = '1.1.1.1:443' }
}
function New-Approved($path, $signer, $how = 'manual') {
  [pscustomobject]@{ path = $path; name = [System.IO.Path]::GetFileName($path); signer = $signer; approvedAt = '2026-11-22 10:00'; how = $how }
}

try {
# --- dot-sourcing -------------------------------------------------------------
Test 'dot-sourcing defines the functions' {
  foreach ($f in 'Read-Json', 'Get-DevMap', 'To-DosPath', 'Signer', 'Get-StartRecordId', 'Parse-BlockedEvents', 'Update-Blocked', 'Invoke-AutoAllow', 'Save-State', 'Invoke-Enforce') {
    Assert (Get-Command $f -CommandType Function -ErrorAction SilentlyContinue) "function $f missing"
  }
}
Test 'dot-sourcing has no side effects (no files, no netsh/wevtutil calls)' {
  Eq @(Get-ChildItem -LiteralPath $dotRoot -Force).Count 0 'files created in Root'
  Eq $extCalls.Count 0 "external calls: $($extCalls -join '; ')"
  Eq $logFile (Join-Path $dotRoot 'watcher.log') 'log path follows -Root'
}

# --- Read-Json / devmap -------------------------------------------------------
Test 'Read-Json: missing file and empty file give no items' {
  $r = New-Root
  Eq @(Read-Json (Join-Path $r 'nope.json')).Count 0 'missing'
  Set-Content -LiteralPath (Join-Path $r 'empty.json') -Value '' -NoNewline
  Eq @(Read-Json (Join-Path $r 'empty.json')).Count 0 'empty'
}
Test 'Read-Json: single-element and multi-element arrays enumerate (PS 5.1 quirk)' {
  $r = New-Root; $p = Join-Path $r 'a.json'
  Set-Content -LiteralPath $p -Value '[{"path":"C:\\a.exe"}]'
  $one = @(Read-Json $p); Eq $one.Count 1 'single count'; Eq $one[0].path 'C:\a.exe' 'single path'
  Set-Content -LiteralPath $p -Value '[{"path":"C:\\a.exe"},{"path":"C:\\b.exe"}]'
  $two = @(Read-Json $p); Eq $two.Count 2 'multi count'; Eq $two[1].path 'C:\b.exe' 'multi path'
}
Test 'Get-DevMap + To-DosPath: device path -> drive letter' {
  $r = New-Root; $p = Join-Path $r 'devmap.json'
  Set-Content -LiteralPath $p -Value '[{"device":"\\Device\\HarddiskVolume3","letter":"C:"}]'
  $m = Get-DevMap $p
  Eq (To-DosPath '\Device\HarddiskVolume3\Program Files\App\app.exe' $m) 'C:\Program Files\App\app.exe' 'mapped'
  Eq (To-DosPath '\device\harddiskvolume3\x.exe' $m) 'C:\x.exe' 'case-insensitive'
  Eq (To-DosPath '\device\harddiskvolume9\x.exe' $m) '\device\harddiskvolume9\x.exe' 'unknown device unchanged'
  Eq (To-DosPath 'System' $m) 'System' 'System unchanged'
  Eq (To-DosPath '\device\harddiskvolume30\x.exe' $devMap) 'E:\x.exe' 'volume30 not taken for volume3'
}

# --- event parsing --------------------------------------------------------------
Test 'Parse: outbound kept, inbound dropped, System skipped, devmap, dest/port/time' {
  $raw = (New-Event 101 '\device\harddiskvolume3\program files\app\app.exe' -dest '203.0.113.7' -port '443') +
         (New-Event 105 '\device\harddiskvolume3\windows\in.exe' -dir '%%14592') +
         (New-Event 103 'System') +
         (New-Event 102 '\device\harddiskvolume3\tools\b.exe' -dest '2001:db8::1' -port '8080')
  $r = Parse-BlockedEvents $raw $devMap 100
  Eq $r.Events.Count 2 'event count'
  Eq $r.Events[0].path 'C:\program files\app\app.exe' 'path mapped'
  Eq $r.Events[0].dest '203.0.113.7' 'dest'
  Eq $r.Events[0].port '443' 'port'
  Eq $r.Events[0].when $Tlocal 'when (local time)'
  Eq $r.Events[1].path 'C:\tools\b.exe' 'second path'
  Eq "$($r.Events[1].dest):$($r.Events[1].port)" '2001:db8::1:8080' 'ipv6 dest'
  Eq $r.MaxId 105 'MaxId counts skipped (inbound) events too, and is the max not the last'
}
Test 'Parse: empty output keeps lastId; junk without EventRecordID ignored' {
  $r = Parse-BlockedEvents '' $devMap 500
  Eq $r.MaxId 500 'MaxId'; Eq @($r.Events).Count 0 'events'
  $r = Parse-BlockedEvents 'garbage</Event><Event>no id</Event>' $devMap 500
  Eq $r.MaxId 500 'MaxId junk'; Eq @($r.Events).Count 0 'events junk'
}

# --- first run / lastId ---------------------------------------------------------
Test 'Get-StartRecordId: saved state is used, newest-event query not called' {
  $called = New-Object System.Collections.Generic.List[int]
  $id = Get-StartRecordId ([pscustomobject]@{ lastRecordId = 5000 }) { $called.Add(1); New-Event 9999 'x' }
  Eq $id 5000 'lastId'; Eq $called.Count 0 'query calls'
}
Test 'Get-StartRecordId: first run starts 200 before the newest event' {
  Eq (Get-StartRecordId $null { New-Event 9999 'x' }) 9799 'no state'
  Eq (Get-StartRecordId ([pscustomobject]@{ lastRecordId = 0 }) { New-Event 9999 'x' }) 9799 'state with 0'
  Eq (Get-StartRecordId $null { '' }) 0 'empty log'
}

# --- blocked list ---------------------------------------------------------------
Test 'Update-Blocked: new path recorded with name, signer, count 1' {
  Reset-Fakes; $sigs['c:\tools\b.exe'] = 'Contoso Ltd'
  $bl = @{}
  Update-Blocked $bl @([pscustomobject]@{ path = 'C:\tools\b.exe'; dest = '1.2.3.4'; port = '80'; when = '2026-12-20 10:15' }) $FakeSigner
  $b = $bl['c:\tools\b.exe']
  Assert $b 'entry missing'
  Eq $b.name 'b.exe' 'name'; Eq $b.signer 'Contoso Ltd' 'signer'; Eq $b.count 1 'count'
  Eq $b.first '2026-12-20 10:15' 'first'; Eq $b.lastDest '1.2.3.4:80' 'lastDest'
}
Test 'Update-Blocked: already-blocked path gets count+1 and new last, first kept' {
  Reset-Fakes
  $bl = @{ 'c:\tools\b.exe' = (New-Blocked 'C:\tools\b.exe' 'Contoso Ltd' 4) }
  $ev = [pscustomobject]@{ path = 'C:\TOOLS\B.EXE'; dest = '5.6.7.8'; port = '443'; when = '2026-12-20 11:00' }
  Update-Blocked $bl @($ev, $ev) { throw 'signer must not be re-checked for a known path' }
  Eq $bl.Count 1 'entries'
  $b = $bl['c:\tools\b.exe']
  Eq $b.count 6 'count'; Eq $b.last '2026-12-20 11:00' 'last'; Eq $b.first '2026-12-01 09:00' 'first'; Eq $b.lastDest '5.6.7.8:443' 'lastDest'
}

# --- auto-allow -------------------------------------------------------------------
Test 'Auto-allow: same name + same valid signer at a new path -> one rule, moved to approved' {
  Reset-Fakes; $sigs['c:\app\v2\app.exe'] = 'Contoso Ltd'
  $bl = @{ 'c:\app\v2\app.exe' = (New-Blocked 'C:\app\v2\app.exe' 'Contoso Ltd') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd') $FakeSigner $FakeAddRule)
  Eq $rules.Count 1 'rules added'
  Eq $rules[0].path 'C:\app\v2\app.exe' 'rule path'; Eq $rules[0].name 'app.exe' 'rule name'
  Eq $ap.Count 2 'approved count'
  Eq $ap[1].path 'C:\app\v2\app.exe' 'approved path'; Eq $ap[1].how 'auto-update' 'how'; Eq $ap[1].signer 'Contoso Ltd' 'signer'
  Eq $bl.Count 0 'removed from blocked'
  Assert ((Get-Content -LiteralPath $logFile -Raw) -match 'auto-allowed updated app C:\\app\\v2\\app\.exe') 'log line'
}
Test 'Auto-allow: name match is case-insensitive' {
  Reset-Fakes; $sigs['c:\app\v2\app.exe'] = 'Contoso Ltd'
  $bl = @{ 'c:\app\v2\app.exe' = (New-Blocked 'C:\app\v2\app.exe' 'Contoso Ltd') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\APP.EXE' 'Contoso Ltd') $FakeSigner $FakeAddRule)
  Eq $rules.Count 1 'rules'; Eq $ap.Count 2 'approved'
}
Test 'Auto-allow: NOT for a different signer' {
  Reset-Fakes; $sigs['c:\app\v2\app.exe'] = 'Evil Corp'
  $bl = @{ 'c:\app\v2\app.exe' = (New-Blocked 'C:\app\v2\app.exe' 'Evil Corp') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd') $FakeSigner $FakeAddRule)
  Eq $rules.Count 0 'rules'; Eq $ap.Count 1 'approved'; Eq $bl.Count 1 'still blocked'
}
Test 'Auto-allow: NOT for an unsigned program' {
  Reset-Fakes
  $bl = @{ 'c:\app\v2\app.exe' = (New-Blocked 'C:\app\v2\app.exe' '') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd') $FakeSigner $FakeAddRule)
  Eq $rules.Count 0 'rules'; Eq $ap.Count 1 'approved'; Eq $bl.Count 1 'still blocked'
}
Test 'Auto-allow: NOT when the file is no longer validly signed now (re-checked at allow time)' {
  Reset-Fakes   # recorded signer says Contoso, but the current file has no valid signature
  $bl = @{ 'c:\app\v2\app.exe' = (New-Blocked 'C:\app\v2\app.exe' 'Contoso Ltd') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd') $FakeSigner $FakeAddRule)
  Eq $rules.Count 0 'rules'; Eq $ap.Count 1 'approved'
}
Test 'Auto-allow: NOT for a different file name with the same signer' {
  Reset-Fakes; $sigs['c:\app\v2\other.exe'] = 'Contoso Ltd'
  $bl = @{ 'c:\app\v2\other.exe' = (New-Blocked 'C:\app\v2\other.exe' 'Contoso Ltd') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd') $FakeSigner $FakeAddRule)
  Eq $rules.Count 0 'rules'; Eq $ap.Count 1 'approved'
}
Test 'Auto-allow: NOT against an approved entry that has no signer' {
  Reset-Fakes; $sigs['c:\app\v2\app.exe'] = 'Contoso Ltd'
  $bl = @{ 'c:\app\v2\app.exe' = (New-Blocked 'C:\app\v2\app.exe' 'Contoso Ltd') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\app.exe' '') $FakeSigner $FakeAddRule)
  Eq $rules.Count 0 'rules'; Eq $ap.Count 1 'approved'
}
Test 'Regression: already-approved path (svchost + BITS/WebDAV block rule) gets no rule and no duplicate' {
  Reset-Fakes; $sigs['c:\windows\system32\svchost.exe'] = 'Microsoft Windows Publisher'
  $bl = @{ 'c:\windows\system32\svchost.exe' = (New-Blocked 'C:\WINDOWS\system32\svchost.exe' 'Microsoft Windows Publisher' 238) }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\Windows\System32\svchost.exe' 'Microsoft Windows Publisher') $FakeSigner $FakeAddRule)
  Eq $rules.Count 0 'rules added'
  Eq $ap.Count 1 'approved entries'
  Eq $bl.Count 1 'stays in blocked list'
}
Test 'Auto-allow twice in a row never adds a second rule' {
  Reset-Fakes; $sigs['c:\app\v2\app.exe'] = 'Contoso Ltd'
  $bl = @{ 'c:\app\v2\app.exe' = (New-Blocked 'C:\app\v2\app.exe' 'Contoso Ltd') }
  $ap = @(Invoke-AutoAllow $bl @(New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd') $FakeSigner $FakeAddRule)
  # the new path gets blocked again (e.g. by a Block rule) - the second run must leave it alone
  $bl['c:\app\v2\app.exe'] = New-Blocked 'C:\app\v2\app.exe' 'Contoso Ltd'
  $ap = @(Invoke-AutoAllow $bl $ap $FakeSigner $FakeAddRule)
  Eq $rules.Count 1 'rules'; Eq $ap.Count 2 'approved'
}

# --- save / load round trip -------------------------------------------------------
Test 'Save-State/Read-Json round trip with single-element arrays' {
  $r = New-Root
  $bl = @{ 'c:\tools\b.exe' = (New-Blocked 'C:\tools\b.exe' 'Contoso Ltd' 3) }
  Save-State $r @(New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd') $bl 777
  $ap = @(Read-Json (Join-Path $r 'approved.json'))
  Eq $ap.Count 1 'approved count'; Eq $ap[0].path 'C:\app\v1\app.exe' 'approved path'; Eq $ap[0].signer 'Contoso Ltd' 'approved signer'
  $b = @(Read-Json (Join-Path $r 'blocked.json'))
  Eq $b.Count 1 'blocked count'; Eq $b[0].path 'C:\tools\b.exe' 'blocked path'; Eq $b[0].count 3 'blocked count field'
  $st = @(Read-Json (Join-Path $r 'state.json')) | Select-Object -First 1
  Eq $st.lastRecordId 777 'lastRecordId'
  Eq (Get-StartRecordId $st { throw 'should not query' }) 777 'next run resumes from saved id'
}
Test 'Two full cycles on disk: svchost stays single, updated app gets exactly one rule' {
  Reset-Fakes; $r = New-Root
  $sigs['c:\windows\system32\svchost.exe'] = 'Microsoft Windows Publisher'
  $sigs['c:\app\v2\app.exe'] = 'Contoso Ltd'
  Set-Content -LiteralPath (Join-Path $r 'devmap.json') -Value '[{"device":"\\Device\\HarddiskVolume3","letter":"C:"}]'
  Save-State $r @((New-Approved 'C:\Windows\System32\svchost.exe' 'Microsoft Windows Publisher'), (New-Approved 'C:\app\v1\app.exe' 'Contoso Ltd')) @{} 100
  $id = 100
  foreach ($run in 1, 2) {
    $map = Get-DevMap (Join-Path $r 'devmap.json')
    $st = @(Read-Json (Join-Path $r 'state.json')) | Select-Object -First 1
    $last = Get-StartRecordId $st { throw 'should not query' }
    $bl = @{}; foreach ($e in (Read-Json (Join-Path $r 'blocked.json'))) { $bl[$e.path.ToLower()] = $e }
    $ap = @(Read-Json (Join-Path $r 'approved.json'))
    $raw = (New-Event ($id + 1) '\device\harddiskvolume3\windows\system32\svchost.exe') + (New-Event ($id + 2) '\device\harddiskvolume3\app\v2\app.exe')
    $id += 2
    $p = Parse-BlockedEvents $raw $map $last
    Update-Blocked $bl $p.Events $FakeSigner
    $ap = @(Invoke-AutoAllow $bl $ap $FakeSigner $FakeAddRule)
    Save-State $r $ap $bl $p.MaxId
  }
  Eq $rules.Count 1 'rules over two runs'
  Eq $rules[0].path 'C:\app\v2\app.exe' 'rule path'
  $ap = @(Read-Json (Join-Path $r 'approved.json'))
  Eq $ap.Count 3 'approved: svchost, v1, v2'
  Eq @($ap | Where-Object { $_.path -ieq 'C:\Windows\System32\svchost.exe' }).Count 1 'svchost approved once'
  $b = @(Read-Json (Join-Path $r 'blocked.json'))
  Eq $b.Count 2 'blocked: svchost + v2 (blocked again on run 2)'
  Eq ($b | Where-Object { $_.name -eq 'svchost.exe' }).count 2 'svchost count'
  Eq (@(Read-Json (Join-Path $r 'state.json'))[0].lastRecordId) 104 'lastRecordId'
}

Test 'No real netsh/wevtutil was called during the tests' {
  Eq $extCalls.Count 0 "external calls: $($extCalls -join '; ')"
}
}
finally { Remove-Item -LiteralPath $tmpBase -Recurse -Force -ErrorAction SilentlyContinue }

if ($fail) { "`n$fail failed, $pass passed"; exit 1 } else { "`nall $pass tests passed"; exit 0 }
