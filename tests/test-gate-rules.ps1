# Builds and runs the Gatekeeper rule tests (tests\test-gate-rules.cs + src\gatekeeper.cs).
# No admin needed, touches nothing outside the temp folder. Exit code 0 = all passed.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe = Join-Path ([IO.Path]::GetTempPath()) 'netguard-gate-tests.exe'
& $csc -nologo -target:exe -main:GateTests -r:System.Management.dll -r:System.Windows.Forms.dll -r:System.Drawing.dll -r:System.Core.dll `
  "-out:$exe" (Join-Path $root 'src\gatekeeper.cs') (Join-Path $PSScriptRoot 'test-gate-rules.cs')
if ($LASTEXITCODE) { throw 'test build failed' }
& $exe
$code = $LASTEXITCODE
Remove-Item $exe -ErrorAction SilentlyContinue
exit $code
