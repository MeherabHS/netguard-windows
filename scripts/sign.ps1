<#
Signs NetGuard's installed programs and scripts with a local code-signing certificate.
Run elevated (install.ps1 calls it):   powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 [-Path C:\ProgramData\NetGuard]

- The certificate is self-signed and trusted ONLY on this PC (Trusted Root + Trusted Publishers).
  It lets Windows, and NetGuard's own Gatekeeper, detect if a NetGuard file was swapped or edited.
  Other PCs and antivirus vendors will not recognise it; for that you need a paid certificate.
- The private key is created in the MACHINE store (Cert:\LocalMachine\My), non-exportable. Only
  administrators and SYSTEM can use it, so malware running as you cannot sign itself "NetGuard".
- The certificate can only sign code (Code Signing usage), not websites or e-mail.
#>
param([string]$Path = 'C:\ProgramData\NetGuard')
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this from an elevated PowerShell (Run as administrator).'
}
$subject = 'CN=NetGuard Local Code Signing'

$cert = Get-ChildItem Cert:\LocalMachine\My -CodeSigningCert | Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation Cert:\LocalMachine\My `
    -KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5)
  "created signing certificate $($cert.Thumbprint) (valid until $($cert.NotAfter.ToString('yyyy-MM-dd')))"
}

# Trust it on this PC only.
$cer = Join-Path $env:TEMP "netguard-signing-$($cert.Thumbprint).cer"
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
foreach ($store in 'Root', 'TrustedPublisher') {
  if (-not (Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $cert.Thumbprint)) {
    Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
    "trusted in LocalMachine\$store"
  }
}
Remove-Item $cer -Force

# Sign. No timestamp server: NetGuard blocks unknown outbound traffic, and the certificate is
# local anyway. Signatures stay valid until the certificate expires; re-run this script to renew.
$files = Get-ChildItem -LiteralPath $Path -File | Where-Object { $_.Extension -in '.exe', '.ps1' }
$bad = 0
foreach ($f in $files) {
  $s = Set-AuthenticodeSignature -LiteralPath $f.FullName -Certificate $cert -HashAlgorithm SHA256
  $check = Get-AuthenticodeSignature -LiteralPath $f.FullName
  "{0,-8} {1}" -f $check.Status, $f.Name
  if ($check.Status -ne 'Valid') { $bad++ }
}
if ($bad) { throw "$bad file(s) did not verify after signing" }
"signed $($files.Count) file(s) in $Path"
