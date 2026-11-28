$ErrorActionPreference = 'Stop'
$framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
if (-not (Test-Path -LiteralPath $framework)) {
    $framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319'
}
$output = Join-Path $PSScriptRoot 'dist'
[IO.Directory]::CreateDirectory($output) | Out-Null
$binary = Join-Path $output 'KeyShot-Network-Guard.exe'
$sources = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Filter '*.cs' | ForEach-Object FullName)
$script = Join-Path $PSScriptRoot 'src\Firewall.ps1'
$manifest = Join-Path $PSScriptRoot 'src\app.manifest'
$icon = Join-Path $PSScriptRoot 'assets\guard.ico'
& (Join-Path $framework 'csc.exe') /nologo /unsafe /warnaserror /target:winexe /platform:anycpu /optimize+ /codepage:65001 "/out:$binary" "/resource:$script,Firewall.ps1" "/win32manifest:$manifest" "/win32icon:$icon" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll $sources
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }
Get-FileHash -LiteralPath $binary -Algorithm SHA256
