# Windows PowerShell 5.1, elevated. Uses a separate WFP sublayer and temporary probe.
[CmdletBinding()]
param([string]$TranscriptPath)
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this integration test as administrator.' }
if ($TranscriptPath) { Start-Transcript -LiteralPath $TranscriptPath | Out-Null }
$exe = (Resolve-Path (Join-Path $PSScriptRoot '..\dist\KeyShot-Network-Guard.exe')).Path
$assembly = [Reflection.Assembly]::LoadFile($exe)
$type = $assembly.GetType('KeyShotGuard.Wfp', $true)
$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$wfp = $type.GetConstructors($flags)[0].Invoke(@([Guid]::NewGuid()))
$set = $type.GetMethod('Set',$flags)
$inspect = $type.GetMethod('Inspect',$flags)
$run = Join-Path ([IO.Path]::GetTempPath()) ('KNG-probe-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($run) | Out-Null
$probe = Join-Path $run 'keyshot.exe'
$control = Join-Path $run 'control.exe'
$source = Join-Path $run 'Probe.cs'
$listeners = @()
function Configure([bool]$on) {
    $arguments = New-Object 'object[]' 2
    $arguments[0] = $on
    $arguments[1] = [string[]]@($probe)
    $set.Invoke($wfp,$arguments)
}
function Check-Count([int]$expected) {
    $arguments = New-Object 'object[]' 1
    $arguments[0] = [string[]]@($probe)
    $state = $inspect.Invoke($wfp,$arguments)
    $value = $state.GetType().GetField('Verified',$flags).GetValue($state)
    if ($value -ne $expected) { throw "Expected $expected verified filters, found $value" }
    if ($state.GetType().GetField('HasLayer',$flags).GetValue($state) -ne ($expected -gt 0)) { throw 'Unexpected sublayer state' }
}
function Check-Connect([string]$client, $endpoint, [bool]$allow) {
    $process = Start-Process -FilePath $client -ArgumentList @($endpoint.Address.ToString(),$endpoint.Port) -PassThru -WindowStyle Hidden
    if (-not $process.WaitForExit(5000)) { $process.Kill(); throw 'Probe timed out' }
    $expected = if ($allow) { 0 } else { 13 }
    if ($process.ExitCode -ne $expected) { throw "Endpoint $endpoint expected $expected, got $($process.ExitCode)" }
    "PASS $([IO.Path]::GetFileName($client)) -> $endpoint / allowed=$allow"
}
try {
    $code = @'
using System.Net;
using System.Net.Sockets;
public class Probe {
    public static int Main(string[] args) {
        var ip = IPAddress.Parse(args[0]);
        using (var client = new TcpClient(ip.AddressFamily)) {
            try { client.Connect(ip,int.Parse(args[1])); return 0; }
            catch (SocketException e) { return e.SocketErrorCode == SocketError.AccessDenied ? 13 : 1; }
        }
    }
}
'@
    [IO.File]::WriteAllText($source,$code)
    $compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
    & $compiler /nologo /target:exe "/out:$probe" $source
    if ($LASTEXITCODE -ne 0) { throw 'Could not compile the loopback probe.' }
    Copy-Item -LiteralPath $probe -Destination $control
    foreach ($ip in [Net.IPAddress]::Loopback,[Net.IPAddress]::IPv6Loopback) {
        $listener = [Net.Sockets.TcpListener]::new($ip,0)
        $listener.Start()
        $listeners += $listener
        Check-Connect $probe $listener.LocalEndpoint $true
    }
    Configure $true
    Configure $true
    Check-Count 4
    foreach ($listener in $listeners) {
        Check-Connect $probe $listener.LocalEndpoint $false
        Check-Connect $control $listener.LocalEndpoint $true
    }
    Configure $false
    Configure $false
    Check-Count 0
    foreach ($listener in $listeners) { Check-Connect $probe $listener.LocalEndpoint $true }
} finally {
    try { Configure $false } finally {
        $wfp.Dispose()
        foreach ($listener in $listeners) { $listener.Stop() }
        foreach ($file in $probe,$control,$source) { if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) } }
        [IO.Directory]::Delete($run,$false)
    }
}
