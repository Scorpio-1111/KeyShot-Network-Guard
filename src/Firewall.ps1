$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$group = 'KeyShot Network Guard {652380F8-5E6A-4FC6-A190-EA2A1F55FCB4}'
$store = 'PersistentStore'

function Get-Targets([string]$main) {
    if (-not $main -or -not [IO.File]::Exists($main)) { return }
    $main = [IO.Path]::GetFullPath($main)
    if ([IO.Path]::GetFileName($main) -ine 'keyshot.exe' -or $main -notmatch '^[A-Za-z]:\\') { throw 'Select a local keyshot.exe.' }
    $dir = [IO.Path]::GetDirectoryName($main)
    Get-ChildItem -LiteralPath $dir -Filter 'keyshot*.exe' -File |
        Where-Object { $_.Name -match '^keyshot(?:_[\w-]+)?\.exe$' } |
        Sort-Object Name | ForEach-Object FullName
}

function Get-RuleName([string]$path, [string]$direction) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($path.ToUpperInvariant()))
        'KNG1-' + [BitConverter]::ToString($hash).Replace('-', '') + '-' + $direction
    } finally { $sha.Dispose() }
}

function Test-Owner($rule) {
    $rule.Group -ceq $group -and $rule.Name -match '^KNG1-[A-F0-9]{64}-(Inbound|Outbound)$'
}

function Test-Expected($rule, $path, $direction) {
    if (-not (Test-Owner $rule) -or $rule.Action -ne 'Block' -or $rule.Enabled -ne 'True' -or
        $rule.Direction -ne $direction -or $rule.Profile -ne 'Any') { return $false }
    $app = $rule | Get-NetFirewallApplicationFilter
    $address = $rule | Get-NetFirewallAddressFilter
    $port = $rule | Get-NetFirewallPortFilter
    return ($app.Program -ieq $path -and ($address.RemoteAddress -join ',') -eq 'Any' -and
        ($address.LocalAddress -join ',') -eq 'Any' -and $port.Protocol -eq 'Any')
}

function Read-Firewall($paths) {
    $all = @(Get-NetFirewallRule -PolicyStore ActiveStore)
    $owned = @($all | Where-Object { Test-Owner $_ })
    $local = @(Get-NetFirewallRule -PolicyStore $store | Where-Object { Test-Owner $_ })
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $verified = 0
    foreach ($path in $paths) {
        foreach ($direction in 'Inbound','Outbound') {
            $name = Get-RuleName $path $direction
            $match = @($owned | Where-Object Name -eq $name)
            if ($match.Count -eq 1 -and (Test-Expected $match[0] $path $direction)) { $verified++ }
        }
    }
    $scoped = 0
    foreach ($rule in $all) {
        if ($rule.Action -ne 'Block' -or $rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound') { continue }
        $app = $rule | Get-NetFirewallApplicationFilter
        if ($app.Program -ne 'Any' -and $paths -inotcontains $app.Program) { continue }
        $addresses = $rule | Get-NetFirewallAddressFilter
        if (($addresses.RemoteAddress -join ',') -ne 'Any') { $scoped++ }
    }
    @{
        Verified = $verified
        Managed = $local.Count
        Expected = 2 * $paths.Count
        Scoped = $scoped
        Profiles = @($profiles | ForEach-Object { @{ Name = [string]$_.Name; On = ($_.Enabled -eq 'True'); Local = ($_.AllowLocalFirewallRules -ne 'False') } })
    }
}

function Enable-Block($paths) {
    if (-not $paths.Count) { throw 'KeyShot executable not found.' }
    $byName = @{}
    foreach ($rule in Get-NetFirewallRule -PolicyStore $store) { $byName[$rule.Name] = $rule }
    $created = New-Object 'Collections.Generic.List[string]'
    try {
        foreach ($path in $paths) {
            foreach ($direction in 'Inbound','Outbound') {
                $name = Get-RuleName $path $direction
                if ($byName.ContainsKey($name)) {
                    if (-not (Test-Expected $byName[$name] $path $direction)) { throw "Rule conflict: $name" }
                    continue
                }
                $label = 'KeyShot Network Guard / ' + [IO.Path]::GetFileName($path) + ' / ' + $direction
                New-NetFirewallRule -PolicyStore $store -Name $name -DisplayName $label -Group $group -Program $path -Action Block -Enabled True -Profile Any -Direction $direction -Protocol Any -RemoteAddress Any | Out-Null
                $created.Add($name)
            }
        }
        $active = Read-Firewall $paths
        if ($active.Verified -ne $active.Expected) { throw 'Windows did not confirm all rules in the active policy.' }
    } catch {
        $reason = $_.Exception.Message
        $failed = @()
        foreach ($name in $created) {
            try { Remove-NetFirewallRule -PolicyStore $store -Name $name } catch { $failed += $name }
        }
        if ($failed.Count) { throw "$reason / Incomplete rollback: $($failed -join ', ')" }
        throw $reason
    }
}

function Disable-Block {
    $owned = @(Get-NetFirewallRule -PolicyStore $store | Where-Object { Test-Owner $_ })
    foreach ($rule in $owned) { Remove-NetFirewallRule -PolicyStore $store -Name $rule.Name }
    if (@(Get-NetFirewallRule -PolicyStore $store | Where-Object { Test-Owner $_ }).Count) { throw 'Some managed rules remain. Retry Disable.' }
}

try {
    Import-Module (Join-Path $PSHOME 'Modules\NetSecurity\NetSecurity.psd1')
    $paths = @(Get-Targets $env:KNG_MAIN)
    switch -Exact ($env:KNG_ACTION) {
        'inspect' { $result = Read-Firewall $paths }
        'enable'  { Enable-Block $paths; $result = @{} }
        'disable' { Disable-Block; $result = @{} }
        default   { throw 'Unknown operation.' }
    }
    [Console]::Write(($result | ConvertTo-Json -Compress -Depth 4))
} catch {
    [Console]::Error.Write($_.Exception.Message)
    exit 1
}
