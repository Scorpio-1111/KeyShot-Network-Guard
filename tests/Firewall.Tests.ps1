# Runs without elevation. All firewall cmdlets below operate on an in-memory store.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\src\Firewall.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($node in $ast.EndBlock.Statements) {
    if ($node -is [Management.Automation.Language.TryStatementAst]) { break }
    . ([ScriptBlock]::Create($node.Extent.Text))
}

$mockRules = @{}
$faultAt = ''
function Get-NetFirewallRule($PolicyStore) { $mockRules.Values }
function Get-NetFirewallProfile($PolicyStore) {
    foreach ($name in 'Domain','Private','Public') { [pscustomobject]@{ Name=$name; Enabled='True'; AllowLocalFirewallRules='True' } }
}
function Get-NetFirewallApplicationFilter { process { [pscustomobject]@{ Program=$_.Program } } }
function Get-NetFirewallAddressFilter { process { [pscustomobject]@{ RemoteAddress='Any'; LocalAddress='Any' } } }
function Get-NetFirewallPortFilter { process { [pscustomobject]@{ Protocol='Any' } } }
function New-NetFirewallRule($PolicyStore,$Name,$DisplayName,$Group,$Program,$Action,$Enabled,$Profile,$Direction,$Protocol,$RemoteAddress) {
    if ($Name -eq $faultAt) { throw 'Injected add failure' }
    if ($mockRules.ContainsKey($Name)) { throw 'Duplicate rule' }
    $mockRules[$Name] = [pscustomobject]@{Name=$Name;Group=$Group;Program=$Program;Action=$Action;Enabled=$Enabled;Profile=$Profile;Direction=$Direction}
}
function Remove-NetFirewallRule($PolicyStore,$Name) { $mockRules.Remove($Name) }
function Assert($condition,$label) { if (-not $condition) { throw $label }; Write-Output "PASS $label" }

$paths = @('C:\KeyShot Studio\bin\keyshot.exe','C:\KeyShot Studio\bin\keyshot_render_queue.exe')
$foreign = [pscustomobject]@{Name='External';Group='External';Program='Any';Action='Allow';Enabled='True';Profile='Any';Direction='Outbound'}
$mockRules.Add($foreign.Name,$foreign)
Enable-Block @($paths[0])
$faultAt = Get-RuleName $paths[1] 'Outbound'
$failed = $false
try { Enable-Block $paths } catch { $failed = $_.Exception.Message -eq 'Injected add failure' }
Assert ($failed -and $mockRules.Count -eq 3) 'failed add rolls back only newly created rules'
$faultAt = ''
Enable-Block $paths
Enable-Block $paths
$result = Read-Firewall $paths
Assert ($result.Managed -eq 4 -and $result.Verified -eq 4 -and $result.Expected -eq 4) 'repeat enable verifies both directions for each executable'
$name = Get-RuleName $paths[0] 'Inbound'
$mockRules[$name].Group = 'External'
$failed = $false
try { Enable-Block $paths } catch { $failed = $_.Exception.Message -like 'Rule conflict*' }
Assert $failed 'existing foreign rule with the same name is preserved'
Disable-Block
Disable-Block
Assert ($mockRules.Count -eq 2 -and $mockRules.ContainsKey('External') -and $mockRules.ContainsKey($name)) 'repeat disable leaves external rules intact'
