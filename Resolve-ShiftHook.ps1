# Only use logs collected during the same game launch. Matches all observed
# module ranges, including historical ones; overlapping/reused ranges can be ambiguous.
param(
    [Parameter(Mandatory)][string]$ShiftLog,
    [Parameter(Mandatory)][string]$DiagnosticLog
)
$ErrorActionPreference = 'Stop'
$modules = @(Get-Content -LiteralPath $DiagnosticLog | ForEach-Object {
    if ($_ -match 'MODULE name=(.+?) base=0x([0-9a-f]+) size=0x([0-9a-f]+)$') {
        [pscustomobject]@{ Name=$Matches[1]; Base=[Convert]::ToUInt64($Matches[2],16); Size=[Convert]::ToUInt64($Matches[3],16) }
    }
})
if ($modules.Count -eq 0) { throw 'No diagnostic module ranges found.' }
Write-Warning 'Use logs from the SAME game launch only. Address containment is not proof of a conflict.'
Get-Content -LiteralPath $ShiftLog | ForEach-Object {
    if ($_ -match 'chaining (?:existing )?slot 12 target 0x([0-9a-f]+)') {
        $address = [Convert]::ToUInt64($Matches[1],16)
        $sourceLine = $_
        $owners = @($modules | Where-Object { $address -ge $_.Base -and ($address - $_.Base) -lt $_.Size } | Sort-Object Name,Base,Size -Unique)
        if ($owners.Count -eq 0) { [pscustomobject]@{ Address=('0x{0:X}' -f $address); Owner='UNATTRIBUTED'; RVA=''; ShiftLine=$sourceLine } }
        else { foreach ($m in $owners) { [pscustomobject]@{ Address=('0x{0:X}' -f $address); Owner=$m.Name; RVA=('0x{0:X}' -f ($address-$m.Base)); ShiftLine=$sourceLine } } }
    }
}
