param([Parameter(Mandatory)][string]$CommittedSourceRoot, [string]$LegacySourceRoot = $CommittedSourceRoot, [switch]$AuditedDependencyBackports)
$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path $PSScriptRoot -Parent
$destinationRoot = Join-Path $repositoryRoot '.genuine-iam-source'
$pins = @(
    [pscustomobject]@{ Repository = 'Maliev.IAMService'; Commit = '4fe6642e5674013de9a3672505aec898fdcae0ed' }
    [pscustomobject]@{ Repository = 'Maliev.Aspire'; Commit = '01d506203763b914e237268a8746f1406423df86' }
    [pscustomobject]@{ Repository = 'Maliev.MessagingContracts'; Commit = '559a00db0c7920a5247fdff60d4476ad23a9a501' }
    [pscustomobject]@{ Repository = 'Legacy.Maliev.AuthService'; Commit = '88e430946465a1df6238e10b815d495d43453411' }
    [pscustomobject]@{ Repository = 'Legacy.Maliev.ServiceDefaults'; Commit = '7b3099bf67d0f17e56cfdb3dcf36541304abaac2' }
    [pscustomobject]@{ Repository = 'Legacy.Maliev.CompatibilityContracts'; Commit = '78e48ffc4ee000df0510cba5e7c7a3c4c4d539d7' }
)
if ($AuditedDependencyBackports) {
    $reviewedBackports = @{
        '88e430946465a1df6238e10b815d495d43453411' = [pscustomobject]@{ Commit = '250aa3c82d5f1f8b233f1d314717e2049efc2f47'; Project = 'Legacy.Maliev.AuthService.Infrastructure/Legacy.Maliev.AuthService.Infrastructure.csproj'; OldBlob = '9f86c182f2dd65f05d09a46feec26b80be515894'; NewBlob = '579fd287faf1bacd8787aef9715b3e5e0469ec97' }
        '7b3099bf67d0f17e56cfdb3dcf36541304abaac2' = [pscustomobject]@{ Commit = '2a5f7ee5d646a1ed79cf1079f07ff07cfecf708d'; Project = 'src/Legacy.Maliev.ServiceDefaults/Legacy.Maliev.ServiceDefaults.csproj'; OldBlob = '266d6463cc88d7c58177de3df280e3c4f91fa09e'; NewBlob = '2e1b249901553afc97cea15790bd090323faae90' }
    }
    foreach ($pin in $pins) {
        if (-not $reviewedBackports.ContainsKey($pin.Commit)) { continue }
        $backport = $reviewedBackports[$pin.Commit]
        $folder = if ($pin.Repository -eq 'Legacy.Maliev.AuthService') { 'GenuineIamAuth' } else { 'GenuineIamDefaults' }
        $source = Join-Path $CommittedSourceRoot $folder
        $line = & git -C $source rev-list --parents -n 1 HEAD
        if ($LASTEXITCODE -ne 0 -or $line -cne "$($backport.Commit) $($pin.Commit)") { throw "Unexpected immutable backport parent for $($pin.Repository)" }
        $diff = @(& git -C $source diff --no-renames --numstat $pin.Commit $backport.Commit)
        if ($LASTEXITCODE -ne 0 -or $diff.Count -ne 1 -or $diff[0] -cne "1`t0`t$($backport.Project)") { throw "Unexpected backport changes for $($pin.Repository)" }
        $oldBlob = & git -C $source rev-parse "$($pin.Commit):$($backport.Project)"
        if ($LASTEXITCODE -ne 0 -or $oldBlob -cne $backport.OldBlob) { throw "Unexpected old project for $($pin.Repository)" }
        $newBlob = & git -C $source rev-parse "$($backport.Commit):$($backport.Project)"
        if ($LASTEXITCODE -ne 0 -or $newBlob -cne $backport.NewBlob) { throw "Unexpected new project for $($pin.Repository)" }
        $pin.Commit = $backport.Commit
    }
}
if (Test-Path -LiteralPath $destinationRoot) { throw 'Use a fresh isolated source destination; existing contents will not be overwritten.' }
New-Item -ItemType Directory -Path $destinationRoot | Out-Null
$manifest = @()
foreach ($pin in $pins) {
    $name = $pin.Repository
    $source = Join-Path $CommittedSourceRoot $name
    if ($name.StartsWith('Legacy.')) { $source = Join-Path $LegacySourceRoot $name }
    if ($name -eq 'Legacy.Maliev.AuthService') { $source = $repositoryRoot }
    if ($name -eq 'Legacy.Maliev.ServiceDefaults' -and (Test-Path (Join-Path $CommittedSourceRoot 'GenuineIamDefaults'))) {
        $source = Join-Path $CommittedSourceRoot 'GenuineIamDefaults'
    }
    if ($AuditedDependencyBackports -and $name -eq 'Legacy.Maliev.AuthService') { $source = Join-Path $CommittedSourceRoot 'GenuineIamAuth' }
    $archive = Join-Path $destinationRoot "$name.zip"
    & git -C $source archive --format=zip --output=$archive $pin.Commit
    if ($LASTEXITCODE -ne 0) { throw "Committed archive failed for $name" }
    $destination = Join-Path $destinationRoot $name
    Expand-Archive -LiteralPath $archive -DestinationPath $destination
    $manifest += [ordered]@{ repository = $name; commit = $pin.Commit; archiveSha256 = (Get-FileHash -LiteralPath $archive).Hash.ToLowerInvariant() }
    # Retain the immutable archive as provenance; no source-tree transforms occur.
}
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $destinationRoot 'source-manifest.json') -Encoding utf8
