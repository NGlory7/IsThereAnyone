# ============================================================================
#  Mod-Allowlist.ps1  -  Guvenli ilan etme / bastirma listesi
#
#  AMAC: Kullanici "bunu biliyorum, benim icin normal" dedigi bulgulari bir kez
#  GUVENLI ilan eder; o bulgu sonraki taramalarda ayri bir YESIL "GUVENLI"
#  bolumunde gorunur, risk skoruna girmez ve Monitor'da alarm calmaz.
#
#  Her bulgu, kararli bir kisa ID ile tanimlanir (Modul|Baslik|Varlik'in SHA1'i,
#  ilk 8 hex). Kullanici bu ID'yi terminalden ilan eder:  -Module Allow -AllowId <id>
#  Liste data/allowlist.json'da (kod degismeden duzenlenir) ve her girdi bir
#  'reason' (neden) + zaman tasir -> denetlenebilir. Bastirilan sayi HER ZAMAN
#  gosterilir; sessizce yok etmez.
#
#  Cekirdek (Get-FindingId / Split-FindingsByAllow) saf ve test edilebilir.
# ============================================================================

$script:AllowlistPath = Join-Path $PSScriptRoot '..\data\allowlist.json'
function Get-AllowlistPath { return $script:AllowlistPath }

function Get-FindingId {
    # Bulgunun kararli kisa kimligi: Modul|Baslik|Varlik -> SHA1 -> ilk 8 hex.
    param($Finding)
    $s = '{0}|{1}|{2}' -f [string]$Finding.Module, [string]$Finding.Title, [string]$Finding.Entity
    $sha = [System.Security.Cryptography.SHA1]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($s)
        $hash = $sha.ComputeHash($bytes)
    } finally { $sha.Dispose() }
    return (($hash[0..3] | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-Allowlist {
    param([string]$Path = $script:AllowlistPath)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        $obj = $raw | ConvertFrom-Json
        if ($obj -and ($obj.PSObject.Properties.Name -contains 'allow') -and $obj.allow) { return @($obj.allow) }
        return @()
    } catch { return @() }
}

function Save-Allowlist {
    param([object[]]$Entries, [string]$Path = $script:AllowlistPath)
    $dir = Split-Path $Path -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $obj = [pscustomobject]@{ allow = @($Entries) }
    ($obj | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Get-AllowedIdSet {
    param([object[]]$Entries)
    $set = New-Object System.Collections.Generic.HashSet[string]
    foreach ($e in @($Entries)) {
        if ($e -and ($e.PSObject.Properties.Name -contains 'id') -and $e.id) { [void]$set.Add([string]$e.id) }
    }
    return ,$set   # virgul: HashSet'in donuste sayilip bosalmasini onler
}

# --- SAF: bulgulari allowlist'e gore aktif / guvenli olarak ayir -----------
function Split-FindingsByAllow {
    param([object[]]$Findings, $AllowedIds)
    $set = $null
    if ($AllowedIds -is [System.Collections.Generic.HashSet[string]]) { $set = $AllowedIds }
    else {
        $set = New-Object System.Collections.Generic.HashSet[string]
        foreach ($i in @($AllowedIds)) { if ($i) { [void]$set.Add([string]$i) } }
    }
    $active  = New-Object System.Collections.Generic.List[object]
    $allowed = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        if ($set.Contains((Get-FindingId $f))) { $allowed.Add($f) } else { $active.Add($f) }
    }
    return [pscustomobject]@{ Active = $active.ToArray(); Allowed = $allowed.ToArray() }
}
