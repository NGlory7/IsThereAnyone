# ============================================================================
#  Mod-Driver.ps1  -  Imzasiz / supheli kernel surucusu  (MODUL 14)
#
#  AMAC: Kernel seviyesi keylogger'lar ve rootkit'ler bir CEKIRDEK SURUCUSU
#  (klavye filtre surucusu, .sys) yukler. Mesru suruculer System32\drivers
#  altinda bulunur ve GECERLI imzalidir (cogu katalog .cat ile imzali;
#  Get-AuthenticodeSignature bunu "Valid" olarak cozer). Bu modul:
#    * Imzasi GERCEKTEN gecersiz (NotSigned/HashMismatch...) surucu  -> High/Medium
#    * Imzali ama KULLANICI-YAZILABILIR bir yoldan yuklu surucu (BYOVD?) -> Medium
#  Yolu okunamayan surucu "incelenemedi" (Unknown) sayilir, SUCLANMAZ.
#
#  DURUST SINIR: HVCI/DSE acik x64'te imzasiz surucu normalde yuklenemez;
#  gercek saldirilar cogu zaman MESRU-ama-zafiyetli imzali surucu (BYOVD)
#  kullanir - bunu "imzasiz" diye degil, olagandisi konum/isimle ancak kismen
#  yakalayabiliriz. Tam kernel gorunurlugu bir surucu/EDR ister.
# ============================================================================

function Resolve-DriverPath {
    # Win32_SystemDriver.PathName cesitli bicimlerde gelir; dosya yoluna cevir.
    param([string]$Raw)
    if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
    $p = $Raw.Trim('"')
    $p = $p -replace '^\\\?\?\\', ''                       # \??\ oneki
    if     ($p -match '^\\SystemRoot\\') { $p = $p -replace '^\\SystemRoot\\', ([string]$env:SystemRoot + '\') }
    elseif ($p -match '^\\Windows\\')    { $p = $p -replace '^\\Windows\\',   ([string]$env:SystemRoot + '\') }
    elseif ($p -match '^[Ss]ystem32\\')  { $p = Join-Path ([string]$env:SystemRoot) $p }
    return $p
}

function Get-DriverInventory {
    [CmdletBinding()]
    param()
    $out = New-Object System.Collections.Generic.List[object]
    $drv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
    foreach ($d in $drv) {
        $raw  = [string]$d.PathName
        $path = Resolve-DriverPath $raw
        $sig  = Get-SignatureInfo -Path $path
        $out.Add([pscustomobject]@{
            Name         = [string]$d.Name
            Display      = [string]$d.DisplayName
            PathRaw      = $raw
            Path         = $path
            State        = [string]$d.State
            Started      = [bool]$d.Started
            StartMode    = [string]$d.StartMode
            TrustLevel   = (Get-TrustLevel $sig)
            SigStatus    = $sig.Status
            Signer       = $sig.Signer
            UserWritable = (Test-UserWritablePath -Path $path)
        })
    }
    return $out
}

# --- Analiz (SAF) ---------------------------------------------------------
# $Inventory: @{ Name; Path; State; Started; TrustLevel; SigStatus; Signer; UserWritable }
function Invoke-DriverAnalysis {
    [CmdletBinding()]
    param([object[]]$Inventory)

    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Inventory) { return $findings }
    $seen = New-Object System.Collections.Generic.HashSet[string]

    foreach ($d in $Inventory) {
        if (-not $seen.Add([string]$d.Name)) { continue }
        $running = ($d.State -eq 'Running' -or $d.Started)

        if ($d.TrustLevel -eq 'Untrusted') {
            # Gercekten gecersiz imza: calisiyorsa ya da yazilabilir yoldansa daha agir.
            $sev = if ($d.UserWritable -or $running) { 'High' } else { 'Medium' }
            $extra = if ($d.UserWritable) { ' Kullanici-yazilabilir konumdan yuklu.' } else { '' }
            $findings.Add((New-Finding -Module 'Driver' -Severity $sev `
                -Title "Imzasiz/gecersiz imzali surucu: $($d.Name)" `
                -Detail "Surucu imzasi gecersiz ($($d.SigStatus)); durum: $($d.State). Kernel keylogger / rootkit gostergesi olabilir.$extra Yol: $($d.Path)" `
                -Entity "DRIVER $($d.Name)" `
                -Evidence @{ Name=$d.Name; Path=$d.Path; SigStatus=$d.SigStatus; State=$d.State; UserWritable=$d.UserWritable } `
                -Mitre @('T1014','T1547.006')))
        }
        elseif ($d.UserWritable -and $d.TrustLevel -eq 'Trusted') {
            # Imzali ama olagandisi konum: BYOVD (mesru-ama-zafiyetli surucu) olabilir.
            $findings.Add((New-Finding -Module 'Driver' -Severity 'Medium' `
                -Title "Surucu olagandisi konumdan yuklu: $($d.Name)" `
                -Detail "Imzali ama System32\drivers disinda, kullanici-yazilabilir yolda yuklu: $($d.Path). Savunmasiz surucu kotuye kullanimi (BYOVD) olabilir; incele." `
                -Entity "DRIVER $($d.Name)" `
                -Evidence @{ Name=$d.Name; Path=$d.Path; Signer=$d.Signer; State=$d.State } `
                -Mitre @('T1068','T1211')))
        }
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-DriverModule {
    [CmdletBinding()]
    param()
    $inv = @(Get-DriverInventory)
    return (Invoke-DriverAnalysis -Inventory $inv)
}
