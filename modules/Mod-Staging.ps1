# ============================================================================
#  Mod-Staging.ps1  -  Staging (toplama) arsivi tespiti  (MODUL 8)
#
#  AMAC: Veri sizdirmadan once saldirgan topladigi dosyalari tek arsive paketler
#  (zip/rar/7z) ve genelde Temp/AppData gibi gecici yerlere birakir. Bu modul
#  bu konumlarda SON ZAMANLARDA belirmis BUYUK arsivleri isaretler.
#
#  FP azaltma: Yalnizca gecici/uygulama-verisi konumlari; yalnizca yeni (son N
#  saat) ve buyuk (>= esik) arsivler. Downloads varsayilan taranmaz (kullanici
#  zaten zip indirir). Eski arsivler atlanir.
#
#  Parcalar:
#   Get-StagingLocations -> taranacak dizinler
#   Get-StagingFiles     -> arsiv dosyasi bilgileri
#   Invoke-StagingAnalysis -> SAF analiz (Now + esikler -> bulgu)
#   Invoke-StagingModule   -> canli
# ============================================================================

$script:ArchiveExts = @('.zip','.rar','.7z','.tar','.gz','.tgz','.bz2','.cab','.arj','.ace','.xz')

function Get-StagingLocations {
    $cands = @($env:TEMP, $env:LOCALAPPDATA, $env:APPDATA, 'C:\ProgramData', $env:PUBLIC)
    $seen = @{}
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($c in $cands) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        if (-not (Test-Path $c)) { continue }
        $key = $c.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $out.Add($c)
    }
    return $out
}

function Get-StagingFiles {
    param([int]$Depth = 3)
    $files = New-Object System.Collections.Generic.List[object]
    # Konumlar ic ice olabilir (TEMP, LOCALAPPDATA altinda); ayni dosyayi iki kez
    # saymamak icin tam yola gore tekillestir.
    $seen = @{}
    foreach ($loc in @(Get-StagingLocations)) {
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $loc -File -Recurse -Depth $Depth -ErrorAction SilentlyContinue)) {
                if ($script:ArchiveExts -contains $f.Extension.ToLowerInvariant()) {
                    $key = $f.FullName.ToLowerInvariant()
                    if ($seen.ContainsKey($key)) { continue }
                    $seen[$key] = $true
                    $files.Add([pscustomobject]@{
                        Path = $f.FullName; SizeBytes = [double]$f.Length; LastWrite = $f.LastWriteTime
                    })
                }
            }
        } catch { }
    }
    return $files
}

# --- Analiz (SAF fonksiyon) -----------------------------------------------
function Invoke-StagingAnalysis {
    param(
        [object[]]$Files,
        [datetime]$Now = (Get-Date),
        [double]$MinSizeMB = 20,
        [double]$HighSizeMB = 200,
        [double]$RecentHours = 24
    )
    $findings = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($Files)) {
        $ageH = ($Now - $f.LastWrite).TotalHours
        if ($ageH -gt $RecentHours -or $ageH -lt 0) { continue }    # sadece yeni
        $mb = $f.SizeBytes / 1MB
        if ($mb -lt $MinSizeMB) { continue }                         # sadece buyuk

        $sev = if ($mb -ge $HighSizeMB) { 'High' } else { 'Medium' }
        $findings.Add((New-Finding -Module 'Staging' -Severity $sev `
            -Title "Olasi toplama arsivi: $(Split-Path $f.Path -Leaf)" `
            -Detail ("{0:N1} MB, {1:N1} saat once olusturuldu/degisti. Konum: {2}. Exfil oncesi paketleme olabilir." -f $mb, $ageH, $f.Path) `
            -Entity $f.Path `
            -Evidence @{ Path=$f.Path; SizeMB=[math]::Round($mb,1); AgeHours=[math]::Round($ageH,1) } `
            -Mitre @('T1560','T1074')))
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-StagingModule {
    [CmdletBinding()]
    param([double]$MinSizeMB = 20, [double]$HighSizeMB = 200, [double]$RecentHours = 24, [int]$Depth = 3)
    $files = @(Get-StagingFiles -Depth $Depth)
    return (Invoke-StagingAnalysis -Files $files -Now (Get-Date) -MinSizeMB $MinSizeMB -HighSizeMB $HighSizeMB -RecentHours $RecentHours)
}
