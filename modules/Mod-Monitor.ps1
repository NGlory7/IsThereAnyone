# ============================================================================
#  Mod-Monitor.ps1  -  Modul 11: Surekli izleme (background monitor)
#
#  MANTIK: Anlik modulleri periyodik olarak calistirir ve SADECE YENI bulgu
#  icin alarm verir. Her dongude bulgular bir anahtarla (Modul|Baslik|Varlik)
#  onceki dongulerle kiyaslanir; tekrar eden bulgu sessiz kalir, yeni ya da
#  siddeti artan bulgu kirmizi ALARM + konsol zili + reports\monitor.log olur.
#  Ilk dongu "baseline" kurar (kalicilik farki icin de), alarm 2. donguden baslar.
#
#  Cekirdek karar (Select-NewFindings / Update-SeenFindings) saf ve test
#  edilebilir; dongu sadece onlari kullanir. Dis bagimlilik yoktur.
# ============================================================================

function Get-FindingKey {
    # Bir bulguyu "ayni olay" olarak tanimlayan kararli anahtar.
    param($Finding)
    return ('{0}|{1}|{2}' -f $Finding.Module, $Finding.Title, $Finding.Entity)
}

function Select-NewFindings {
    # SAF: $Seen (anahtar -> en yuksek gorulmus weight) tablosuna gore YENI ya
    # da siddeti ARTMIS bulgulari dondurur. $Seen'i DEGISTIRMEZ.
    param($Findings, [hashtable]$Seen)
    $new = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($Findings)) {
        if (-not $f) { continue }
        $key = Get-FindingKey $f
        $w = [int]$f.Weight
        if (-not $Seen.ContainsKey($key)) { $new.Add($f) }
        elseif ($w -gt $Seen[$key])       { $new.Add($f) }
    }
    # .ToArray(): listeyi object[] olarak dondur. ,$new ile sarmak caller'daki
    # @(...) tarafindan "tek nesne (listenin kendisi)" sayilir -> sayim bozulur.
    return $new.ToArray()
}

function Update-SeenFindings {
    # $Seen'i guncelle: her anahtar icin gorulmus EN YUKSEK weight tutulur.
    param($Findings, [hashtable]$Seen)
    foreach ($f in @($Findings)) {
        if (-not $f) { continue }
        $key = Get-FindingKey $f
        $w = [int]$f.Weight
        if (-not $Seen.ContainsKey($key) -or $w -gt $Seen[$key]) { $Seen[$key] = $w }
    }
}

function Add-MonitorLog {
    param([string]$Path, [string]$Line)
    try { Add-Content -Path $Path -Value $Line -Encoding UTF8 -ErrorAction Stop } catch {}
}

function Get-MonitorCycleFindings {
    # Bir dongulluk anlik modulleri calistirip bulgulari toplar. Modullerin
    # kendi konsol ciktisi 6>$null ile bastirilir (sadece bulgu nesnesi doner).
    # Beacon haric tutulur (uzun pencere ister; -Module Beacon ile ayri kosulur).
    param(
        [switch]$FirstCycle,
        [int]$VolumeSamples = 3, [double]$VolumeThresholdMB = 2,
        [int]$MiningSamples = 3, [double]$MiningCpuThreshold = 80,
        [double]$StagingMinMB = 20, [double]$StagingRecentHours = 24
    )
    $out = New-Object System.Collections.Generic.List[object]

    if (Get-Command Invoke-ProcessModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-ProcessModule 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-NetworkModule -ErrorAction SilentlyContinue) {
        $inv = @(Get-ConnectionInventory 6>$null)
        foreach ($x in @(Invoke-NetworkModule -Inventory $inv 6>$null)) { if ($x) { $out.Add($x) } }
        # Tor / C2 port analizi (ayni envanteri yeniden kullanir)
        if ((Get-Command Invoke-SuspiciousPortAnalysis -ErrorAction SilentlyContinue) -and (Get-Command Get-SuspiciousPortLabels -ErrorAction SilentlyContinue)) {
            $labels = Get-SuspiciousPortLabels
            foreach ($x in @(Invoke-SuspiciousPortAnalysis -Inventory $inv -PortLabels $labels 6>$null)) { if ($x) { $out.Add($x) } }
        }
    }
    if (Get-Command Invoke-SignatureModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-SignatureModule 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-MiningModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-MiningModule -Samples $MiningSamples -HighCpuPercent $MiningCpuThreshold 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-VolumeModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-VolumeModule -Samples $VolumeSamples -ThresholdBytesSec ($VolumeThresholdMB * 1MB) 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-PersistenceModule -ErrorAction SilentlyContinue) {
        # Ilk dongu: baseline kur (yoksa her autostart 'yeni' sanilirdi).
        foreach ($x in @(Invoke-PersistenceModule -SaveBaseline:$FirstCycle 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-StagingModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-StagingModule -MinSizeMB $StagingMinMB -RecentHours $StagingRecentHours 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-DnsModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-DnsModule 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-KeylogModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-KeylogModule 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-LolbinModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-LolbinModule 6>$null)) { if ($x) { $out.Add($x) } }
    }
    if (Get-Command Invoke-DriverModule -ErrorAction SilentlyContinue) {
        foreach ($x in @(Invoke-DriverModule 6>$null)) { if ($x) { $out.Add($x) } }
    }
    return $out.ToArray()
}

function Invoke-MonitorModule {
    param(
        [int]$IntervalSec = 300,      # donguler arasi bekleme
        [int]$Cycles = 0,             # 0 = sonsuz (Ctrl+C ile dur)
        [int]$VolumeSamples = 3, [double]$VolumeThresholdMB = 2,
        [int]$MiningSamples = 3, [double]$MiningCpuThreshold = 80,
        [double]$StagingMinMB = 20, [double]$StagingRecentHours = 24,
        [string]$LogPath
    )
    if ([string]::IsNullOrWhiteSpace($LogPath)) {
        $rep = Join-Path (Split-Path $PSScriptRoot -Parent) 'reports'
        if (-not (Test-Path $rep)) { New-Item -ItemType Directory -Path $rep -Force | Out-Null }
        $LogPath = Join-Path $rep 'monitor.log'
    }

    $seen = @{}
    $cycle = 0
    $totalAlarms = 0
    $cyclesTxt = if ($Cycles -le 0) { 'sonsuz' } else { "$Cycles" }

    Write-Host ""
    Write-Host ("[Monitor] Baslatildi. Aralik: {0}s   Dongu: {1}" -f $IntervalSec, $cyclesTxt) -ForegroundColor Cyan
    Write-Host ("[Monitor] Log: {0}" -f $LogPath) -ForegroundColor DarkCyan
    Write-Host "[Monitor] Durdurmak icin Ctrl+C." -ForegroundColor DarkCyan
    Add-MonitorLog -Path $LogPath -Line ("=== Monitor basladi: {0}  (aralik {1}s, dongu {2}) ===" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $IntervalSec, $cyclesTxt)

    try {
        while ($true) {
            $cycle++
            $first = ($cycle -eq 1)
            $ts = Get-Date -Format 'HH:mm:ss'

            $findings = @(Get-MonitorCycleFindings -FirstCycle:$first `
                -VolumeSamples $VolumeSamples -VolumeThresholdMB $VolumeThresholdMB `
                -MiningSamples $MiningSamples -MiningCpuThreshold $MiningCpuThreshold `
                -StagingMinMB $StagingMinMB -StagingRecentHours $StagingRecentHours)

            # Guvenli ilan edilenler (allowlist) alarm vermez ve riske girmez.
            if (Get-Command Split-FindingsByAllow -ErrorAction SilentlyContinue) {
                $__sp = Split-FindingsByAllow -Findings $findings -AllowedIds (Get-AllowedIdSet -Entries (Get-Allowlist))
                $findings = @($__sp.Active)
            }

            $riskTxt = ''
            if (Get-Command Get-RiskScores -ErrorAction SilentlyContinue) {
                $sc = Get-RiskScores -Findings $findings
                $riskTxt = ("   risk {0}/100 {1}" -f $sc.Overall, $sc.Band)
            }

            if ($first) {
                Update-SeenFindings -Findings $findings -Seen $seen
                Write-Host ("[{0}] Dongu {1} | baseline kuruldu | mevcut bulgu: {2}{3}" -f $ts, $cycle, @($findings).Count, $riskTxt) -ForegroundColor DarkCyan
                Add-MonitorLog -Path $LogPath -Line ("[{0}] baseline: {1} bulgu{2}" -f $ts, @($findings).Count, $riskTxt)
            }
            else {
                $new = @(Select-NewFindings -Findings $findings -Seen $seen)
                Update-SeenFindings -Findings $findings -Seen $seen
                $col = if ($new.Count -gt 0) { 'Yellow' } else { 'DarkGray' }
                Write-Host ("[{0}] Dongu {1} | bulgu: {2} | YENI: {3}{4}" -f $ts, $cycle, @($findings).Count, $new.Count, $riskTxt) -ForegroundColor $col
                if ($new.Count -gt 0) {
                    $totalAlarms += $new.Count
                    foreach ($nf in ($new | Sort-Object Weight -Descending)) {
                        Write-Host ("   [ALARM][{0,-8}] {1}" -f $nf.Severity, $nf.Title) -ForegroundColor Red
                        if ($nf.Detail) { Write-Host ("            -> {0}" -f $nf.Detail) -ForegroundColor DarkGray }
                        Add-MonitorLog -Path $LogPath -Line ("[{0}] ALARM [{1}] {2} :: {3} :: {4}" -f $ts, $nf.Severity, $nf.Title, $nf.Entity, $nf.Detail)
                    }
                    Write-Host ([char]7) -NoNewline   # konsol zili (bagimlilik yok)
                }
            }

            if ($Cycles -gt 0 -and $cycle -ge $Cycles) { break }
            Start-Sleep -Seconds $IntervalSec
        }
    }
    finally {
        Write-Host ""
        Write-Host ("[Monitor] Durdu. Toplam dongu: {0}   Toplam alarm: {1}" -f $cycle, $totalAlarms) -ForegroundColor Cyan
        Add-MonitorLog -Path $LogPath -Line ("=== Monitor durdu: {0}  dongu {1}  alarm {2} ===" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $cycle, $totalAlarms)
    }
}
