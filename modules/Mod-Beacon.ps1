# ============================================================================
#  Mod-Beacon.ps1  -  Duzenli geri-arama (beaconing) tespiti  (MODUL 3)
#
#  AMAC: C2/exfil'in en guclu imzasi, ayni hedefe DUZENLI araliklarla tekrar
#  eden baglantilardir. Baglantilari zaman icinde ornekleyip periyodiklik ararız.
#
#  TEMEL AYRIM:
#   * Kalici tek oturum (video akisi vb.) her ornekte gorunur ama AYNI yerel
#     portu kullanir -> 1 baglanti ornegi -> beacon DEGIL.
#   * Beacon her seferinde YENI baglanti acar -> degisen yerel port -> cok
#     sayida baglanti ornegi. Biz "ayni hedefe kac FARKLI baglanti" sayariz.
#
#  Parcalar:
#   Test-Periodicity     -> SAF analizor: zaman serisi -> beacon mu? (test edilebilir)
#   Invoke-BeaconAnalysis-> toplanan olaylardan bulgu uretir (test edilebilir)
#   Invoke-BeaconModule  -> canli ornekleme + analiz (zaman alir)
# ============================================================================

# --- Periyodiklik analizoru (SAF fonksiyon) -------------------------------
# Mantik: Olay zamanlari arasindaki farklarin (delta) ortalamasi beacon
# araligini verir; farklarin DEGISIM KATSAYISI (CV = std/ortalama) kucukse
# aralik duzenli demektir. Gercek zararli "jitter" ekler, bu yuzden CV'ye
# biraz tolerans taniriz (varsayilan 0.35).
function Test-Periodicity {
    param(
        [double[]]$EpochTimes,          # saniye cinsinden olay zamanlari
        [int]$MinEvents    = 4,
        [double]$MinInterval = 10,
        [double]$MaxInterval = 3600,
        [double]$MaxCV     = 0.35
    )
    $result = [pscustomobject]@{ IsBeacon=$false; Interval=0.0; CV=0.0; Count=0; Reason='' }

    $times = @($EpochTimes | Sort-Object)
    $result.Count = $times.Count
    if ($times.Count -lt $MinEvents) {
        $result.Reason = "yetersiz olay sayisi ($($times.Count) < $MinEvents)"
        return $result
    }

    $deltas = @()
    for ($i = 1; $i -lt $times.Count; $i++) { $deltas += ($times[$i] - $times[$i-1]) }

    $mean = ($deltas | Measure-Object -Average).Average
    if ($mean -le 0) { $result.Reason = 'gecersiz aralik'; return $result }

    $var = 0.0
    foreach ($d in $deltas) { $var += [math]::Pow($d - $mean, 2) }
    $var = $var / $deltas.Count
    $cv = [math]::Sqrt($var) / $mean

    $result.Interval = [math]::Round($mean, 1)
    $result.CV       = [math]::Round($cv, 3)

    if ($mean -ge $MinInterval -and $mean -le $MaxInterval -and $cv -le $MaxCV) {
        $result.IsBeacon = $true
        $result.Reason = "duzenli (~$([math]::Round($mean))s aralik, jitter CV=$([math]::Round($cv,2)))"
    } else {
        $result.Reason = "duzensiz/aralik disi (ort=$([math]::Round($mean))s, CV=$([math]::Round($cv,2)))"
    }
    return $result
}

# --- Toplanan olaylardan bulgu uretimi ------------------------------------
# $Events:  key -> @{ Ports=@{localPort=ilkGorulmeEpoch}; Proc; Pid; Remote; Trust; Path }
function Invoke-BeaconAnalysis {
    param([hashtable]$Events)

    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Events) { return $findings }

    foreach ($key in $Events.Keys) {
        $e = $Events[$key]
        # Her FARKLI yerel port = ayri bir baglanti ornegi; ilk gorulme zamanlari:
        $firstSeen = @($e.Ports.Values | Sort-Object)
        $p = Test-Periodicity -EpochTimes $firstSeen
        if (-not $p.IsBeacon) { continue }

        # Guvene gore siddet: guvensiz surecin beacon'u = yuksek alarm;
        # imzali uygulamanin duzenli baglantisi genelde telemetri -> dusuk.
        $sev = switch ($e.Trust) {
            'Untrusted' { 'High' }
            'Unknown'   { 'Medium' }
            default     { 'Low' }
        }

        $findings.Add((New-Finding -Module 'Beacon' -Severity $sev `
            -Title "Duzenli geri-arama (beacon): $($e.Proc) -> $($e.Remote)" `
            -Detail "~$($p.Interval)s araliklarla $($p.Count) yeni baglanti (jitter CV=$($p.CV)). Guven: $($e.Trust). C2/exfil olabilir." `
            -Entity "PID $($e.Pid) $($e.Proc)" `
            -Evidence @{ PID=$e.Pid; Remote=$e.Remote; IntervalSec=$p.Interval; CV=$p.CV; Count=$p.Count; Trust=$e.Trust; Path=$e.Path } `
            -Mitre @('T1071','T1041','T1571')))
    }
    return $findings
}

# --- Canli ornekleme + analiz ---------------------------------------------
function Invoke-BeaconModule {
    [CmdletBinding()]
    param(
        [int]$Samples     = 20,
        [int]$IntervalSec = 15,
        [switch]$Quiet
    )

    $events = @{}
    # TIME_WAIT dahil: kisa beacon'larin kalintisini da yakalamak icin.
    $states = @('Established','TimeWait','CloseWait','FinWait1','FinWait2','SynSent')

    for ($s = 0; $s -lt $Samples; $s++) {
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
        foreach ($c in @(Get-ConnectionInventory)) {
            if ($c.RemoteClass -ne 'Public') { continue }
            if ($states -notcontains $c.State) { continue }

            $key = '{0}|{1}|{2}:{3}' -f $c.OwningPid, $c.ProcName, $c.RemoteAddress, $c.RemotePort
            if (-not $events.ContainsKey($key)) {
                $events[$key] = @{
                    Ports=@{}; Proc=$c.ProcName; Pid=$c.OwningPid
                    Remote="$($c.RemoteAddress):$($c.RemotePort)"; Trust=$c.TrustLevel; Path=$c.ProcPath
                }
            }
            if (-not $events[$key].Ports.ContainsKey($c.LocalPort)) {
                $events[$key].Ports[$c.LocalPort] = $now
            }
        }
        if (-not $Quiet) { Write-Host ("    ornek {0}/{1} alindi" -f ($s+1), $Samples) -ForegroundColor DarkGray }
        if ($s -lt ($Samples - 1)) { Start-Sleep -Seconds $IntervalSec }
    }

    return (Invoke-BeaconAnalysis -Events $events)
}
