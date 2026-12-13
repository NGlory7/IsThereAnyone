# ============================================================================
#  Mod-Volume.ps1  -  Veri akisi/hacim anomalisi  (MODUL 4)
#
#  AMAC: "Internete bagli bir surec olaganustu cok veri tasiyor mu?" -
#  exfil'in hacim imzasi. Senin A hedefinin (disari aktif veri aktarimi)
#  nicel olcusu.
#
#  DURUST SINIR (onemli):
#   Windows'ta ek kurulum olmadan surec basina SADECE AG bayti ve YON
#   (giden/gelen) guvenilir alinamaz. '\Process(*)\IO Data Bytes/sec' sayaci
#   disk + ag + pipe'i BIRLIKTE sayar ve yonu ayirmaz. Bu yuzden:
#     * Yanlis pozitifi dusurmek icin SADECE "internete bagli (Modul 2) +
#       yuksek surekli I/O" kombinasyonunu isaretleriz.
#     * Her bulguda "YON AYRIMI YOK; disk I/O dahil olabilir" diye acikca belirtiriz.
#   Gercek yon-farkindali (giden >> gelen) olcum ETW ag saglayicisiyla yapilir;
#   o katman ETW modulu (Modul 9) yaninda, admin ile eklenecek.
#
#  Parcalar:
#   Get-ProcessIoRates   -> surec (PID) basina ortalama I/O bayt/sn
#   Invoke-VolumeAnalysis-> bagli surec + hiz -> bulgu (SAF, test edilebilir)
#   Invoke-VolumeModule  -> canli: baglantilar + ornekleme + analiz
# ============================================================================

# --- Surec basina I/O hizi (bayt/sn) --------------------------------------
# NEDEN WMI, neden perf-counter DEGIL: Performans sayaci adlari YERELLESTIRILIR
# (Turkce Windows'ta '\Islem(*)\...'); Ingilizce '\Process(*)\...' yolu bulunmaz
# ve sessizce bos doner. Win32_Process alanlari (ReadTransferCount vb.)
# yerelden bagimsizdir, admin istemez, daha genis kapsar.
# Mantik: kumulatif I/O baytini iki anda olcup farki sureye bolunce HIZ cikar.
function Get-ProcessIoRates {
    param([int]$DurationSec = 3)

    $snap = {
        $h = @{}
        foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
            $procId = [int]$p.ProcessId
            if ($procId -le 0) { continue }
            $bytes = [double]$p.ReadTransferCount + [double]$p.WriteTransferCount + [double]$p.OtherTransferCount
            $h[$procId] = $bytes
        }
        $h
    }

    $a = & $snap
    Start-Sleep -Seconds $DurationSec
    $b = & $snap

    $out = @{}
    foreach ($procId in $b.Keys) {
        if ($a.ContainsKey($procId)) {
            $delta = $b[$procId] - $a[$procId]
            if ($delta -lt 0) { $delta = 0 }     # surec yeniden baslamis olabilir
            $out[$procId] = $delta / $DurationSec
        }
    }
    return $out
}

# --- Analiz (SAF fonksiyon) -----------------------------------------------
# $Connected: PID -> @{ ProcName; Trust; Remote; Path }  (internete bagli surecler)
# $IoRates:   PID -> bayt/sn
function Invoke-VolumeAnalysis {
    param(
        [hashtable]$Connected,
        [hashtable]$IoRates,
        [double]$ThresholdBytesSec = 2MB
    )
    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Connected -or $null -eq $IoRates) { return $findings }

    foreach ($procId in $Connected.Keys) {
        if (-not $IoRates.ContainsKey($procId)) { continue }
        $rate = [double]$IoRates[$procId]
        if ($rate -lt $ThresholdBytesSec) { continue }

        $info = $Connected[$procId]
        $sev = switch ($info.Trust) {
            'Untrusted' { 'High' }
            'Unknown'   { 'Medium' }
            default     { 'Low' }
        }
        $mb = [math]::Round($rate / 1MB, 2)
        $findings.Add((New-Finding -Module 'Volume' -Severity $sev `
            -Title "Yuksek veri akisi: $($info.ProcName)" `
            -Detail "Internete bagli surec ~$mb MB/sn I/O. YON AYRIMI YOK (disk I/O dahil olabilir). Hedef: $($info.Remote). Guven: $($info.Trust)." `
            -Entity "PID $procId $($info.ProcName)" `
            -Evidence @{ PID=$procId; RateBytesSec=[math]::Round($rate); Remote=$info.Remote; Trust=$info.Trust; Path=$info.Path } `
            -Mitre @('T1030','T1041')))
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-VolumeModule {
    [CmdletBinding()]
    param(
        [int]$Samples = 3,
        [double]$ThresholdBytesSec = 2MB
    )

    $connected = @{}
    foreach ($c in @(Get-ConnectionInventory)) {
        if ($c.State -eq 'Established' -and $c.RemoteClass -eq 'Public') {
            if (-not $connected.ContainsKey($c.OwningPid)) {
                $connected[$c.OwningPid] = @{
                    ProcName=$c.ProcName; Trust=$c.TrustLevel
                    Remote="$($c.RemoteAddress):$($c.RemotePort)"; Path=$c.ProcPath
                }
            }
        }
    }

    $rates = Get-ProcessIoRates -DurationSec $Samples
    return (Invoke-VolumeAnalysis -Connected $connected -IoRates $rates -ThresholdBytesSec $ThresholdBytesSec)
}
