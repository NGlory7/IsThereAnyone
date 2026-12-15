# ============================================================================
#  IsThereAnyone.ps1  -  Blue Team anomali dedektoru (orkestrator / giris noktasi)
#
#  Kullanim:
#     powershell -ExecutionPolicy Bypass -File .\IsThereAnyone.ps1 -Module Process
#
#  Modul mod mod eklenecek. Su an aktif: Process (Modul 1).
#  TASARIM: Her modul bagimsiz bir fonksiyon; ortak bulgu modeliyle sonuc
#  dondurur; orkestrator toplar, siralar, raporlar. Yeni modul = yeni dosya.
# ============================================================================
[CmdletBinding()]
param(
    [ValidateSet('Process','Network','Volume','Signature','Mining','Persistence','Staging','Dns','Beacon','Keylog','Lolbin','Driver','Monitor','Allow','Allowlist','All')]
    [string]$Module = 'All',
    [switch]$SaveBaseline,       # kalicilik: temiz referans al/guncelle
    [int]$MonitorInterval = 300, # monitor: donguler arasi saniye (varsayilan 5 dk)
    [int]$MonitorCycles   = 0,   # monitor: kac dongu (0 = sonsuz, Ctrl+C ile dur)
    [string]$AllowId,            # Allow modu: virgulle ayrilmis bulgu ID'leri (interaktif degilse)
    [string]$UnAllow,            # Allowlist modu: cikarilacak ID'ler (virgulle)
    [string]$Reason = '',        # Allow kaydina not: neden guvenli
    [double]$StagingMinMB = 20,  # staging: bu MB ustu arsiv aday
    [double]$StagingRecentHours = 24,  # staging: son bu kadar saatte olusanlar
    [int]$BeaconSamples  = 20,   # beacon: kac ornek
    [int]$BeaconInterval = 15,   # beacon: ornekler arasi saniye
    [int]$VolumeSamples  = 3,    # hacim: kac saniyelik ornek
    [double]$VolumeThresholdMB = 2,  # hacim: bu MB/sn ustu isaretlenir
    [int]$MiningSamples  = 3,    # mining: CPU ornekleme saniyesi
    [double]$MiningCpuThreshold = 80, # mining: bu CPU% ustu aday
    [switch]$Report,             # rapor: HTML+JSON dosyasi yaz
    [string]$OutDir              # rapor cikti klasoru (varsayilan: detector\reports)
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# --- Ortak altyapi ve moduller -------------------------------------------
# DAYANIKLI YUKLEME: Bir modul yuklenemezse (orn. AV bir moduldeki kodu genel
# bir 'hacktool' imzasina benzetip bloklarsa) tum arac cokmesin; digerleri calissin.
. (Join-Path $root 'modules\Core.ps1')   # cekirdek sart; yuklenemezse zaten biter

$script:ModuleLoad = @{}
foreach ($mf in @('Mod-Process','Mod-Network','Mod-Beacon','Mod-Volume','Mod-Signatures','Mod-Mining','Mod-Persistence','Mod-Staging','Mod-Dns','Mod-Keylog','Mod-Lolbin','Mod-Driver','Mod-Allowlist','Mod-Report','Mod-Monitor')) {
    try { . (Join-Path $root "modules\$mf.ps1"); $script:ModuleLoad[$mf] = $true }
    catch { $script:ModuleLoad[$mf] = $false; Write-Host ("[!] Modul yuklenemedi: $mf  ({0})" -f $_.Exception.Message) -ForegroundColor Red }
}
function Test-ModuleLoaded { param([string]$Name) return ($script:ModuleLoad.ContainsKey($Name) -and $script:ModuleLoad[$Name]) }

Write-Host ""
Write-Host "=== IsThereAnyone  Blue Team Dedektoru ===" -ForegroundColor Cyan
Write-Host "Modul: $Module   Zaman: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkCyan
Write-Host "Makine: $env:COMPUTERNAME   Kullanici: $env:USERNAME" -ForegroundColor DarkCyan

# --- Modul 11: Surekli izleme (kendi dongusu; tek-sefer rapor bolumunu atlar) ---
if ($Module -eq 'Monitor') {
    if (-not (Test-ModuleLoaded 'Mod-Monitor')) {
        Write-Host "[!] Monitor modulu (Mod-Monitor) yuklenemedi." -ForegroundColor Red
        return
    }
    Invoke-MonitorModule -IntervalSec $MonitorInterval -Cycles $MonitorCycles `
        -VolumeSamples $VolumeSamples -VolumeThresholdMB $VolumeThresholdMB `
        -MiningSamples $MiningSamples -MiningCpuThreshold $MiningCpuThreshold `
        -StagingMinMB $StagingMinMB -StagingRecentHours $StagingRecentHours
    return
}

# --- Allow: bulgulari ID ile GUVENLI ilan et -----------------------------
if ($Module -eq 'Allow') {
    if (-not (Test-ModuleLoaded 'Mod-Allowlist') -or -not (Test-ModuleLoaded 'Mod-Monitor')) {
        Write-Host "[!] Allow modu icin Mod-Allowlist ve Mod-Monitor gerekli." -ForegroundColor Red; return
    }
    Write-Host ""
    Write-Host "[*] Guvenli ilan icin anlik tarama yapiliyor..." -ForegroundColor Yellow
    $found = @(Get-MonitorCycleFindings)
    $al = @(Get-Allowlist)
    $allowedSet = Get-AllowedIdSet -Entries $al
    $sevColor = @{ 'Critical'='Red'; 'High'='Red'; 'Medium'='Yellow'; 'Low'='Gray'; 'Info'='DarkGray' }
    $byId = @{}
    Write-Host ""
    Write-Host ("=== BULGULAR (ID ile) - toplam {0} ===" -f $found.Count) -ForegroundColor Cyan
    foreach ($f in ($found | Sort-Object Weight -Descending)) {
        $fid = Get-FindingId $f
        $byId[$fid] = $f
        $tag = if ($allowedSet.Contains($fid)) { '  [ZATEN GUVENLI]' } else { '' }
        $col = if ($allowedSet.Contains($fid)) { 'Green' } else { $sevColor[$f.Severity] }
        Write-Host ("  {0}  [{1,-8}] {2}{3}" -f $fid, $f.Severity, $f.Title, $tag) -ForegroundColor $col
    }
    Write-Host ""
    $idsInput = $AllowId
    if ([string]::IsNullOrWhiteSpace($idsInput)) {
        $idsInput = Read-Host "Guvenli ilan edilecek ID(ler) (virgulle; bos=iptal)"
    }
    $chosen = @($idsInput -split '[,\s]+' | Where-Object { $_ })
    if ($chosen.Count -eq 0) { Write-Host "Degisiklik yok." -ForegroundColor DarkGray; return }
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($e in $al) { $entries.Add($e) }
    $added = 0
    foreach ($cid in $chosen) {
        if ($allowedSet.Contains($cid)) { Write-Host ("  zaten guvenli: {0}" -f $cid) -ForegroundColor DarkGray; continue }
        if (-not $byId.ContainsKey($cid)) { Write-Host ("  ID bulunamadi: {0}" -f $cid) -ForegroundColor DarkYellow; continue }
        $f = $byId[$cid]
        $entries.Add([pscustomobject]@{
            id     = $cid
            key    = ('{0}|{1}|{2}' -f $f.Module, $f.Title, $f.Entity)
            reason = $Reason
            time   = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        })
        [void]$allowedSet.Add($cid); $added++
        Write-Host ("  GUVENLI ilan edildi: {0}  {1}" -f $cid, $f.Title) -ForegroundColor Green
    }
    if ($added -gt 0) { Save-Allowlist -Entries $entries.ToArray() }
    Write-Host ("[+] {0} bulgu allowlist'e eklendi. Dosya: {1}" -f $added, (Get-AllowlistPath)) -ForegroundColor Green
    return
}

# --- Allowlist: mevcut girdileri listele / cikar -------------------------
if ($Module -eq 'Allowlist') {
    if (-not (Test-ModuleLoaded 'Mod-Allowlist')) { Write-Host "[!] Allowlist modulu yuklenemedi." -ForegroundColor Red; return }
    $al = @(Get-Allowlist)
    if (-not [string]::IsNullOrWhiteSpace($UnAllow)) {
        $rm = @($UnAllow -split '[,\s]+' | Where-Object { $_ })
        $kept = @($al | Where-Object { $rm -notcontains [string]$_.id })
        Save-Allowlist -Entries $kept
        Write-Host ("[+] {0} girdi cikarildi. Kalan: {1}" -f ($al.Count - $kept.Count), $kept.Count) -ForegroundColor Green
        return
    }
    Write-Host ("=== ALLOWLIST ({0} girdi) ===" -f $al.Count) -ForegroundColor Cyan
    foreach ($e in $al) {
        Write-Host ("  {0}  {1}" -f $e.id, $e.key) -ForegroundColor Green
        $r = ''; if ($e.PSObject.Properties.Name -contains 'reason') { $r = [string]$e.reason }
        $t = ''; if ($e.PSObject.Properties.Name -contains 'time')   { $t = [string]$e.time }
        if ($r -or $t) { Write-Host ("        neden: {0}  ({1})" -f $r, $t) -ForegroundColor DarkGray }
    }
    if ($al.Count -eq 0) { Write-Host "  (bos)" -ForegroundColor DarkGray }
    return
}

$all = New-Object System.Collections.Generic.List[object]

if ($Module -eq 'Process' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host "[*] Modul 1 - Surec guven analizi calisiyor..." -ForegroundColor Yellow
    # @(...) ile diziye sariyoruz: PowerShell fonksiyondan donen koleksiyonu
    # acar; 0 ogede $null, 1 ogede tek nesne olur ve .Count patlar. Dizi sart.
    $f = @(Invoke-ProcessModule)
    foreach ($x in $f) { $all.Add($x) }
    Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
}

if ($Module -eq 'Network' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host "[*] Modul 2 - Ag baglanti haritasi calisiyor..." -ForegroundColor Yellow
    $inv = @(Get-ConnectionInventory)

    # Baglanti haritasi: internete acik, kurulu baglantilar (gorunurluk)
    $public = @($inv | Where-Object { $_.State -eq 'Established' -and $_.RemoteClass -eq 'Public' } |
                 Sort-Object ProcName)
    Write-Host ("    Internete acik Established baglanti: {0}" -f $public.Count) -ForegroundColor DarkGray
    if ($public.Count -gt 0) {
        Write-Host "    --- Dis baglanti haritasi ---" -ForegroundColor DarkCyan
        foreach ($g in ($public | Group-Object ProcName)) {
            $untrustedN = @($g.Group | Where-Object { $_.TrustLevel -eq 'Untrusted' }).Count
            $unknownN   = @($g.Group | Where-Object { $_.TrustLevel -eq 'Unknown'   }).Count
            $trust = if ($untrustedN -gt 0) { 'DOGRULANMAMIS' }
                     elseif ($unknownN -eq $g.Count) { 'incelenemedi(yetki?)' }
                     else { 'imzali' }
            Write-Host ("      {0} (PID {1}) [{2}]" -f $g.Name, $g.Group[0].OwningPid, $trust) -ForegroundColor Gray
            foreach ($c in ($g.Group | Select-Object -First 6)) {
                Write-Host ("         -> {0}:{1}" -f $c.RemoteAddress, $c.RemotePort) -ForegroundColor DarkGray
            }
        }
    }

    $f = @(Invoke-NetworkModule -Inventory $inv)
    foreach ($x in $f) { $all.Add($x) }
    Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray

    # Tor / bilinen C2 portuna baglanti (signatures.json -> suspiciousPorts)
    if (Test-ModuleLoaded 'Mod-Signatures') {
        $portLabels = Get-SuspiciousPortLabels
        $fp = @(Invoke-SuspiciousPortAnalysis -Inventory $inv -PortLabels $portLabels)
        foreach ($x in $fp) { $all.Add($x) }
        if ($fp.Count -gt 0) { Write-Host ("    Supheli port/protokol bulgusu: {0}" -f $fp.Count) -ForegroundColor DarkGray }
    }

    $unknownInspect = @($public | Where-Object { $_.TrustLevel -eq 'Unknown' }).Count
    if ($unknownInspect -gt 0) {
        Write-Host ("    Not: {0} baglantinin sureci incelenemedi (yol okunamadi). Tam kapsam icin yonetici olarak calistir." -f $unknownInspect) -ForegroundColor DarkYellow
    }
}

if ($Module -eq 'Volume' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host ("[*] Modul 4 - Veri akisi/hacim ({0}sn ornek, esik {1} MB/sn)..." -f $VolumeSamples, $VolumeThresholdMB) -ForegroundColor Yellow
    $f = @(Invoke-VolumeModule -Samples $VolumeSamples -ThresholdBytesSec ($VolumeThresholdMB * 1MB))
    foreach ($x in $f) { $all.Add($x) }
    Write-Host ("    Taranan bulgu: {0}  (not: yon ayrimi yok; tam olcum ETW/admin ister)" -f $f.Count) -ForegroundColor DarkGray
}

if ($Module -eq 'Signature' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host "[*] Modul 5 - Bilinen-kotu imza eslestirme (miner/exfil/pool)..." -ForegroundColor Yellow
    $f = @(Invoke-SignatureModule)
    foreach ($x in $f) { $all.Add($x) }
    Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
}

if ($Module -eq 'Mining' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host ("[*] Modul 6 - Davranissal mining ({0}sn CPU ornek, esik %{1}, idle+GPU)..." -f $MiningSamples, $MiningCpuThreshold) -ForegroundColor Yellow
    $f = @(Invoke-MiningModule -Samples $MiningSamples -HighCpuPercent $MiningCpuThreshold)
    foreach ($x in $f) { $all.Add($x) }
    Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
}

if ($Module -eq 'Persistence' -or $Module -eq 'All') {
    Write-Host ""
    if (-not (Test-ModuleLoaded 'Mod-Persistence')) {
        Write-Host "[!] Modul 7 (Kalicilik) yuklenemedi - muhtemelen AV genel bir imzayla bloklamis." -ForegroundColor Red
        Write-Host "    Cozum icin README'deki 'Defender istisnasi' bolumune bak (yonetici gerekir)." -ForegroundColor DarkYellow
    }
    else {
        if ($SaveBaseline) { Write-Host "[*] Modul 7 - Kalicilik BASELINE aliniyor..." -ForegroundColor Yellow }
        else { Write-Host "[*] Modul 7 - Kalicilik + yeni dinleyici (baseline farki)..." -ForegroundColor Yellow }
        $f = @(Invoke-PersistenceModule -SaveBaseline:$SaveBaseline)
        foreach ($x in $f) { $all.Add($x) }
        Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
    }
}

if ($Module -eq 'Staging' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host ("[*] Modul 8 - Staging arsivi (son {0}s, >= {1} MB, Temp/AppData)..." -f $StagingRecentHours, $StagingMinMB) -ForegroundColor Yellow
    if (Test-ModuleLoaded 'Mod-Staging') {
        $f = @(Invoke-StagingModule -MinSizeMB $StagingMinMB -RecentHours $StagingRecentHours)
        foreach ($x in $f) { $all.Add($x) }
        Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
    } else {
        Write-Host "    (modul yuklenemedi)" -ForegroundColor Red
    }
}

if ($Module -eq 'Dns' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host "[*] Modul 9 - DNS tunneling (onbellek: fan-out + entropi)..." -ForegroundColor Yellow
    if (Test-ModuleLoaded 'Mod-Dns') {
        $f = @(Invoke-DnsModule)
        foreach ($x in $f) { $all.Add($x) }
        Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
    } else {
        Write-Host "    (modul yuklenemedi)" -ForegroundColor Red
    }
}

if ($Module -eq 'Keylog' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host "[*] Modul 12 - Olasi keylogger / kod enjeksiyonu (yuklu moduller)..." -ForegroundColor Yellow
    if (Test-ModuleLoaded 'Mod-Keylog') {
        $f = @(Invoke-KeylogModule)
        foreach ($x in $f) { $all.Add($x) }
        Write-Host ("    Taranan bulgu: {0}  (not: gercek global hook sayimi cekirdek/admin ister)" -f $f.Count) -ForegroundColor DarkGray
    } else {
        Write-Host "    (modul yuklenemedi)" -ForegroundColor Red
    }
}

if ($Module -eq 'Lolbin' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host "[*] Modul 13 - LOLBin / supheli komut satiri..." -ForegroundColor Yellow
    if (Test-ModuleLoaded 'Mod-Lolbin') {
        $f = @(Invoke-LolbinModule)
        foreach ($x in $f) { $all.Add($x) }
        Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
    } else {
        Write-Host "    (modul yuklenemedi)" -ForegroundColor Red
    }
}

if ($Module -eq 'Driver' -or $Module -eq 'All') {
    Write-Host ""
    Write-Host "[*] Modul 14 - Imzasiz / supheli kernel surucusu..." -ForegroundColor Yellow
    if (Test-ModuleLoaded 'Mod-Driver') {
        $f = @(Invoke-DriverModule)
        foreach ($x in $f) { $all.Add($x) }
        Write-Host ("    Taranan bulgu: {0}  (not: HVCI/DSE ile imzasiz surucu normalde yuklenemez; BYOVD kismi)" -f $f.Count) -ForegroundColor DarkGray
    } else {
        Write-Host "    (modul yuklenemedi)" -ForegroundColor Red
    }
}

if ($Module -eq 'Beacon') {
    Write-Host ""
    Write-Host ("[*] Modul 3 - Beaconing ({0} ornek x {1} sn = ~{2} dk pencere)..." -f `
        $BeaconSamples, $BeaconInterval, [math]::Round(($BeaconSamples*$BeaconInterval)/60.0,1)) -ForegroundColor Yellow
    $f = @(Invoke-BeaconModule -Samples $BeaconSamples -IntervalSec $BeaconInterval)
    foreach ($x in $f) { $all.Add($x) }
    Write-Host ("    Taranan bulgu: {0}" -f $f.Count) -ForegroundColor DarkGray
}
elseif ($Module -eq 'All') {
    Write-Host ""
    Write-Host "[i] Modul 3 (Beaconing) zaman-tabanli; ayri calistir:  -Module Beacon" -ForegroundColor DarkYellow
}

# --- Allowlist: aktif / GUVENLI ayrimi ------------------------------------
# Guvenli ilan edilen bulgular ayri bir yesil bolumde gosterilir; risk skoruna
# ve rapora SADECE aktif bulgular girer. Her bulgunun ID'si de basilir ki
# kullanici terminalden "-Module Allow -AllowId <id>" ile guvenli ilan edebilsin.
$hasAllow = Test-ModuleLoaded 'Mod-Allowlist'
$allArr = $all.ToArray()
$activeFindings  = $allArr
$allowedFindings = @()
if ($hasAllow) {
    $__split = Split-FindingsByAllow -Findings $allArr -AllowedIds (Get-AllowedIdSet -Entries (Get-Allowlist))
    $activeFindings  = @($__split.Active)
    $allowedFindings = @($__split.Allowed)
}

# --- Rapor ----------------------------------------------------------------
Write-Host ""
Write-Host ("=== BULGULAR  (aktif {0}, guvenli {1}) ===" -f $activeFindings.Count, $allowedFindings.Count) -ForegroundColor Cyan

$sevColor = @{ 'Critical'='Red'; 'High'='Red'; 'Medium'='Yellow'; 'Low'='Gray'; 'Info'='DarkGray' }
if ($activeFindings.Count -eq 0) {
    Write-Host "Aktif supheli bulgu yok. (Temiz gorunuyor ya da guvenli ilan edilmis.)" -ForegroundColor Green
}
else {
    foreach ($f in ($activeFindings | Sort-Object Weight -Descending)) {
        $idp = if ($hasAllow) { (Get-FindingId $f) + '  ' } else { '' }
        Write-Host ("[{0,-8}] {1}{2}" -f $f.Severity, $idp, $f.Title) -ForegroundColor $sevColor[$f.Severity]
        if ($f.Detail) { Write-Host ("           -> {0}" -f $f.Detail) -ForegroundColor DarkGray }
    }
}
if ($allowedFindings.Count -gt 0) {
    Write-Host ""
    Write-Host ("--- GUVENLI (allowlist, {0}) ---" -f $allowedFindings.Count) -ForegroundColor Green
    foreach ($f in ($allowedFindings | Sort-Object Weight -Descending)) {
        Write-Host ("[GUVENLI] {0}  {1}" -f (Get-FindingId $f), $f.Title) -ForegroundColor Green
    }
    Write-Host "  (guvenli ilan edildi; risk skoruna girmez. Cikar: -Module Allowlist -UnAllow <id>)" -ForegroundColor DarkGray
}
Write-Host ""

# --- Modul 10: Risk puanlama + rapor --------------------------------------
if (Test-ModuleLoaded 'Mod-Report') {
    $scores = Get-RiskScores -Findings $activeFindings
    $bandColor = @{ 'Kritik'='Red'; 'Yuksek'='Red'; 'Orta'='Yellow'; 'Dusuk'='Gray'; 'Temiz'='Green' }
    $bc = $bandColor[$scores.Band]; if (-not $bc) { $bc = 'Cyan' }
    Write-Host ("=== RISK: {0}/100  -  {1} ===" -f $scores.Overall, $scores.Band) -ForegroundColor $bc
    foreach ($e in (@($scores.Entities) | Select-Object -First 6)) {
        if ($e.Score -lt 1) { continue }
        Write-Host ("   {0,3}  [{1,-6}] {2}" -f $e.Score, $e.Band, $e.Entity) -ForegroundColor DarkGray
    }

    if ($Report) {
        if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $root 'reports' }
        $paths = Export-Report -Findings $activeFindings -Scores $scores -OutDir $OutDir
        Write-Host ""
        Write-Host ("[+] Rapor yazildi:") -ForegroundColor Green
        Write-Host ("    HTML: {0}" -f $paths.Html) -ForegroundColor DarkGray
        Write-Host ("    JSON: {0}" -f $paths.Json) -ForegroundColor DarkGray
    }
    Write-Host ""
}
