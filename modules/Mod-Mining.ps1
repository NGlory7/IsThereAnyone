# ============================================================================
#  Mod-Mining.ps1  -  Davranissal kripto-mining tespiti  (MODUL 6)
#
#  AMAC: Miner yeniden adlandirilmis/bilinmeyen olsa bile DAVRANISINDAN yakalar
#  (Modul 5 imza tabanliydi; bu davranis tabanli - ikisi birbirini tamamlar).
#
#  Sinyaller:
#   1) Surekli yuksek CPU (miner duz cizgi yuk birakir)
#   2) GPU compute motoru kullanimi (best-effort; sayac yerellestirilmisse atlanir)
#   3) Kullanici bostayken tam gaz (oyun/render genelde kullanici aktifken olur)
#
#  CPU olcumu: perf-sayaci DEGIL (yerellestirme tuzagi) - Get-Process kumulatif
#  CPU saniyesini iki anda ornekleyip farki cekirdek sayisina bolerek % buluruz.
#
#  FP azaltma: imzali surecler (Defender vb.) dusuk; "bosta + yuksek" kombinasyonu
#  siddeti yukseltir, boylece aktif-kullanici is yukleri (oyun/derleme) ayrisir.
#
#  Parcalar:
#   Get-ProcessCpuRates  -> PID -> CPU%
#   Get-GpuComputePids   -> GPU compute yapan PID kumesi (best-effort)
#   Invoke-MiningAnalysis-> SAF analiz (test edilebilir)
#   Invoke-MiningModule  -> canli
# ============================================================================

# --- Surec basina CPU% (yerelden bagimsiz) --------------------------------
function Get-ProcessCpuRates {
    param([int]$DurationSec = 3)
    $cores = [Environment]::ProcessorCount
    if ($cores -lt 1) { $cores = 1 }

    $snap = {
        $h = @{}
        foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
            try { if ($null -ne $p.CPU) { $h[[int]$p.Id] = [double]$p.CPU } } catch { }
        }
        $h
    }
    $a = & $snap
    Start-Sleep -Seconds $DurationSec
    $b = & $snap

    $out = @{}
    foreach ($id in $b.Keys) {
        if ($a.ContainsKey($id)) {
            $d = $b[$id] - $a[$id]
            if ($d -lt 0) { $d = 0 }
            $out[$id] = [math]::Round(($d / ($DurationSec * $cores)) * 100, 1)
        }
    }
    return $out
}

# --- GPU compute yapan PID'ler (best-effort) ------------------------------
# NOT: 'GPU Engine' sayac adi YERELLESTIRILMISTIR; Turkce sistemde Ingilizce
# yol bulunamayip hata verebilir. O durumda Available=$false doner ve GPU
# katmani sessizce atlanir (CPU + idle sinyalleri yine calisir).
function Get-GpuComputePids {
    param([double]$MinUtil = 50)
    try {
        $samples = (Get-Counter '\GPU Engine(*engtype_Compute)\Utilization Percentage' -ErrorAction Stop).CounterSamples
    } catch {
        return [pscustomobject]@{ Available = $false; Pids = @() }
    }
    $pids = New-Object System.Collections.Generic.HashSet[int]
    foreach ($s in @($samples)) {
        if ([double]$s.CookedValue -ge $MinUtil -and $s.InstanceName -match 'pid_(\d+)') {
            [void]$pids.Add([int]$Matches[1])
        }
    }
    return [pscustomobject]@{ Available = $true; Pids = @($pids) }
}

# --- Analiz (SAF fonksiyon) -----------------------------------------------
# $CpuRates: PID -> CPU%   |  $IdleSec: sistem bosta saniye
# $Meta: PID -> @{Name;Trust;Path}  |  $GpuComputePids: int[]
function Invoke-MiningAnalysis {
    param(
        [hashtable]$CpuRates,
        [double]$IdleSec = 0,
        [hashtable]$Meta,
        [int[]]$GpuComputePids = @(),
        [double]$HighCpuPercent = 80,
        [double]$IdleThresholdSec = 300
    )
    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $CpuRates) { return $findings }

    $gpuSet = @{}
    foreach ($g in @($GpuComputePids)) { $gpuSet[[int]$g] = $true }
    $idleMining = ($IdleSec -ge $IdleThresholdSec)
    $sevNames = @('Info','Low','Medium','High','Critical')

    # Aday PID'ler: yuksek CPU VEYA GPU compute
    $cands = New-Object System.Collections.Generic.HashSet[int]
    foreach ($id in $CpuRates.Keys) { if ([double]$CpuRates[$id] -ge $HighCpuPercent) { [void]$cands.Add([int]$id) } }
    foreach ($g in $gpuSet.Keys) { [void]$cands.Add([int]$g) }

    foreach ($id in $cands) {
        $cpu = 0.0
        if ($CpuRates.ContainsKey($id)) { $cpu = [double]$CpuRates[$id] }
        $isGpu = $gpuSet.ContainsKey($id)

        $name = "PID $id"; $trust = 'Unknown'; $path = ''
        if ($Meta -and $Meta.ContainsKey($id)) { $name = $Meta[$id].Name; $trust = $Meta[$id].Trust; $path = $Meta[$id].Path }

        # Siddet seviyesi (1=Low..4=Critical)
        $level = 2   # aday zaten yuksek CPU/GPU oldugu icin taban Medium
        if ($trust -eq 'Untrusted') { $level++ }
        if ($idleMining) { $level++ }
        if ($level -gt 4) { $level = 4 }
        $sev = $sevNames[$level]

        $sig = @()
        if ($cpu -ge $HighCpuPercent) { $sig += "CPU ~%$cpu" }
        if ($isGpu) { $sig += "GPU compute yuksek" }
        if ($idleMining) { $sig += "kullanici bosta ($([math]::Round($IdleSec/60,1)) dk)" }

        $findings.Add((New-Finding -Module 'Mining' -Severity $sev `
            -Title "Olasi madencilik davranisi: $name" `
            -Detail "$($sig -join '; '). Guven: $trust. Davranissal; Modul 5 imzasiyla birlikte degerlendirin." `
            -Entity "PID $id $name" `
            -Evidence @{ PID=$id; CpuPercent=$cpu; Gpu=$isGpu; IdleSec=[math]::Round($IdleSec); Trust=$trust; Path=$path } `
            -Mitre @('T1496')))
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-MiningModule {
    [CmdletBinding()]
    param(
        [int]$Samples = 3,
        [double]$HighCpuPercent = 80,
        [double]$IdleThresholdSec = 300
    )

    $cpu  = Get-ProcessCpuRates -DurationSec $Samples
    $idle = Get-IdleSeconds
    $gpu  = Get-GpuComputePids

    # Aday PID'ler icin meta (ad/guven/yol)
    $procMap = @{}
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) { $procMap[[int]$p.ProcessId] = $p }

    $meta = @{}
    $candIds = New-Object System.Collections.Generic.HashSet[int]
    foreach ($id in $cpu.Keys) { if ([double]$cpu[$id] -ge $HighCpuPercent) { [void]$candIds.Add([int]$id) } }
    foreach ($g in @($gpu.Pids)) { [void]$candIds.Add([int]$g) }
    foreach ($id in $candIds) {
        $nm = "PID $id"; $pth = ''
        if ($procMap.ContainsKey($id)) { $nm = [string]$procMap[$id].Name; $pth = [string]$procMap[$id].ExecutablePath }
        $sig = Get-SignatureInfo -Path $pth
        $meta[$id] = @{ Name=$nm; Trust=(Get-TrustLevel $sig); Path=$pth }
    }

    $findings = Invoke-MiningAnalysis -CpuRates $cpu -IdleSec $idle -Meta $meta `
        -GpuComputePids @($gpu.Pids) -HighCpuPercent $HighCpuPercent -IdleThresholdSec $IdleThresholdSec

    if (-not $gpu.Available) {
        Write-Host "    (not: GPU compute sayaci okunamadi - yerellestirme/donanim; CPU+idle ile devam)" -ForegroundColor DarkYellow
    }
    return $findings
}
