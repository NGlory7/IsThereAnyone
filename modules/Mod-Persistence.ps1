# ============================================================================
#  Mod-Persistence.ps1  -  Kalicilik + yeni dinleyici + baseline farki (MODUL 7)
#
#  AMAC: Zararlinin yeniden baslatmada hayatta kalmak icin yerlestigi yerleri
#  tarar ve TEMIZ bir baseline'a gore "sonradan ne eklendi" sorusunu yanitlar.
#
#  Kaynaklar: Registry Run/RunOnce (HKLM+HKCU+WOW64), Baslangic klasorleri,
#  Zamanlanmis gorevler, Servisler, dinleyen portlar.
#
#  Gurultu kontrolu: Gorev/servislerde yalnizca SUPHELI olanlari (imzasiz veya
#  kullanici-yazilabilir hedef) envantere alir; imzali sistem bilesenlerini atlar.
#  Run/Startup/Listener tam alinir (kucuk kume, farki degerli).
#
#  Severity: imzasiz autostart -> High; yeni+imzasiz -> High; yeni+imzali -> Low;
#  mevcut+imzali -> sessiz. Baseline yoksa bile imzasiz kaliciligi yakalar.
# ============================================================================

$script:BaselinePath = Join-Path $PSScriptRoot '..\data\baseline.json'

# Komuttan exe yolunu cikar (tirnakli / tirnaksiz / env-degiskenli).
function Get-ExeFromCommand {
    param([string]$Cmd)
    if ([string]::IsNullOrWhiteSpace($Cmd)) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd).Trim()
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(\S+\.exe)') { return $Matches[1] }
    $sp = $c.IndexOf(' ')
    if ($sp -gt 0) { return $c.Substring(0, $sp) }
    return $c
}

function New-PEntry {
    param([string]$Type, [string]$Name, [string]$Target)
    $trust = 'Unknown'
    if (-not [string]::IsNullOrWhiteSpace($Target)) {
        $trust = Get-TrustLevel (Get-SignatureInfo -Path $Target)
    }
    [pscustomobject]@{
        Type   = $Type
        Name   = $Name
        Target = $Target
        Trust  = $trust
        Key    = '{0}|{1}|{2}' -f $Type, $Name, $Target.ToLowerInvariant()
    }
}

# --- Canli anlik goruntu ---------------------------------------------------
function Get-PersistenceSnapshot {
    [CmdletBinding()]
    param()
    $list = New-Object System.Collections.Generic.List[object]

    # 1) Registry Run/RunOnce
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    foreach ($rk in $runKeys) {
        try {
            if (-not (Test-Path $rk)) { continue }
            $props = Get-ItemProperty -Path $rk -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                $exe = Get-ExeFromCommand -Cmd ([string]$p.Value)
                $list.Add((New-PEntry -Type 'Run' -Name "$rk\$($p.Name)" -Target $exe))
            }
        } catch { }
    }

    # 2) Baslangic klasorleri
    foreach ($sf in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
        try {
            if ([string]::IsNullOrWhiteSpace($sf) -or -not (Test-Path $sf)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $sf -File -ErrorAction SilentlyContinue)) {
                $target = $f.FullName
                if ($f.Extension -eq '.lnk') {
                    try {
                        $sh = New-Object -ComObject WScript.Shell
                        $lnk = $sh.CreateShortcut($f.FullName)
                        if ($lnk.TargetPath) { $target = $lnk.TargetPath }
                    } catch { }
                }
                $list.Add((New-PEntry -Type 'Startup' -Name $f.Name -Target $target))
            }
        } catch { }
    }

    # 3) Zamanlanmis gorevler (yalnizca supheli hedefliler)
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            foreach ($a in @($t.Actions)) {
                $exeProp = $a.PSObject.Properties['Execute']
                if (-not $exeProp -or [string]::IsNullOrWhiteSpace([string]$a.Execute)) { continue }
                $exe = Get-ExeFromCommand -Cmd ([string]$a.Execute)
                if ([string]::IsNullOrWhiteSpace($exe)) { continue }
                $isUW = Test-UserWritablePath -Path $exe
                $trust = Get-TrustLevel (Get-SignatureInfo -Path $exe)
                if ($isUW -or $trust -eq 'Untrusted') {   # gurultu kesme
                    $list.Add((New-PEntry -Type 'Task' -Name "$($t.TaskPath)$($t.TaskName)" -Target $exe))
                }
            }
        }
    } catch { }

    # 4) Servisler (yalnizca supheli hedefliler)
    try {
        foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
            $exe = Get-ExeFromCommand -Cmd ([string]$s.PathName)
            if ([string]::IsNullOrWhiteSpace($exe)) { continue }
            $isUW = Test-UserWritablePath -Path $exe
            $trust = Get-TrustLevel (Get-SignatureInfo -Path $exe)
            if ($isUW -or $trust -eq 'Untrusted') {
                $list.Add((New-PEntry -Type 'Service' -Name ([string]$s.Name) -Target $exe))
            }
        }
    } catch { }

    # 5) Dinleyen portlar
    try {
        $procMap = @{}
        foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) { $procMap[[int]$pr.ProcessId] = $pr }
        foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)) {
            $opid = 0; if ($null -ne $c.OwningProcess) { $opid = [int]$c.OwningProcess }
            $path = ''; $pname = "PID $opid"
            if ($procMap.ContainsKey($opid)) { $path = [string]$procMap[$opid].ExecutablePath; $pname = [string]$procMap[$opid].Name }
            $e = New-PEntry -Type 'Listener' -Name "port $($c.LocalPort) ($pname)" -Target $path
            # dinleyiciyi portla anahtarla (yol degisebilir)
            $e.Key = 'Listener|{0}|{1}' -f $c.LocalPort, $pname.ToLowerInvariant()
            $list.Add($e)
        }
    } catch { }

    return $list
}

# --- Baseline kaydet / yukle ----------------------------------------------
function Save-Baseline {
    param([object[]]$Snapshot)
    $obj = [pscustomobject]@{ Time = (Get-Date).ToString('o'); Entries = @($Snapshot) }
    $dir = Split-Path $script:BaselinePath -Parent
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $obj | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:BaselinePath -Encoding UTF8
}

function Get-BaselineKeys {
    # Donus: anahtar->true hashtable, baseline yoksa $null
    if (-not (Test-Path $script:BaselinePath)) { return $null }
    try {
        $raw = Get-Content -LiteralPath $script:BaselinePath -Raw -ErrorAction Stop | ConvertFrom-Json
        $h = @{}
        foreach ($e in @($raw.Entries)) { if ($e.Key) { $h[[string]$e.Key] = $true } }
        return $h
    } catch { return $null }
}

# --- Analiz (SAF fonksiyon) -----------------------------------------------
function Invoke-PersistenceAnalysis {
    param(
        [object[]]$Snapshot,
        [hashtable]$BaselineKeys   # $null ise fark yapilmaz
    )
    $findings = New-Object System.Collections.Generic.List[object]
    $sevNames = @('Info','Low','Medium','High','Critical')

    foreach ($e in @($Snapshot)) {
        $isNew = $false
        if ($null -ne $BaselineKeys) { $isNew = (-not $BaselineKeys.ContainsKey([string]$e.Key)) }

        $level = 0
        if ($isNew) { $level = 1 }                                   # degisim = kayda deger (Low)
        if ($e.Trust -eq 'Untrusted') {
            if ($e.Type -eq 'Listener') { if ($level -lt 2) { $level = 2 } }
            else { if ($level -lt 3) { $level = 3 } }
        }
        if ($isNew -and $e.Trust -eq 'Untrusted') { $level = 3 }

        if ($level -lt 1) { continue }   # mevcut+guvenli -> sessiz

        $tag = if ($isNew) { 'YENI (baseline sonrasi)' } else { 'mevcut' }
        $findings.Add((New-Finding -Module 'Persistence' -Severity $sevNames[$level] `
            -Title "Kalicilik [$($e.Type)]: $($e.Name)" `
            -Detail "$tag. Hedef: $($e.Target). Guven: $($e.Trust)." `
            -Entity $e.Name `
            -Evidence @{ Type=$e.Type; Name=$e.Name; Target=$e.Target; Trust=$e.Trust; New=$isNew } `
            -Mitre @('T1547','T1053','T1543')))
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-PersistenceModule {
    [CmdletBinding()]
    param([switch]$SaveBaseline)

    $snap = @(Get-PersistenceSnapshot)
    if ($SaveBaseline) {
        Save-Baseline -Snapshot $snap
        Write-Host ("    Baseline kaydedildi: {0} kayit -> {1}" -f $snap.Count, $script:BaselinePath) -ForegroundColor Green
        return (New-Object System.Collections.Generic.List[object])
    }
    $baseKeys = Get-BaselineKeys
    if ($null -eq $baseKeys) {
        Write-Host "    (not: baseline yok; yalnizca imzasiz kalicilik isaretlenir. 'Temiz' bir anda -SaveBaseline ile referans al.)" -ForegroundColor DarkYellow
    }
    return (Invoke-PersistenceAnalysis -Snapshot $snap -BaselineKeys $baseKeys)
}
