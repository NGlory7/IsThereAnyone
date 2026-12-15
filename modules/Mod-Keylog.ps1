# ============================================================================
#  Mod-Keylog.ps1  -  Olasi keylogger / kod enjeksiyonu  (MODUL 12)
#
#  DURUST SINIR (onemli): Sisteme kurulmus GERCEK global klavye/fare hook'larini
#  (SetWindowsHookEx) saf PowerShell ile sayamayiz; bu, cekirdek/surucu seviyesi
#  erisim ister. Bu modul bunun yerine native olarak GERCEKTEN gorebildigimiz
#  YUKLENEBILIR gostergeleri yuzeye cikarir:
#    * Bir surece KULLANICI-YAZILABILIR yoldan (AppData/Temp/Downloads...) DLL
#      yuklenmesi  -> klasik enjeksiyon / keylogger yerlestirme gostergesi.
#    * O modulun IMZASIZ olmasi -> suphe yukselir.
#    * Modul/surec adinin bilinen bir keylogger imzasiyla eslesmesi.
#  Erisim reddedilen surecler (yetki yok) "incelenemedi" sayilir, SUCLANMAZ.
#  Tam kapsam icin yonetici olarak calistir.
#
#  Invoke-KeylogAnalysis  -> SAF analiz (sentetik envanterle test edilir).
#  Get-LoadedModuleInventory / Invoke-KeylogModule -> canli toplama.
# ============================================================================

function Get-LoadedModuleInventory {
    # Her surecin yuklu modullerini (DLL) gezer; sadece ILGI CEKENLERI dondurur
    # (kullanici-yazilabilir yoldan yuklu YA DA bilinen keylogger adi). Boylece
    # yuzlerce mesru imzali sistem DLL'i gurultu yapmaz.
    [CmdletBinding()]
    param([string[]]$KeyloggerNames = @())

    $out = New-Object System.Collections.Generic.List[object]
    $procs = @(Get-Process -ErrorAction SilentlyContinue)
    foreach ($p in $procs) {
        $pname = ''
        try { $pname = [string]$p.ProcessName } catch { continue }
        $mods = $null
        try { $mods = $p.Modules } catch { $mods = $null }   # erisim reddi -> incelenemedi
        if ($null -eq $mods) { continue }
        foreach ($m in $mods) {
            $mpath = ''
            try { $mpath = [string]$m.FileName } catch { $mpath = '' }
            if ([string]::IsNullOrWhiteSpace($mpath)) { continue }

            $mnameLower = ''
            try { $mnameLower = ([string]$m.ModuleName).ToLowerInvariant() } catch { $mnameLower = '' }

            $isKeylogName = $false
            foreach ($kn in @($KeyloggerNames)) {
                if ([string]::IsNullOrWhiteSpace($kn)) { continue }
                if (($mnameLower -like "*$($kn.ToLowerInvariant())*") -or ($pname.ToLowerInvariant() -like "*$($kn.ToLowerInvariant())*")) { $isKeylogName = $true; break }
            }

            $uw = Test-UserWritablePath -Path $mpath
            if (-not $uw -and -not $isKeylogName) { continue }   # ilgi cekmiyorsa atla

            $sig = Get-SignatureInfo -Path $mpath
            $out.Add([pscustomobject]@{
                Pid             = [int]$p.Id
                ProcName        = $pname
                ModulePath      = $mpath
                ModuleName      = $mnameLower
                UserWritable    = $uw
                TrustLevel      = (Get-TrustLevel $sig)
                SigStatus       = $sig.Status
                IsKeyloggerName = $isKeylogName
            })
        }
    }
    return $out
}

# --- Analiz (SAF) ---------------------------------------------------------
# $Inventory: @{ Pid; ProcName; ModulePath; ModuleName; UserWritable; TrustLevel; SigStatus; IsKeyloggerName }
function Invoke-KeylogAnalysis {
    [CmdletBinding()]
    param(
        [object[]]$Inventory,
        [int]$HookPrevalenceThreshold = 3   # ayni imzasiz modul kac surece yuklu olursa "global hook"
    )

    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Inventory) { return $findings }
    $seen = New-Object System.Collections.Generic.HashSet[string]

    # --- 1) GLOBAL HOOK YAYGINLIGI --------------------------------------------
    # SetWindowsHookEx ile kurulan global klavye hook'u, Windows tarafindan TUM
    # GUI sureclerine enjekte edilir. Bu yuzden AYNI imzasiz & kullanici-yazilabilir
    # modulun cok sayida FARKLI surece yuklu olmasi, tek bir surecteki enjeksiyondan
    # cok daha guclu bir keylogger/hook gostergesidir. Imzali yayginlik (Defender'in
    # AMSI DLL'i gibi) toplayici tarafindan degil, burada TrustLevel ile elenir.
    $byModule = @{}   # modulePath -> farkli PID kumesi (sadece imzasiz + yazilabilir)
    foreach ($m in $Inventory) {
        if ($m.UserWritable -and $m.TrustLevel -eq 'Untrusted') {
            if (-not $byModule.ContainsKey($m.ModulePath)) { $byModule[$m.ModulePath] = New-Object System.Collections.Generic.HashSet[int] }
            [void]$byModule[$m.ModulePath].Add([int]$m.Pid)
        }
    }
    $hookModules = New-Object System.Collections.Generic.HashSet[string]
    foreach ($mp in $byModule.Keys) {
        $count = $byModule[$mp].Count
        if ($count -ge $HookPrevalenceThreshold) {
            [void]$hookModules.Add($mp)
            $pidList = (($byModule[$mp] | Sort-Object | Select-Object -First 8) -join ', ')
            $findings.Add((New-Finding -Module 'Keylog' -Severity 'High' `
                -Title "Olasi global hook (klavye): $(Split-Path $mp -Leaf)" `
                -Detail "Ayni IMZASIZ modul $count farkli surece yuklu: $mp. SetWindowsHookEx ile kurulan global klavye hook'u tum GUI sureclerine enjekte olur - bu kalip guclu keylogger gostergesidir. PID'ler: $pidList" `
                -Entity "MODULE $mp" `
                -Evidence @{ Module=$mp; ProcessCount=$count; Pids=$pidList } `
                -Mitre @('T1056.001','T1055')))
        }
    }

    # --- 2) Kalan tekil satirlar ----------------------------------------------
    foreach ($m in $Inventory) {
        $key = '{0}|{1}' -f $m.Pid, $m.ModulePath
        if (-not $seen.Add($key)) { continue }

        if ($m.IsKeyloggerName) {
            $findings.Add((New-Finding -Module 'Keylog' -Severity 'High' `
                -Title "Bilinen keylogger imzasi: $($m.ProcName)" `
                -Detail "Surec/modul adi bilinen keylogger imzasiyla eslesiyor. Modul: $($m.ModulePath) (imza: $($m.SigStatus))." `
                -Entity "PID $($m.Pid) $($m.ProcName)" `
                -Evidence @{ PID=$m.Pid; Module=$m.ModulePath; SigStatus=$m.SigStatus } `
                -Mitre @('T1056.001')))
        }
        elseif ($m.UserWritable -and $m.TrustLevel -eq 'Untrusted' -and -not $hookModules.Contains($m.ModulePath)) {
            # Yalnizca IMZASIZ + kullanici-yazilabilir modul = gercek enjeksiyon sinyali.
            # Imzali DLL'lerin AppData/ProgramData'dan yuklenmesi modern uygulamalarda
            # (Edge, Defender platformu, Spotify, Opera...) NORMALDIR; onlar suclanmaz.
            # Global-hook olarak raporlanan moduller burada tekrar edilmez.
            $findings.Add((New-Finding -Module 'Keylog' -Severity 'High' `
                -Title "Olasi DLL enjeksiyonu (imzasiz): $($m.ProcName)" `
                -Detail "Kullanici-yazilabilir yoldan IMZASIZ modul yuklu: $($m.ModulePath) (imza: $($m.SigStatus)). Kod enjeksiyonu / keylogger gostergesi." `
                -Entity "PID $($m.Pid) $($m.ProcName)" `
                -Evidence @{ PID=$m.Pid; Module=$m.ModulePath; SigStatus=$m.SigStatus } `
                -Mitre @('T1055','T1056.001')))
        }
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-KeylogModule {
    [CmdletBinding()]
    param()
    $names = @()
    try {
        if (Get-Command Get-SignatureDb -ErrorAction SilentlyContinue) {
            $db = Get-SignatureDb
            if ($db -and ($db.PSObject.Properties.Name -contains 'keyloggerNames')) { $names = @($db.keyloggerNames) }
        }
    } catch {}
    $inv = @(Get-LoadedModuleInventory -KeyloggerNames $names)
    return (Invoke-KeylogAnalysis -Inventory $inv)
}
