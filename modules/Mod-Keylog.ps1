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
        $pexe = ''
        try { $pexe = [string]$p.Path } catch { $pexe = '' }   # surecin kendi exe yolu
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
                ProcExe         = $pexe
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

    # --- Enjeksiyon/hook ADAYLARI -------------------------------------------
    # Bir modul ancak su durumda enjeksiyon/hook sinyalidir:
    #   IMZASIZ (Untrusted) + kullanici-yazilabilir + .dll + YABANCI
    # YABANCI = modul, onu yukleyen surecin KENDI exe klasorunun DISINDAN geliyor.
    # Bu "yabanci" sarti kritiktir: Electron/oyun gibi uygulamalar KENDI klasorlerindeki
    # (cogu imzasiz) dll'lerini kendi (cok sayida) surecine yukler; bu enjeksiyon
    # DEGILDIR ve onu "global hook" sanmak buyuk bir yanlis pozitiftir. Gercek enjeksiyon,
    # YABANCI bir konumdan (orn. Temp) hedef surece dusen dll'dir.
    $elig = New-Object System.Collections.Generic.List[object]
    foreach ($m in $Inventory) {
        if (-not ($m.UserWritable -and $m.TrustLevel -eq 'Untrusted')) { continue }
        $mp = [string]$m.ModulePath
        if (-not $mp.ToLowerInvariant().EndsWith('.dll')) { continue }   # hook bir DLL'dir
        $modDir = ''; try { $modDir = ([string](Split-Path $mp -Parent)).ToLowerInvariant() } catch { $modDir = '' }
        $procDir = ''
        $pe = [string]$m.ProcExe
        if (-not [string]::IsNullOrWhiteSpace($pe)) { try { $procDir = ([string](Split-Path $pe -Parent)).ToLowerInvariant() } catch { $procDir = '' } }
        if ($modDir -eq '' -or $procDir -eq '') { continue }   # belirleyemiyorsak SUCLAMAYIZ
        if ($modDir -eq $procDir) { continue }                 # kendi klasorundeki dll = enjeksiyon degil
        $elig.Add($m)
    }

    # 1) Global hook yayginligi: ayni YABANCI imzasiz dll >= esik farkli surecte.
    $byModule = @{}
    foreach ($m in $elig) {
        if (-not $byModule.ContainsKey($m.ModulePath)) { $byModule[$m.ModulePath] = New-Object System.Collections.Generic.HashSet[int] }
        [void]$byModule[$m.ModulePath].Add([int]$m.Pid)
    }
    $hookModules = New-Object System.Collections.Generic.HashSet[string]
    foreach ($mp in $byModule.Keys) {
        $count = $byModule[$mp].Count
        if ($count -ge $HookPrevalenceThreshold) {
            [void]$hookModules.Add($mp)
            $pidList = (($byModule[$mp] | Sort-Object | Select-Object -First 8) -join ', ')
            $findings.Add((New-Finding -Module 'Keylog' -Severity 'High' `
                -Title "Olasi global hook (klavye): $(Split-Path $mp -Leaf)" `
                -Detail "Ayni IMZASIZ & YABANCI modul $count farkli surece yuklu: $mp. SetWindowsHookEx ile kurulan global klavye hook'u tum GUI sureclerine enjekte olur - bu kalip guclu keylogger gostergesidir. PID'ler: $pidList" `
                -Entity "MODULE $mp" `
                -Evidence @{ Module=$mp; ProcessCount=$count; Pids=$pidList } `
                -Mitre @('T1056.001','T1055')))
        }
    }

    # 2) Bilinen keylogger adi (konumdan bagimsiz, her zaman).
    foreach ($m in $Inventory) {
        if (-not $m.IsKeyloggerName) { continue }
        $key = '{0}|{1}' -f $m.Pid, $m.ModulePath
        if (-not $seen.Add($key)) { continue }
        $findings.Add((New-Finding -Module 'Keylog' -Severity 'High' `
            -Title "Bilinen keylogger imzasi: $($m.ProcName)" `
            -Detail "Surec/modul adi bilinen keylogger imzasiyla eslesiyor. Modul: $($m.ModulePath) (imza: $($m.SigStatus))." `
            -Entity "PID $($m.Pid) $($m.ProcName)" `
            -Evidence @{ PID=$m.Pid; Module=$m.ModulePath; SigStatus=$m.SigStatus } `
            -Mitre @('T1056.001')))
    }

    # 3) Tekil enjeksiyon (aday ama global-hook olarak raporlanmamis).
    foreach ($m in $elig) {
        if ($hookModules.Contains($m.ModulePath)) { continue }
        $key = '{0}|{1}' -f $m.Pid, $m.ModulePath
        if (-not $seen.Add($key)) { continue }   # keylogger-adi olarak zaten raporlandiysa atla
        $findings.Add((New-Finding -Module 'Keylog' -Severity 'High' `
            -Title "Olasi DLL enjeksiyonu (imzasiz): $($m.ProcName)" `
            -Detail "YABANCI, kullanici-yazilabilir yoldan IMZASIZ dll yuklu: $($m.ModulePath) (imza: $($m.SigStatus)). Kod enjeksiyonu / keylogger gostergesi." `
            -Entity "PID $($m.Pid) $($m.ProcName)" `
            -Evidence @{ PID=$m.Pid; Module=$m.ModulePath; SigStatus=$m.SigStatus } `
            -Mitre @('T1055','T1056.001')))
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
