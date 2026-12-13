# ============================================================================
#  Mod-Process.ps1  -  Surec envanteri ve guven analizi  (MODUL 1)
#
#  AMAC: Calisan her sureci alip "bu surece guvenebilir miyim?" sorusunu
#  uc bagimsiz acidan sorar. Tek bir sinyal (orn. imzasiz) suclama DEGILDIR;
#  sinyaller ust uste geldikce suphe skoru yukselir.
#
#  Uc tespit mantigi:
#   1) Masquerade (taklit): Sistem ikilisi adi (svchost.exe gibi) ama YANLIS
#      konumdan calisiyor. Zararlilar mesru isim kullanip gizlenmeye calisir.
#   2) Imza + konum: Kullanici-yazilabilir dizinden calisan, imzasiz/gecersiz
#      imzali exe. Zararli, calismak icin genelde AppData/Temp'e duser.
#   3) Ebeveyn-cocuk anomalisi: Office/betik sureci bir kabuk (powershell/cmd)
#      doguruyorsa klasik makro / ilk-calisma (initial execution) isaretidir.
# ============================================================================

# Sistem ikililerinin OLMASI GEREKEN konumlari (masquerade tespiti icin).
$script:SystemBinaries = @{
    'svchost.exe'   = @('\windows\system32\','\windows\syswow64\')
    'lsass.exe'     = @('\windows\system32\')
    'services.exe'  = @('\windows\system32\')
    'csrss.exe'     = @('\windows\system32\')
    'winlogon.exe'  = @('\windows\system32\')
    'smss.exe'      = @('\windows\system32\')
    'wininit.exe'   = @('\windows\system32\')
    'taskhostw.exe' = @('\windows\system32\')
    'dllhost.exe'   = @('\windows\system32\','\windows\syswow64\')
    'conhost.exe'   = @('\windows\system32\')
    'spoolsv.exe'   = @('\windows\system32\')
    'explorer.exe'  = @('\windows\')
}

# Office/betik surecleri cocuk olarak bir kabuk dogurursa makro suphesi.
$script:SuspiciousParents = @('winword.exe','excel.exe','powerpnt.exe','outlook.exe','mshta.exe','wscript.exe','cscript.exe')
$script:ShellChildren     = @('cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe')

function Invoke-ProcessModule {
    [CmdletBinding()]
    param()

    $findings = New-Object System.Collections.Generic.List[object]

    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    if (-not $procs -or $procs.Count -eq 0) { return $findings }

    # PID -> surec haritasi: ebeveynin adini bulmak icin.
    $byPid = @{}
    foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }

    foreach ($p in $procs) {
        $name = [string]$p.Name
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        # DIKKAT: .ToLower() DEGIL .ToLowerInvariant(). Turkce locale'de
        # "WINDOWS".ToLower() -> "windows" yerine "windows"un noktasiz-i halini
        # uretir (Turkce-I problemi) ve yol eslesmeleri patlar. Invariant sart.
        $nameLower = $name.ToLowerInvariant()
        $path = [string]$p.ExecutablePath

        # --- 1) Masquerade: sistem ikilisi adi, yanlis konum ---------------
        if ($script:SystemBinaries.ContainsKey($nameLower) -and -not [string]::IsNullOrWhiteSpace($path)) {
            $allowed = $script:SystemBinaries[$nameLower]
            $pathLower = $path.ToLowerInvariant()
            $ok = $false
            foreach ($a in $allowed) { if ($pathLower -like "*$a*") { $ok = $true; break } }
            if (-not $ok) {
                $findings.Add((New-Finding -Module 'Process' -Severity 'High' `
                    -Title "Sistem ikilisi taklidi: $name" `
                    -Detail "Normalde $($allowed -join ' / ') altinda calisir; burada: $path" `
                    -Entity "PID $($p.ProcessId) $name" `
                    -Evidence @{ PID=$p.ProcessId; Path=$path; Expected=$allowed } `
                    -Mitre @('T1036.005')))
            }
        }

        # --- 2) Imza + konum guveni ----------------------------------------
        if (-not [string]::IsNullOrWhiteSpace($path)) {
            $sig = Get-SignatureInfo -Path $path
            if ((Test-UserWritablePath -Path $path) -and -not $sig.IsTrusted) {
                $findings.Add((New-Finding -Module 'Process' -Severity 'Medium' `
                    -Title "Dogrulanmamis surec guvensiz konumda: $name" `
                    -Detail "Konum kullanici-yazilabilir; imza durumu: $($sig.Status). Yol: $path" `
                    -Entity "PID $($p.ProcessId) $name" `
                    -Evidence @{ PID=$p.ProcessId; Path=$path; SigStatus=$sig.Status; Signer=$sig.Signer } `
                    -Mitre @('T1059')))
            }
        }

        # --- 3) Ebeveyn-cocuk anomalisi ------------------------------------
        $ppid = [int]$p.ParentProcessId
        if ($byPid.ContainsKey($ppid)) {
            $parentName = [string]$byPid[$ppid].Name
            if (-not [string]::IsNullOrWhiteSpace($parentName)) {
                $pn = $parentName.ToLowerInvariant()
                if (($script:SuspiciousParents -contains $pn) -and ($script:ShellChildren -contains $nameLower)) {
                    $findings.Add((New-Finding -Module 'Process' -Severity 'High' `
                        -Title "Supheli ebeveyn-cocuk zinciri: $parentName -> $name" `
                        -Detail "Office/betik sureci bir kabuk/betik dogurdu - makro veya zararli ilk-calisma isareti olabilir." `
                        -Entity "PID $($p.ProcessId) $name" `
                        -Evidence @{ PID=$p.ProcessId; Parent=$parentName; ParentPID=$ppid } `
                        -Mitre @('T1566.001','T1059')))
                }
            }
        }
    }

    return $findings
}
