# ============================================================================
#  Mod-Lolbin.ps1  -  LOLBin / supheli komut satiri  (MODUL 13)
#
#  AMAC: "Living off the land" - saldirganlarin Windows'un KENDI mesru
#  araclarini (certutil, mshta, rundll32, powershell -enc ...) kotuye kullanma
#  kalibini yakalar. Surecin kendisi imzali ve mesru oldugundan imza analizi
#  bunu kacirir; sinyal KOMUT SATIRINDADIR.
#
#  Iki tespit:
#   1) Komut satirinda guclu gosterge (obfuscation/indirme): -EncodedCommand,
#      FromBase64String, DownloadString, IEX, certutil -urlcache/-decode,
#      regsvr32 scrobj.dll, mshta javascript: ...            -> High
#   2) Bilinen bir LOLBin + komut satirinda uzak URL (indirme)-> Medium
#
#  Listeler data/signatures.json'da (lolbinCmdIndicators, lolbinNames).
#  Admin yoksa bazi baska-kullanici surecilerinin CommandLine'i bos gelir (atlanir).
# ============================================================================

function Get-ClippedText {
    param([string]$Text, [int]$Max = 200)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max) + '...'
}

function Get-ProcessCmdlineInventory {
    [CmdletBinding()]
    param()
    $out = New-Object System.Collections.Generic.List[object]
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    foreach ($p in $procs) {
        $cl = [string]$p.CommandLine
        if ([string]::IsNullOrWhiteSpace($cl)) { continue }
        $out.Add([pscustomobject]@{
            Pid         = [int]$p.ProcessId
            Name        = [string]$p.Name
            CommandLine = $cl
            Path        = [string]$p.ExecutablePath
        })
    }
    return $out
}

# --- Analiz (SAF) ---------------------------------------------------------
# $Inventory: @{ Pid; Name; CommandLine; Path }
function Invoke-LolbinAnalysis {
    [CmdletBinding()]
    param(
        [object[]]$Inventory,
        [string[]]$CmdIndicators = @(),
        [string[]]$LolbinNames = @()
    )
    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Inventory) { return $findings }
    $seen = New-Object System.Collections.Generic.HashSet[string]

    foreach ($p in $Inventory) {
        $cl = [string]$p.CommandLine
        if ([string]::IsNullOrWhiteSpace($cl)) { continue }
        $clLower = $cl.ToLowerInvariant()
        $nameLower = ([string]$p.Name).ToLowerInvariant()

        # 1) Guclu komut-satiri gostergesi -> High
        $hit = $null
        foreach ($ind in @($CmdIndicators)) {
            if ([string]::IsNullOrWhiteSpace($ind)) { continue }
            if ($clLower.Contains($ind.ToLowerInvariant())) { $hit = $ind; break }
        }
        if ($null -ne $hit) {
            if ($seen.Add("ind|$($p.Pid)|$hit")) {
                $findings.Add((New-Finding -Module 'Lolbin' -Severity 'High' `
                    -Title "Supheli komut satiri: $($p.Name)" `
                    -Detail "Gosterge '$hit' bulundu (obfuscation/indirme/yerlesik-araci-kotuye-kullanma). Komut: $(Get-ClippedText $cl 200)" `
                    -Entity "PID $($p.Pid) $($p.Name)" `
                    -Evidence @{ PID=$p.Pid; Indicator=$hit; CommandLine=$cl; Path=$p.Path } `
                    -Mitre @('T1059','T1218','T1140')))
            }
            continue   # en guclu sinyali verdik; ayni surec icin ikinciyi tekrarlama
        }

        # 2) Bilinen LOLBin + uzak URL -> Medium
        if ((@($LolbinNames) -contains $nameLower) -and ($clLower -match 'https?://')) {
            if ($seen.Add("url|$($p.Pid)")) {
                $findings.Add((New-Finding -Module 'Lolbin' -Severity 'Medium' `
                    -Title "LOLBin uzak URL ile: $($p.Name)" `
                    -Detail "Yerlesik arac ($($p.Name)) komut satirinda uzak URL tasiyor; indirme/calistirma olabilir. Komut: $(Get-ClippedText $cl 200)" `
                    -Entity "PID $($p.Pid) $($p.Name)" `
                    -Evidence @{ PID=$p.Pid; CommandLine=$cl; Path=$p.Path } `
                    -Mitre @('T1105','T1218')))
            }
        }
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-LolbinModule {
    [CmdletBinding()]
    param()
    $ind = @(); $names = @()
    try {
        if (Get-Command Get-SignatureDb -ErrorAction SilentlyContinue) {
            $db = Get-SignatureDb
            if ($db) {
                if ($db.PSObject.Properties.Name -contains 'lolbinCmdIndicators') { $ind = @($db.lolbinCmdIndicators) }
                if ($db.PSObject.Properties.Name -contains 'lolbinNames')         { $names = @($db.lolbinNames) }
            }
        }
    } catch {}
    $inv = @(Get-ProcessCmdlineInventory)
    return (Invoke-LolbinAnalysis -Inventory $inv -CmdIndicators $ind -LolbinNames $names)
}
