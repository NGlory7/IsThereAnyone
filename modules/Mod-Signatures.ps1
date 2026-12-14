# ============================================================================
#  Mod-Signatures.ps1  -  Bilinen-kotu liste eslestirme  (MODUL 5)
#
#  AMAC: Kripto madenciligi ve veri sizdirmanin BILINEN imzalarini yakalar.
#  Listeler data/signatures.json'da; kod degistirmeden guncellenebilir.
#
#  Dort eslestirme:
#   1) Madenci surec adi (xmrig, nbminer...)         -> High
#   2) Komut satirinda madenci gostergesi
#        (stratum+tcp, --donate-level, randomx...)   -> Critical/High
#   3) Komut satirinda bilinen exfil kanali
#        (pastebin, discord webhook, telegram api...) -> High
#   4) Canli baglanti bilinen havuz portunda (3333..)-> guvene gore Medium/High
#
#  Neden komut satiri: Miner/exfil scriptleri pool/webhook URL'sini, cuzdan ve
#  algoritma bayraklarini komut satirinda tasir; bu, IP'den cok daha kesin sinyaldir.
#  Admin yoksa bazi baska-kullanici surecilerinin CommandLine'i bos gelebilir (atlanir).
# ============================================================================

$script:SigDbPath = Join-Path $PSScriptRoot '..\data\signatures.json'
$script:SigDb = $null

function Get-SignatureDb {
    if ($null -ne $script:SigDb) { return $script:SigDb }
    try {
        $raw = Get-Content -LiteralPath $script:SigDbPath -Raw -ErrorAction Stop
        $script:SigDb = $raw | ConvertFrom-Json
    } catch {
        # DB okunamazsa bos ama gecerli bir yapi don (modul cokmesin)
        $script:SigDb = [pscustomobject]@{
            minerNames=@(); minerCmdIndicators=@(); poolPorts=@(); exfilHosts=@();
            keyloggerNames=@(); lolbinNames=@(); lolbinCmdIndicators=@(); suspiciousPorts=$null
        }
    }
    return $script:SigDb
}

# suspiciousPorts (JSON nesnesi "port"->"etiket") -> [hashtable] string-anahtarli.
# Hem orkestrator hem Monitor Tor/C2 port analizinde kullanir.
function Get-SuspiciousPortLabels {
    $db = Get-SignatureDb
    $h = @{}
    if ($db -and ($db.PSObject.Properties.Name -contains 'suspiciousPorts') -and $db.suspiciousPorts) {
        foreach ($prop in $db.suspiciousPorts.PSObject.Properties) {
            $h[[string]$prop.Name] = [string]$prop.Value
        }
    }
    return $h
}

# --- Analiz (SAF fonksiyon) -----------------------------------------------
# $Processes: @{ ProcessId; Name; CommandLine; Path } nesneleri
# $Connections: Get-ConnectionInventory ciktisi (State, RemoteClass, RemotePort, OwningPid, ProcName, TrustLevel)
# $Db: Get-SignatureDb ciktisi
function Invoke-SignatureAnalysis {
    param(
        [object[]]$Processes,
        [object[]]$Connections,
        $Db
    )
    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Db) { $Db = Get-SignatureDb }
    $seen = New-Object System.Collections.Generic.HashSet[string]

    # --- Surec adi + komut satiri ---
    foreach ($p in @($Processes)) {
        $name = [string]$p.Name
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $nameLower = $name.ToLowerInvariant()
        $procId = [int]$p.ProcessId
        $cmd = ''
        if ($p.PSObject.Properties['CommandLine'] -and $p.CommandLine) { $cmd = [string]$p.CommandLine }
        $cmdLower = $cmd.ToLowerInvariant()

        # 1) Madenci surec adi
        foreach ($m in @($Db.minerNames)) {
            if ([string]::IsNullOrWhiteSpace($m)) { continue }
            if ($nameLower -like "*$($m.ToLowerInvariant())*") {
                if ($seen.Add("minername|$procId|$m")) {
                    $findings.Add((New-Finding -Module 'Signature' -Severity 'High' `
                        -Title "Bilinen madenci sureci: $name" `
                        -Detail "Surec adi bilinen madenci imzasiyla ('$m') eslesiyor. PID $procId." `
                        -Entity "PID $procId $name" `
                        -Evidence @{ PID=$procId; Match=$m; Path=[string]$p.Path } `
                        -Mitre @('T1496')))
                }
                break
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($cmdLower)) {
            # 2) Komut satirinda madenci gostergesi
            foreach ($ind in @($Db.minerCmdIndicators)) {
                if ([string]::IsNullOrWhiteSpace($ind)) { continue }
                if ($cmdLower.Contains($ind.ToLowerInvariant())) {
                    $sev = if ($ind -like 'stratum*' -or $ind -eq '--donate-level') { 'Critical' } else { 'High' }
                    if ($seen.Add("minercmd|$procId|$ind")) {
                        $findings.Add((New-Finding -Module 'Signature' -Severity $sev `
                            -Title "Madencilik gostergesi komut satirinda: $name" `
                            -Detail "Komut satiri '$ind' iceriyor (kripto madenciligi imzasi). PID $procId." `
                            -Entity "PID $procId $name" `
                            -Evidence @{ PID=$procId; Match=$ind; Path=[string]$p.Path } `
                            -Mitre @('T1496')))
                    }
                }
            }
            # 3) Komut satirinda bilinen exfil kanali
            foreach ($h in @($Db.exfilHosts)) {
                if ([string]::IsNullOrWhiteSpace($h)) { continue }
                if ($cmdLower.Contains($h.ToLowerInvariant())) {
                    if ($seen.Add("exfil|$procId|$h")) {
                        $findings.Add((New-Finding -Module 'Signature' -Severity 'High' `
                            -Title "Bilinen exfil kanali komut satirinda: $name" `
                            -Detail "Komut satiri bilinen sizdirma hedefi '$h' iceriyor. PID $procId." `
                            -Entity "PID $procId $name" `
                            -Evidence @{ PID=$procId; Match=$h; Path=[string]$p.Path } `
                            -Mitre @('T1567')))
                    }
                }
            }
        }
    }

    # --- 4) Bilinen havuz portuna canli baglanti ---
    foreach ($c in @($Connections)) {
        if ($c.State -ne 'Established' -or $c.RemoteClass -ne 'Public') { continue }
        if (@($Db.poolPorts) -contains [int]$c.RemotePort) {
            $sev = if ($c.TrustLevel -eq 'Untrusted') { 'High' } else { 'Medium' }
            if ($seen.Add("poolport|$($c.OwningPid)|$($c.RemoteAddress):$($c.RemotePort)")) {
                $findings.Add((New-Finding -Module 'Signature' -Severity $sev `
                    -Title "Madencilik havuzu portuna baglanti: $($c.ProcName)" `
                    -Detail "$($c.RemoteAddress):$($c.RemotePort) bilinen stratum/havuz portu. Guven: $($c.TrustLevel)." `
                    -Entity "PID $($c.OwningPid) $($c.ProcName)" `
                    -Evidence @{ PID=$c.OwningPid; Remote="$($c.RemoteAddress):$($c.RemotePort)"; Trust=$c.TrustLevel } `
                    -Mitre @('T1496','T1571')))
            }
        }
    }

    return $findings
}

# --- Canli ---------------------------------------------------------------
function Invoke-SignatureModule {
    [CmdletBinding()]
    param()
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Select-Object ProcessId, Name, CommandLine, ExecutablePath |
        ForEach-Object { [pscustomobject]@{ ProcessId=$_.ProcessId; Name=$_.Name; CommandLine=$_.CommandLine; Path=$_.ExecutablePath } })
    $inv = @(Get-ConnectionInventory)
    return (Invoke-SignatureAnalysis -Processes $procs -Connections $inv -Db (Get-SignatureDb))
}
