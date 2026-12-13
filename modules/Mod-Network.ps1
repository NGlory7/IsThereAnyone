# ============================================================================
#  Mod-Network.ps1  -  Ag baglanti haritasi  (MODUL 2)
#
#  AMAC: "Su an disariya kim konusuyor?" sorusunu yanitlar ve exfil/C2
#  analizinin temelini kurar. Her TCP baglantisini sahibi surece baglar,
#  uzak adresi siniflar (ic / internet), Modul 1'in guven bilgisini iliştirir.
#
#  Get-ConnectionInventory  -> zenginlestirilmis baglanti listesi (Modul 3/5
#                              bunu yeniden kullanacak).
#  Invoke-NetworkModule     -> envanterden bulgu uretir.
#
#  Tespit mantigi:
#   * Public + Established + GUVENSIZ surec (imzasiz & kullanici-yazilabilir)
#       -> High. Internete konusan supheli surec = exfil/C2 ilk tohumu.
#   * Public + Established + imzasiz (ama normal konum) -> Low (gorunurluk).
#   * Tum arayuzlerde (0.0.0.0 / ::) dinleyen guvensiz surec -> Medium (backdoor?).
#   * Guvenilir imzali surecler (tarayici, Windows guncelleme vb.) susar -> gurultu yok.
# ============================================================================

function Get-ConnectionInventory {
    [CmdletBinding()]
    param()

    $conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)

    $byPid = @{}
    foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }

    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in $conns) {
        $opid = 0
        if ($null -ne $c.OwningProcess) { $opid = [int]$c.OwningProcess }

        $pname = ''; $ppath = ''
        if ($byPid.ContainsKey($opid)) {
            $pname = [string]$byPid[$opid].Name
            $ppath = [string]$byPid[$opid].ExecutablePath
        }

        $sig = Get-SignatureInfo -Path $ppath
        $out.Add([pscustomobject]@{
            LocalAddress  = [string]$c.LocalAddress
            LocalPort     = [int]$c.LocalPort
            RemoteAddress = [string]$c.RemoteAddress
            RemotePort    = [int]$c.RemotePort
            State         = [string]$c.State
            OwningPid     = $opid
            ProcName      = $pname
            ProcPath      = $ppath
            RemoteClass   = (Get-AddressClass -Ip ([string]$c.RemoteAddress))
            LocalClass    = (Get-AddressClass -Ip ([string]$c.LocalAddress))
            SigStatus     = $sig.Status
            IsTrusted     = $sig.IsTrusted
            TrustLevel    = (Get-TrustLevel $sig)
            UserWritable  = (Test-UserWritablePath -Path $ppath)
        })
    }
    return $out
}

function Invoke-NetworkModule {
    [CmdletBinding()]
    param([object[]]$Inventory)

    if ($null -eq $Inventory) { $Inventory = @(Get-ConnectionInventory) }
    $findings = New-Object System.Collections.Generic.List[object]
    $seen = New-Object System.Collections.Generic.HashSet[string]

    foreach ($c in $Inventory) {
        # --- Internete acik Established baglantilar ---
        if ($c.State -eq 'Established' -and $c.RemoteClass -eq 'Public') {
            $key = '{0}|{1}:{2}' -f $c.OwningPid, $c.RemoteAddress, $c.RemotePort
            if ($seen.Add($key)) {   # ayni surec+hedef icin tek bulgu
                if ($c.UserWritable -and $c.TrustLevel -eq 'Untrusted') {
                    $findings.Add((New-Finding -Module 'Network' -Severity 'High' `
                        -Title "Guvensiz surec internete konusuyor: $($c.ProcName)" `
                        -Detail "Imzasiz & kullanici-yazilabilir surec disari bagli: $($c.RemoteAddress):$($c.RemotePort) (imza: $($c.SigStatus))" `
                        -Entity "PID $($c.OwningPid) $($c.ProcName)" `
                        -Evidence @{ PID=$c.OwningPid; Remote="$($c.RemoteAddress):$($c.RemotePort)"; Path=$c.ProcPath; SigStatus=$c.SigStatus } `
                        -Mitre @('T1071','T1041')))
                }
                elseif ($c.TrustLevel -eq 'Untrusted') {
                    $findings.Add((New-Finding -Module 'Network' -Severity 'Low' `
                        -Title "Imzasiz surec internete bagli: $($c.ProcName)" `
                        -Detail "Hedef: $($c.RemoteAddress):$($c.RemotePort) (imza: $($c.SigStatus)). Gorunurluk amacli." `
                        -Entity "PID $($c.OwningPid) $($c.ProcName)" `
                        -Evidence @{ PID=$c.OwningPid; Remote="$($c.RemoteAddress):$($c.RemotePort)"; Path=$c.ProcPath; SigStatus=$c.SigStatus } `
                        -Mitre @('T1071')))
                }
            }
        }

        # --- Tum arayuzlerde dinleyen guvensiz surec (backdoor?) ---
        if ($c.State -eq 'Listen' -and $c.LocalClass -eq 'Unspecified' -and $c.TrustLevel -eq 'Untrusted' -and $c.ProcPath) {
            $key = 'LISTEN|{0}|{1}' -f $c.OwningPid, $c.LocalPort
            if ($seen.Add($key)) {
                $findings.Add((New-Finding -Module 'Network' -Severity 'Medium' `
                    -Title "Guvensiz surec tum arayuzlerde dinliyor: $($c.ProcName)" `
                    -Detail "Port $($c.LocalPort) (0.0.0.0/::) uzerinde dinliyor; imza: $($c.SigStatus). Arka kapi olabilir." `
                    -Entity "PID $($c.OwningPid) $($c.ProcName)" `
                    -Evidence @{ PID=$c.OwningPid; Port=$c.LocalPort; Path=$c.ProcPath; SigStatus=$c.SigStatus } `
                    -Mitre @('T1071')))
            }
        }
    }

    return $findings
}
