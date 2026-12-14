# Modul 2 ek testi: Tor / bilinen C2 portu analizi. Sentetik; beklemesiz.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Core.ps1')
. (Join-Path $det 'modules\Mod-Network.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

function C($procId,$proc,$remote,$port,$state,$class,$trust){
    [pscustomobject]@{ OwningPid=$procId; ProcName=$proc; RemoteAddress=$remote; RemotePort=$port; State=$state; RemoteClass=$class; TrustLevel=$trust; SigStatus='Test'; ProcPath="C:\x\$proc" }
}
$labels = @{ '9001'='Tor rolesi'; '1337'='yaygin C2' }

# 1) Established + Public + 9001 + guvenli -> Medium
$r1 = @(Invoke-SuspiciousPortAnalysis -Inventory @( (C 300 'x.exe' '5.6.7.8' 9001 'Established' 'Public' 'Trusted') ) -PortLabels $labels)
Check '1 Tor port + trusted -> Medium' ($r1.Count -eq 1 -and $r1[0].Severity -eq 'Medium')

# 2) Established + Public + 1337 + guvensiz -> High
$r2 = @(Invoke-SuspiciousPortAnalysis -Inventory @( (C 301 'x.exe' '5.6.7.8' 1337 'Established' 'Public' 'Untrusted') ) -PortLabels $labels)
Check '2 C2 port + untrusted -> High' ($r2.Count -eq 1 -and $r2[0].Severity -eq 'High')

# 3) Liste disi port -> 0
$r3 = @(Invoke-SuspiciousPortAnalysis -Inventory @( (C 302 'x.exe' '5.6.7.8' 443 'Established' 'Public' 'Untrusted') ) -PortLabels $labels)
Check '3 normal port -> 0 bulgu' ($r3.Count -eq 0)

# 4) Listen durumu (Established degil) -> 0
$r4 = @(Invoke-SuspiciousPortAnalysis -Inventory @( (C 303 'x.exe' '0.0.0.0' 9001 'Listen' 'Unspecified' 'Untrusted') ) -PortLabels $labels)
Check '4 Listen -> 0 bulgu' ($r4.Count -eq 0)

# 5) Ic ag (Private) -> 0
$r5 = @(Invoke-SuspiciousPortAnalysis -Inventory @( (C 304 'x.exe' '192.168.1.5' 9001 'Established' 'Private' 'Untrusted') ) -PortLabels $labels)
Check '5 ic ag -> 0 bulgu' ($r5.Count -eq 0)

# 6) Dedup: ayni surec+hedef iki kez -> 1
$dup = (C 305 'x.exe' '5.6.7.8' 9001 'Established' 'Public' 'Trusted')
$r6 = @(Invoke-SuspiciousPortAnalysis -Inventory @($dup,$dup) -PortLabels $labels)
Check '6 dedup -> 1 bulgu' ($r6.Count -eq 1)

# 7) Bos etiket tablosu -> 0 (ozellik kapali)
$r7 = @(Invoke-SuspiciousPortAnalysis -Inventory @($dup) -PortLabels @{})
Check '7 bos etiket -> 0 bulgu' ($r7.Count -eq 0)

Write-Host ("SONUC: {0} gecti, {1} kaldi" -f $pass,$fail) -ForegroundColor Cyan
