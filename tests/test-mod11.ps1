# Modul 11 birim testi: Monitor yeni-bulgu alarm cekirdegi. Sentetik; beklemesiz.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Core.ps1')
. (Join-Path $det 'modules\Mod-Monitor.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

$seen = @{}
$f1 = New-Finding -Module 'Network' -Severity 'High' -Title 'Dis baglanti' -Entity 'evil.exe'

# 1) Bos seen: bulgu yeni
$n1 = @(Select-NewFindings -Findings @($f1) -Seen $seen)
Check '1 bos seen -> yeni' ($n1.Count -eq 1)

# 2) Seen'e islenince ayni bulgu yeni degil
Update-SeenFindings -Findings @($f1) -Seen $seen
$n2 = @(Select-NewFindings -Findings @($f1) -Seen $seen)
Check '2 tekrar eden -> yeni degil' ($n2.Count -eq 0)

# 3) Ayni anahtar daha yuksek siddet (escalation) -> yeni
$f1b = New-Finding -Module 'Network' -Severity 'Critical' -Title 'Dis baglanti' -Entity 'evil.exe'
$n3 = @(Select-NewFindings -Findings @($f1b) -Seen $seen)
Check '3 siddet artisi -> yeni' ($n3.Count -eq 1)

# 4) Escalation islendikten sonra dusuk siddet tekrar -> yeni degil
Update-SeenFindings -Findings @($f1b) -Seen $seen
$n4 = @(Select-NewFindings -Findings @($f1) -Seen $seen)
Check '4 dusuk siddet tekrar -> yeni degil' ($n4.Count -eq 0)

# 5) Seen her anahtar icin EN YUKSEK weight tutar (Critical=100)
$key = Get-FindingKey $f1
Check '5 seen max weight = 100' ($seen[$key] -eq 100)

# 6) Farkli varlik -> farkli anahtar -> yeni
$f2 = New-Finding -Module 'Network' -Severity 'High' -Title 'Dis baglanti' -Entity 'other.exe'
$n6 = @(Select-NewFindings -Findings @($f2) -Seen $seen)
Check '6 farkli varlik -> yeni' ($n6.Count -eq 1)

# 7) Anahtar formati: Modul|Baslik|Varlik
Check '7 anahtar formati' ((Get-FindingKey $f1) -eq 'Network|Dis baglanti|evil.exe')

# 8) Select-NewFindings seen'i DEGISTIRMEZ (saf): f2 secildi ama seen'e eklenmedi
Check '8 Select saf (seen degismez)' (-not $seen.ContainsKey((Get-FindingKey $f2)))

Write-Host ("SONUC: {0} gecti, {1} kaldi" -f $pass,$fail) -ForegroundColor Cyan
