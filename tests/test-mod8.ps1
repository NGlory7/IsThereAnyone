# Modul 8 birim testi: staging analizi. Sentetik dosya bilgileri; disk taramasi yok.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Core.ps1'); . (Join-Path $det 'modules\Mod-Staging.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

$now = Get-Date
function F($name,$mb,$ageH){ [pscustomobject]@{ Path="C:\Users\x\AppData\Local\Temp\$name"; SizeBytes=($mb*1MB); LastWrite=$now.AddHours(-$ageH) } }

$files = @(
    (F 'a.zip' 50  2),    # buyuk+yeni -> Medium
    (F 'b.rar' 300 1),    # cok buyuk+yeni -> High
    (F 'c.7z'  50  48),   # buyuk ama ESKI -> yok
    (F 'd.zip' 5   1),    # kucuk -> yok
    (F 'e.7z'  250 0.5)   # cok buyuk+yeni -> High
)
$f = @(Invoke-StagingAnalysis -Files $files -Now $now -MinSizeMB 20 -HighSizeMB 200 -RecentHours 24)
function Sev($name){ $x=@($f|Where-Object{$_.Evidence['Path'] -like "*$name"}); if($x.Count){$x[0].Severity}else{'-'} }

Check "1) 50MB/2s -> Medium"        ((Sev 'a.zip') -eq 'Medium')
Check "2) 300MB/1s -> High"         ((Sev 'b.rar') -eq 'High')
Check "3) 50MB/48s (eski) -> yok"   ((Sev 'c.7z') -eq '-')
Check "4) 5MB (kucuk) -> yok"       ((Sev 'd.zip') -eq '-')
Check "5) 250MB/0.5s -> High"       ((Sev 'e.7z') -eq 'High')
Check "6) toplam bulgu = 3"         ($f.Count -eq 3)

Write-Host ""
$col = if($fail -eq 0){'Green'}else{'Red'}
Write-Host ("SONUC: $pass gecti, $fail kaldi") -ForegroundColor $col
