# Modul 7 birim testi: kalicilik analizi + baseline farki. Sentetik; beklemesiz.
$ErrorActionPreference = 'Stop'
$desktop = [Environment]::GetFolderPath('Desktop')
$det = Join-Path $desktop 'sibervatan\detector'
. (Join-Path $det 'modules\Core.ps1'); . (Join-Path $det 'modules\Mod-Network.ps1'); . (Join-Path $det 'modules\Mod-Persistence.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }
function E($type,$name,$trust,$key){ [pscustomobject]@{ Type=$type; Name=$name; Target='t'; Trust=$trust; Key=$key } }

$snap = @(
    (E 'Run'      'a'   'Trusted'   'run|a|x'),
    (E 'Run'      'b'   'Untrusted' 'run|b|y'),
    (E 'Listener' 'l1'  'Untrusted' 'listener|4444|evil'),
    (E 'Run'      'new' 'Trusted'   'run|new|z'),
    (E 'Service'  'svc' 'Untrusted' 'service|svc|w'),
    (E 'Listener' 'l2'  'Trusted'   'listener|443|sys')
)
$base = @{ 'run|a|x'=$true; 'run|b|y'=$true; 'listener|4444|evil'=$true }

$f = @(Invoke-PersistenceAnalysis -Snapshot $snap -BaselineKeys $base)
function Sev($key){ $x=@($f|Where-Object{$_.Evidence['Name'] -eq $key}); if($x.Count){$x[0].Severity}else{'-'} }

Write-Host "== Baseline VAR ==" -ForegroundColor Cyan
Check "1) mevcut+trusted Run -> sessiz"        ((Sev 'a') -eq '-')
Check "2) mevcut+untrusted Run -> High"        ((Sev 'b') -eq 'High')
Check "3) untrusted Listener -> Medium"        ((Sev 'l1') -eq 'Medium')
Check "4) YENI+trusted Run -> Low"             ((Sev 'new') -eq 'Low')
Check "5) YENI+untrusted Service -> High"      ((Sev 'svc') -eq 'High')
Check "6) YENI+trusted Listener -> Low"        ((Sev 'l2') -eq 'Low')

$f = @(Invoke-PersistenceAnalysis -Snapshot $snap -BaselineKeys $null)
Write-Host "== Baseline YOK ==" -ForegroundColor Cyan
Check "7) baseline yok: trusted mevcut -> sessiz"   ((Sev 'a') -eq '-')
Check "8) baseline yok: untrusted -> High"          ((Sev 'b') -eq 'High')
Check "9) baseline yok: yeni-trusted -> sessiz"     ((Sev 'new') -eq '-')

Write-Host ""
$col = if($fail -eq 0){'Green'}else{'Red'}
Write-Host ("SONUC: $pass gecti, $fail kaldi") -ForegroundColor $col
