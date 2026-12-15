# Modul 14 birim testi: imzasiz/supheli surucu analizi. Sentetik; beklemesiz.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Core.ps1')
. (Join-Path $det 'modules\Mod-Driver.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

function D($name,$path,$state,$started,$trust,$uw){
    [pscustomobject]@{ Name=$name; Display=$name; PathRaw=$path; Path=$path; State=$state; Started=$started; StartMode='Manual'; TrustLevel=$trust; SigStatus='Test'; Signer=''; UserWritable=$uw }
}

# 1) Imzasiz + calisiyor -> High
$r1 = @(Invoke-DriverAnalysis -Inventory @( (D 'evildrv' 'C:\Windows\System32\drivers\evil.sys' 'Running' $true 'Untrusted' $false) ))
Check '1 imzasiz+running -> High' ($r1.Count -eq 1 -and $r1[0].Severity -eq 'High')

# 2) Imzasiz + durmus + sistem yolu -> Medium
$r2 = @(Invoke-DriverAnalysis -Inventory @( (D 'stoppeddrv' 'C:\Windows\System32\drivers\s.sys' 'Stopped' $false 'Untrusted' $false) ))
Check '2 imzasiz+stopped -> Medium' ($r2.Count -eq 1 -and $r2[0].Severity -eq 'Medium')

# 3) Imzasiz + kullanici-yazilabilir -> High
$r3 = @(Invoke-DriverAnalysis -Inventory @( (D 'uwdrv' 'C:\Users\x\AppData\Local\Temp\d.sys' 'Stopped' $false 'Untrusted' $true) ))
Check '3 imzasiz+user-writable -> High' ($r3.Count -eq 1 -and $r3[0].Severity -eq 'High')

# 4) Imzali + sistem yolu -> 0 bulgu (normal)
$r4 = @(Invoke-DriverAnalysis -Inventory @( (D 'disk' 'C:\Windows\System32\drivers\disk.sys' 'Running' $true 'Trusted' $false) ))
Check '4 imzali+sistem -> 0 bulgu' ($r4.Count -eq 0)

# 5) Imzali ama kullanici-yazilabilir yol -> Medium (BYOVD?)
$r5 = @(Invoke-DriverAnalysis -Inventory @( (D 'byovd' 'C:\Users\x\AppData\Local\vuln.sys' 'Running' $true 'Trusted' $true) ))
Check '5 imzali+user-writable -> Medium' ($r5.Count -eq 1 -and $r5[0].Severity -eq 'Medium')

# 6) Unknown guven (incelenemedi) -> 0 bulgu (suclamayiz)
$r6 = @(Invoke-DriverAnalysis -Inventory @( (D 'unk' 'C:\Windows\System32\drivers\u.sys' 'Running' $true 'Unknown' $false) ))
Check '6 unknown -> 0 bulgu' ($r6.Count -eq 0)

# 7) Yol normalizasyonu: \SystemRoot\ -> gercek Windows yolu
$norm = Resolve-DriverPath '\SystemRoot\System32\drivers\x.sys'
Check '7 SystemRoot normalize' ($norm -like "$env:SystemRoot*" -and $norm -notlike '*SystemRoot*')

# 8) Yol normalizasyonu: \??\ oneki temizlenir
$norm2 = Resolve-DriverPath '\??\C:\Windows\System32\drivers\y.sys'
Check '8 \??\ onek temizlendi' ($norm2 -eq 'C:\Windows\System32\drivers\y.sys')

# 9) Bos envanter -> 0
$r9 = @(Invoke-DriverAnalysis -Inventory @())
Check '9 bos -> 0 bulgu' ($r9.Count -eq 0)

Write-Host ("SONUC: {0} gecti, {1} kaldi" -f $pass,$fail) -ForegroundColor Cyan
