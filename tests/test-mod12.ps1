# Modul 12 birim testi: keylogger / enjeksiyon analizi. Sentetik; beklemesiz.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Core.ps1')
. (Join-Path $det 'modules\Mod-Keylog.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

function M($procId,$proc,$path,$uw,$trust,$keylog,$procExe='C:\Program Files\Host\host.exe'){
    [pscustomobject]@{ Pid=$procId; ProcName=$proc; ProcExe=$procExe; ModulePath=$path; ModuleName=(Split-Path $path -Leaf).ToLowerInvariant(); UserWritable=$uw; TrustLevel=$trust; SigStatus='Test'; IsKeyloggerName=$keylog }
}

# 1) Bilinen keylogger adi -> High
$r1 = @(Invoke-KeylogAnalysis -Inventory @( (M 100 'spy' 'C:\x\spyagent.dll' $false 'Unknown' $true) ))
Check '1 keylogger adi -> 1 bulgu' ($r1.Count -eq 1)
Check '1b severity High' ($r1[0].Severity -eq 'High')

# 2) Kullanici-yazilabilir + imzasiz -> High (enjeksiyon)
$r2 = @(Invoke-KeylogAnalysis -Inventory @( (M 101 'app' 'C:\Users\x\AppData\Local\Temp\inj.dll' $true 'Untrusted' $false) ))
Check '2 user-writable+untrusted -> High' ($r2.Count -eq 1 -and $r2[0].Severity -eq 'High')

# 3) Kullanici-yazilabilir ama IMZALI -> 0 bulgu (modern uygulamalarda normal; FP yok)
$r3 = @(Invoke-KeylogAnalysis -Inventory @( (M 102 'app' 'C:\Users\x\AppData\Local\plugin.dll' $true 'Trusted' $false) ))
Check '3 user-writable+trusted -> 0 bulgu' ($r3.Count -eq 0)

# 3b) Kullanici-yazilabilir + Unknown (incelenemedi) -> 0 bulgu (suclamayiz)
$r3b = @(Invoke-KeylogAnalysis -Inventory @( (M 102 'app' 'C:\Users\x\AppData\Local\u.dll' $true 'Unknown' $false) ))
Check '3b user-writable+unknown -> 0 bulgu' ($r3b.Count -eq 0)

# 4) Ilgisiz (user-writable degil, keylog degil) -> 0 bulgu
$r4 = @(Invoke-KeylogAnalysis -Inventory @( (M 103 'app' 'C:\Windows\System32\normal.dll' $false 'Trusted' $false) ))
Check '4 ilgisiz -> 0 bulgu' ($r4.Count -eq 0)

# 5) Dedup: ayni Pid+ModulePath iki kez -> tek bulgu
$dup = (M 104 'app' 'C:\Users\x\AppData\Temp\a.dll' $true 'Untrusted' $false)
$r5 = @(Invoke-KeylogAnalysis -Inventory @($dup, $dup))
Check '5 dedup -> 1 bulgu' ($r5.Count -eq 1)

# 6) Bos envanter -> 0
$r6 = @(Invoke-KeylogAnalysis -Inventory @())
Check '6 bos envanter -> 0' ($r6.Count -eq 0)

# 7) Global hook yayginligi: ayni imzasiz modul 3 farkli surece yuklu -> TEK bulgu
$hookMod = 'C:\Users\x\AppData\Roaming\hook.dll'
$r7 = @(Invoke-KeylogAnalysis -Inventory @(
    (M 500 'a' $hookMod $true 'Untrusted' $false),
    (M 501 'b' $hookMod $true 'Untrusted' $false),
    (M 502 'c' $hookMod $true 'Untrusted' $false)
))
Check '7 global hook (3 surec) -> 1 bulgu' ($r7.Count -eq 1)
Check '7b baslik global hook iceriyor' ($r7[0].Title -like '*global hook*')

# 8) Esik alti (2 surec) -> tekil enjeksiyon bulgulari (global hook degil)
$r8 = @(Invoke-KeylogAnalysis -Inventory @(
    (M 600 'a' 'C:\Users\x\AppData\Roaming\two.dll' $true 'Untrusted' $false),
    (M 601 'b' 'C:\Users\x\AppData\Roaming\two.dll' $true 'Untrusted' $false)
))
Check '8 esik alti (2 surec) -> 2 tekil bulgu' ($r8.Count -eq 2 -and $r8[0].Title -like '*enjeksiyon*')

# 9) Global hook + ayri tekil enjeksiyon -> 2 bulgu (1 hook + 1 tekil)
$r9 = @(Invoke-KeylogAnalysis -Inventory @(
    (M 700 'a' $hookMod $true 'Untrusted' $false),
    (M 701 'b' $hookMod $true 'Untrusted' $false),
    (M 702 'c' $hookMod $true 'Untrusted' $false),
    (M 710 'z' 'C:\Users\x\AppData\Local\Temp\solo.dll' $true 'Untrusted' $false)
))
Check '9 hook + tekil -> 2 bulgu' ($r9.Count -eq 2)

# 10) Uygulamanin KENDI klasorundeki dll'i (ayni dizin) -> 0 bulgu (Electron FP onlenir)
$r10 = @(Invoke-KeylogAnalysis -Inventory @(
    (M 800 'app' 'C:\Users\x\App\own.dll' $true 'Untrusted' $false 'C:\Users\x\App\app.exe'),
    (M 801 'app' 'C:\Users\x\App\own.dll' $true 'Untrusted' $false 'C:\Users\x\App\app.exe'),
    (M 802 'app' 'C:\Users\x\App\own.dll' $true 'Untrusted' $false 'C:\Users\x\App\app.exe')
))
Check '10 kendi klasor dll (ayni dizin) -> 0 bulgu' ($r10.Count -eq 0)

# 11) Imzasiz .EXE modul (dll degil) -> enjeksiyon/hook sayilmaz -> 0 bulgu
$r11 = @(Invoke-KeylogAnalysis -Inventory @(
    (M 810 'a' 'C:\Users\x\AppData\app.exe' $true 'Untrusted' $false),
    (M 811 'b' 'C:\Users\x\AppData\app.exe' $true 'Untrusted' $false),
    (M 812 'c' 'C:\Users\x\AppData\app.exe' $true 'Untrusted' $false)
))
Check '11 .exe modul (dll degil) -> 0 bulgu' ($r11.Count -eq 0)

Write-Host ("SONUC: {0} gecti, {1} kaldi" -f $pass,$fail) -ForegroundColor Cyan
