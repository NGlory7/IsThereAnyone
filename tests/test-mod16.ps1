# Modul 15 (Allowlist) birim testi: ID kararliligi, aktif/guvenli ayrimi,
# sakla/yukle gidis-donus. Sentetik; beklemesiz; gecici dosya kullanir.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Mod-Allowlist.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

function F($module,$title,$entity){
    [pscustomobject]@{ Module=$module; Title=$title; Entity=$entity; Severity='High'; Weight=70; Detail='x' }
}

$f1 = F 'Network' 'Imzasiz internet baglantisi' 'PID 100 evil.exe'
$f2 = F 'Keylog'  'Olasi DLL enjeksiyonu'       'PID 200 hook.exe'
$f3 = F 'Driver'  'Imzasiz surucu'              'evildrv'

# 1) ID 8 hex ve kararli (ayni bulgu -> ayni ID)
$id1 = Get-FindingId $f1
Check '1 ID 8-hex' ($id1 -match '^[0-9a-f]{8}$')
Check '2 ID kararli' ((Get-FindingId $f1) -eq $id1)

# 2) Farkli bulgu -> farkli ID
Check '3 farkli bulgu farkli ID' ((Get-FindingId $f2) -ne $id1)

# 3) Ayni Modul|Baslik|Varlik -> ayni ID (kopya)
$f1b = F 'Network' 'Imzasiz internet baglantisi' 'PID 100 evil.exe'
Check '4 ayni anahtar ayni ID' ((Get-FindingId $f1b) -eq $id1)

# 4) Split-FindingsByAllow: id1 guvenli -> f1 allowed, digerleri aktif
$sp = Split-FindingsByAllow -Findings @($f1,$f2,$f3) -AllowedIds @($id1)
Check '5 aktif 2' (@($sp.Active).Count -eq 2)
Check '6 guvenli 1' (@($sp.Allowed).Count -eq 1)
Check '7 guvenli dogru bulgu' (@($sp.Allowed)[0].Title -eq 'Imzasiz internet baglantisi')

# 5) Bos allowlist -> hepsi aktif
$sp0 = Split-FindingsByAllow -Findings @($f1,$f2) -AllowedIds @()
Check '8 bos allowlist -> hepsi aktif' (@($sp0.Active).Count -eq 2 -and @($sp0.Allowed).Count -eq 0)

# 6) Sakla / yukle gidis-donus (gecici dosya)
$tmp = Join-Path $env:TEMP ("alw_{0}.json" -f ([guid]::NewGuid().ToString('N')))
try {
    Check '9 olmayan dosya -> bos' ((@(Get-Allowlist -Path $tmp)).Count -eq 0)
    Save-Allowlist -Entries @(
        [pscustomobject]@{ id=$id1; key=('{0}|{1}|{2}' -f $f1.Module,$f1.Title,$f1.Entity); reason='kendi aracim'; time='2026-12-15 10:00:00' }
    ) -Path $tmp
    $back = @(Get-Allowlist -Path $tmp)
    Check '10 yukleme 1 girdi' ($back.Count -eq 1 -and $back[0].id -eq $id1)
    $set = Get-AllowedIdSet -Entries $back
    Check '11 id-set icerir' ($set.Contains($id1))
    # kaydedilen id ile ayni bulgu allowed olmali
    $sp2 = Split-FindingsByAllow -Findings @($f1,$f2) -AllowedIds $set
    Check '12 kayitli id -> f1 guvenli' (@($sp2.Allowed).Count -eq 1 -and @($sp2.Active).Count -eq 1)
}
finally { if (Test-Path $tmp) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue } }

Write-Host ("SONUC: {0} gecti, {1} kaldi" -f $pass,$fail) -ForegroundColor Cyan
if ($fail -gt 0) { exit 1 }
