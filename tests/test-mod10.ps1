# Modul 10 birim testi: risk puanlama + HTML + dosya yazimi. Sentetik.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Core.ps1'); . (Join-Path $det 'modules\Mod-Report.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

# Bant sinirlari
Check "B1) 90->Kritik" ((Get-RiskBand 90) -eq 'Kritik')
Check "B2) 70->Yuksek" ((Get-RiskBand 70) -eq 'Yuksek')
Check "B3) 40->Orta"   ((Get-RiskBand 40) -eq 'Orta')
Check "B4) 1->Dusuk"   ((Get-RiskBand 1)  -eq 'Dusuk')
Check "B5) 0->Temiz"   ((Get-RiskBand 0)  -eq 'Temiz')

$fs = @(
    (New-Finding -Module M -Severity Critical -Title 't' -Entity 'A'),
    (New-Finding -Module M -Severity Low      -Title 't' -Entity 'A'),
    (New-Finding -Module M -Severity Low      -Title 't' -Entity 'A'),
    (New-Finding -Module M -Severity Medium   -Title 't' -Entity 'B'),
    (New-Finding -Module M -Severity Low      -Title 't' -Entity 'C'),
    (New-Finding -Module M -Severity Low      -Title 't' -Entity 'C'),
    (New-Finding -Module M -Severity Low      -Title '<script>x</script>' -Entity 'C')
)
$s = Get-RiskScores -Findings $fs
function EScore($e){ $x=@($s.Entities|Where-Object{$_.Entity -eq $e}); if($x.Count){$x[0].Score}else{-1} }

Check "1) Overall=100 Kritik (max varlik)"  ($s.Overall -eq 100 -and $s.Band -eq 'Kritik')
Check "2) A: Critical+2Low -> 100"          ((EScore 'A') -eq 100)
Check "3) B: tek Medium -> 40"              ((EScore 'B') -eq 40)
Check "4) C: 3 Low -> 15 (max+0.25*rest)"   ((EScore 'C') -eq 15)
Check "5) bos bulgu -> 0 Temiz"             (((Get-RiskScores -Findings @()).Overall) -eq 0)

$html = ConvertTo-ReportHtml -Findings $fs -Scores $s
Check "6) HTML uretildi (<!DOCTYPE + Risk:)" ($html -match '<!DOCTYPE' -and $html -match 'Risk:')
Check "7) HTML XSS-kacis (<script> kacirildi)" ($html -notmatch '<script>x</script>' -and $html -match '&lt;script&gt;')

$tmp = Join-Path $PSScriptRoot '_tmpreport'
try {
    $paths = Export-Report -Findings $fs -Scores $s -OutDir $tmp
    Check "8) JSON dosyasi yazildi" (Test-Path $paths.Json)
    Check "9) HTML dosyasi yazildi" (Test-Path $paths.Html)
    Check "10) JSON gecerli (parse)" ({ Get-Content $paths.Json -Raw | ConvertFrom-Json | Out-Null; $true }.Invoke()[0] -eq $true)
} finally {
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
}

Write-Host ""
$col = if($fail -eq 0){'Green'}else{'Red'}
Write-Host ("SONUC: $pass gecti, $fail kaldi") -ForegroundColor $col
