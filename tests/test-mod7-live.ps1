# Modul 7 CANLI dogrulama: baseline al -> gecici HKCU Run kaydi ekle -> yeniden
# tara -> "YENI + guvensiz" yakalanmali -> her seyi temizle. Geri donussuz iz birakmaz.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent          # ...\detector
. (Join-Path $det 'modules\Core.ps1')
. (Join-Path $det 'modules\Mod-Network.ps1')
. (Join-Path $det 'modules\Mod-Persistence.ps1')

$fake   = Join-Path $PSScriptRoot 'isthereanyone_fake.exe'   # dislanan klasor; AV quarantine etmez
$runKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$valName= 'IsThereAnyoneSelfTest'
$baseBak= $null
$basePath = Join-Path $det 'data\baseline.json'

try {
    Write-Host '[test] Imzasiz sahte exe derleniyor...' -ForegroundColor Yellow
    if (Test-Path $fake) { Remove-Item $fake -Force }
    Add-Type -TypeDefinition 'public class Q { public static void Main(){} }' -OutputAssembly $fake -OutputType ConsoleApplication

    # mevcut baseline'i yedekle (varsa)
    if (Test-Path $basePath) { $baseBak = Get-Content $basePath -Raw }

    Write-Host '[test] 1) Temiz baseline aliniyor (kayit eklenmeden once)...' -ForegroundColor Yellow
    Save-Baseline -Snapshot @(Get-PersistenceSnapshot)

    Write-Host '[test] 2) Gecici HKCU Run kaydi ekleniyor...' -ForegroundColor Yellow
    New-ItemProperty -Path $runKey -Name $valName -Value $fake -PropertyType String -Force | Out-Null

    Write-Host '[test] 3) Yeniden tarama (fark analizi)...' -ForegroundColor Yellow
    $base = Get-BaselineKeys
    $f = @(Invoke-PersistenceAnalysis -Snapshot @(Get-PersistenceSnapshot) -BaselineKeys $base)
    $mine = @($f | Where-Object { $_.Evidence['Name'] -like "*$valName*" })

    foreach ($x in $mine) { Write-Host ("   BULGU [{0}] {1} -> {2}" -f $x.Severity, $x.Title, $x.Detail) -ForegroundColor Green }
    $ok = (@($mine | Where-Object { $_.Severity -eq 'High' -and $_.Evidence['New'] -eq $true }).Count -ge 1)
    $col = if ($ok) { 'Green' } else { 'Red' }
    Write-Host ("[test] SONUC: YENI+guvensiz kalicilik yakalandi -> {0}" -f $(if($ok){'EVET (High)'}else{'HAYIR'})) -ForegroundColor $col
}
finally {
    Write-Host '[test] Temizlik...' -ForegroundColor DarkGray
    try { Remove-ItemProperty -Path $runKey -Name $valName -ErrorAction SilentlyContinue } catch {}
    if (Test-Path $fake) { Remove-Item $fake -Force -ErrorAction SilentlyContinue }
    # baseline'i eski haline getir (yoksa sil)
    if ($null -ne $baseBak) { Set-Content -LiteralPath $basePath -Value $baseBak -Encoding UTF8 }
    elseif (Test-Path $basePath) { Remove-Item $basePath -Force -ErrorAction SilentlyContinue }
    Write-Host '[test] Temiz (kayit/dosya/baseline eski haline dondu).' -ForegroundColor DarkGray
}
