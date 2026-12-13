# ============================================================================
#  Mod-Report.ps1  -  Risk puanlama + rapor ciktisi  (MODUL 10)
#
#  AMAC: Tum modullerin bulgularini VARLIK basina (surec/host/domain) risk
#  skoruna cevirir ve paylasilabilir HTML + makine-okunur JSON rapor uretir.
#
#  Skorlama: cok sayida dusuk bulgu tek bir kritigi golgelmesin diye
#  skor = (en yuksek agirlik) + 0.25*(diger agirliklar toplami), 100'de sinirli.
#
#  Parcalar:
#   Get-RiskBand / Get-RiskScores -> SAF puanlama (test edilebilir)
#   ConvertTo-ReportHtml          -> self-contained HTML uretir
#   Export-Report                 -> HTML+JSON dosyalarini yazar
# ============================================================================

function Get-RiskBand {
    param([double]$Score)
    if ($Score -ge 90) { return 'Kritik' }
    elseif ($Score -ge 70) { return 'Yuksek' }
    elseif ($Score -ge 40) { return 'Orta' }
    elseif ($Score -ge 1)  { return 'Dusuk' }
    else { return 'Temiz' }
}

function Get-RiskScores {
    param($Findings)
    # NOT: @($listNesnesi) bu ortamda "tur uyusmazligi" atar; pipe ile acilir.
    # Bu yuzden normalize ederken DOGRUDAN @($Findings) YAPMA, pipe kullan.
    $items = @($Findings | ForEach-Object { $_ })

    $byEntity = @{}
    foreach ($f in $items) {
        $e = if ([string]::IsNullOrWhiteSpace($f.Entity)) { '(genel)' } else { [string]$f.Entity }
        if (-not $byEntity.ContainsKey($e)) { $byEntity[$e] = New-Object System.Collections.Generic.List[object] }
        $byEntity[$e].Add($f)
    }

    $entities = New-Object System.Collections.Generic.List[object]
    foreach ($e in $byEntity.Keys) {
        $fs = $byEntity[$e]
        $weights = @($fs | ForEach-Object { [double]$_.Weight } | Sort-Object -Descending)
        $max = if ($weights.Count -gt 0) { $weights[0] } else { 0 }
        $rest = 0.0
        for ($i = 1; $i -lt $weights.Count; $i++) { $rest += $weights[$i] }
        $score = [math]::Min(100, $max + 0.25 * $rest)
        $top = (@($fs | Sort-Object Weight -Descending)[0]).Severity
        $entities.Add([pscustomobject]@{
            Entity = $e; Score = [math]::Round($score); Count = $fs.Count
            TopSeverity = $top; Band = (Get-RiskBand $score)
        })
    }
    $entitiesSorted = @($entities | Sort-Object Score -Descending)
    $overall = if ($entitiesSorted.Count -gt 0) { $entitiesSorted[0].Score } else { 0 }

    return [pscustomobject]@{
        Overall = $overall; Band = (Get-RiskBand $overall)
        Entities = $entitiesSorted; TotalFindings = $items.Count
    }
}

function ConvertTo-HtmlText {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return $Text.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;')
}

function ConvertTo-ReportHtml {
    param($Findings, $Scores)

    $sevColor = @{ 'Critical'='#b00020'; 'High'='#d32f2f'; 'Medium'='#f9a825'; 'Low'='#9e9e9e'; 'Info'='#607d8b' }
    $bandColor = @{ 'Kritik'='#b00020'; 'Yuksek'='#d32f2f'; 'Orta'='#f9a825'; 'Dusuk'='#9e9e9e'; 'Temiz'='#2e7d32' }
    $oc = $bandColor[$Scores.Band]; if (-not $oc) { $oc = '#607d8b' }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<title>IsThereAnyone Raporu</title><style>')
    [void]$sb.AppendLine('body{font-family:Segoe UI,Arial,sans-serif;background:#121417;color:#e0e0e0;margin:0;padding:24px}')
    [void]$sb.AppendLine('h1{margin:0 0 4px}.sub{color:#8a8a8a;margin-bottom:20px}')
    [void]$sb.AppendLine('.score{display:inline-block;padding:16px 28px;border-radius:12px;font-size:28px;font-weight:700;color:#fff}')
    [void]$sb.AppendLine('table{width:100%;border-collapse:collapse;margin:18px 0}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #2a2e33;font-size:13px}')
    [void]$sb.AppendLine('th{color:#9aa0a6;font-weight:600}.badge{padding:2px 8px;border-radius:6px;color:#fff;font-size:11px;font-weight:700}')
    [void]$sb.AppendLine('.sec{margin-top:28px;font-size:18px;border-left:4px solid #4a90d9;padding-left:10px}')
    [void]$sb.AppendLine('.det{color:#9aa0a6;font-size:12px}</style></head><body>')

    [void]$sb.AppendLine('<h1>IsThereAnyone - Blue Team Raporu</h1>')
    [void]$sb.AppendLine(('<div class="sub">{0} · {1} · Toplam bulgu: {2}</div>' -f `
        (ConvertTo-HtmlText $env:COMPUTERNAME), (Get-Date -Format 'yyyy-MM-dd HH:mm'), $Scores.TotalFindings))
    [void]$sb.AppendLine(('<div class="score" style="background:{0}">Risk: {1}/100 - {2}</div>' -f $oc, $Scores.Overall, $Scores.Band))

    # Varlik tablosu
    [void]$sb.AppendLine('<div class="sec">Varliklara gore risk</div><table>')
    [void]$sb.AppendLine('<tr><th>Varlik</th><th>Skor</th><th>Bant</th><th>Bulgu</th><th>En yuksek</th></tr>')
    foreach ($e in @($Scores.Entities)) {
        $bc = $bandColor[$e.Band]; if (-not $bc) { $bc = '#607d8b' }
        [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td><td><span class="badge" style="background:{2}">{3}</span></td><td>{4}</td><td>{5}</td></tr>' -f `
            (ConvertTo-HtmlText $e.Entity), $e.Score, $bc, $e.Band, $e.Count, $e.TopSeverity))
    }
    [void]$sb.AppendLine('</table>')

    # Bulgular (siddete gore)
    [void]$sb.AppendLine('<div class="sec">Bulgular</div><table>')
    [void]$sb.AppendLine('<tr><th>Siddet</th><th>Modul</th><th>Baslik</th><th>Ayrinti</th></tr>')
    foreach ($f in @($Findings | Sort-Object Weight -Descending)) {
        $c = $sevColor[$f.Severity]; if (-not $c) { $c = '#607d8b' }
        [void]$sb.AppendLine(('<tr><td><span class="badge" style="background:{0}">{1}</span></td><td>{2}</td><td>{3}</td><td class="det">{4}</td></tr>' -f `
            $c, $f.Severity, (ConvertTo-HtmlText $f.Module), (ConvertTo-HtmlText $f.Title), (ConvertTo-HtmlText $f.Detail)))
    }
    [void]$sb.AppendLine('</table>')
    [void]$sb.AppendLine('<div class="sub" style="margin-top:24px">IsThereAnyone savunma amacli tespit aracidir. Bulgular ipucudur, kesin hukum degil.</div>')
    [void]$sb.AppendLine('</body></html>')
    return $sb.ToString()
}

function Export-Report {
    param($Findings, $Scores, [string]$OutDir)
    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $jsonPath = Join-Path $OutDir "rapor_$ts.json"
    $htmlPath = Join-Path $OutDir "rapor_$ts.html"

    $payload = [pscustomobject]@{
        Meta = [pscustomobject]@{ Machine=$env:COMPUTERNAME; User=$env:USERNAME; Time=(Get-Date).ToString('o') }
        Scores = $Scores
        Findings = @($Findings | ForEach-Object { $_ })
    }
    $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    (ConvertTo-ReportHtml -Findings $Findings -Scores $Scores) | Set-Content -LiteralPath $htmlPath -Encoding UTF8
    return [pscustomobject]@{ Json=$jsonPath; Html=$htmlPath }
}
