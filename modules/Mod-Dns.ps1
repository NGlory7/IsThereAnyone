# ============================================================================
#  Mod-Dns.ps1  -  DNS tunneling tespiti  (MODUL 9)
#
#  AMAC: Saldirgan veriyi DNS sorgularinin alt-alan adlarina gomup kendi
#  domainine sorgulayarak gizlice sizdirabilir (53/DNS genelde aciktir).
#  Imzalar: (1) tek ana domaine cok sayida FARKLI alt-alan (fan-out),
#  (2) UZUN ve YUKSEK-ENTROPILI alt-alan etiketleri (kodlanmis veri).
#
#  VERI KAYNAGI (durust sinir): Get-DnsClientCache - o an onbellekteki cozulmus
#  adlar. Bagimliliksiz, admin'siz. SINIR: sadece onbellektekiler (TTL kadar);
#  zaman icindeki tum sorgu hacmini gormez. Tam gecmis icin ETW/Operational log
#  (admin) opsiyonel katman olarak eklenebilir.
#
#  Parcalar:
#   Get-ShannonEntropy / Get-ParentDomain -> yardimcilar
#   Invoke-DnsAnalysis -> SAF analiz (adlar -> bulgu)
#   Invoke-DnsModule   -> canli (onbellekten besler)
# ============================================================================

# Iki seviyeli ulke TLD'leri (parent domain tahminini duzeltmek icin kucuk liste)
$script:TwoLevelTlds = @('co.uk','org.uk','gov.uk','ac.uk','com.tr','org.tr','gov.tr','net.tr','edu.tr',
                         'co.jp','com.au','com.br','co.in','com.cn','co.kr','com.mx')

function Get-ShannonEntropy {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return 0.0 }
    $freq = @{}
    foreach ($ch in $Text.ToCharArray()) {
        if ($freq.ContainsKey($ch)) { $freq[$ch] = $freq[$ch] + 1 } else { $freq[$ch] = 1 }
    }
    $len = [double]$Text.Length
    $e = 0.0
    foreach ($k in $freq.Keys) {
        $p = $freq[$k] / $len
        $e -= $p * [math]::Log($p, 2)
    }
    return $e
}

function Get-ParentDomain {
    param([string]$Fqdn)
    $f = $Fqdn.TrimEnd('.').ToLowerInvariant()
    $parts = $f.Split('.')
    if ($parts.Count -le 2) { return $f }
    $lastTwo = ($parts[-2..-1]) -join '.'
    if (($script:TwoLevelTlds -contains $lastTwo) -and $parts.Count -ge 3) {
        return ($parts[-3..-1]) -join '.'
    }
    return $lastTwo
}

# --- Analiz (SAF fonksiyon) -----------------------------------------------
function Invoke-DnsAnalysis {
    param(
        [string[]]$Names,
        [int]$MinSubdomains = 15,
        [double]$MinAvgLen  = 18,
        [double]$MinEntropy = 3.5,
        [int]$SingleLabelLen = 40
    )
    $findings = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Names) { return $findings }

    # Ana domaine gore grupla; her grupta farkli alt-alanlari topla
    $byParent = @{}   # parent -> hashtable(sub->true)
    foreach ($n in @($Names)) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $name = $n.TrimEnd('.').ToLowerInvariant()
        $parent = Get-ParentDomain -Fqdn $name
        if ($name.Length -le $parent.Length) { continue }   # alt-alan yok
        $sub = $name.Substring(0, $name.Length - $parent.Length).TrimEnd('.')
        if ([string]::IsNullOrWhiteSpace($sub)) { continue }
        if (-not $byParent.ContainsKey($parent)) { $byParent[$parent] = @{} }
        $byParent[$parent][$sub] = $true
    }

    foreach ($parent in $byParent.Keys) {
        $subs = @($byParent[$parent].Keys)
        $fanout = $subs.Count
        $sumLen = 0.0; $maxLen = 0; $maxEnt = 0.0
        foreach ($s in $subs) {
            $sumLen += $s.Length
            if ($s.Length -gt $maxLen) { $maxLen = $s.Length }
            $ent = Get-ShannonEntropy -Text $s
            if ($ent -gt $maxEnt) { $maxEnt = $ent }
        }
        $avgLen = if ($fanout -gt 0) { $sumLen / $fanout } else { 0 }

        # 1) Fan-out tabanli tunnel: cok sayida alt-alan + uzun/entropili
        if ($fanout -ge $MinSubdomains -and ($avgLen -ge $MinAvgLen -or $maxEnt -ge $MinEntropy)) {
            $findings.Add((New-Finding -Module 'DNS' -Severity 'High' `
                -Title "Olasi DNS tunneling: $parent" `
                -Detail ("{0} farkli alt-alan; ort uzunluk {1:N0}, maks entropi {2:N2}. Kodlanmis veri sizdirma olabilir." -f $fanout, $avgLen, $maxEnt) `
                -Entity $parent `
                -Evidence @{ Parent=$parent; Fanout=$fanout; AvgLen=[math]::Round($avgLen,1); MaxEntropy=[math]::Round($maxEnt,2) } `
                -Mitre @('T1071.004','T1048')))
        }
        # 2) Tekil cok uzun + yuksek entropili etiket (dusuk fan-out olsa da)
        elseif ($maxLen -ge $SingleLabelLen -and $maxEnt -ge $MinEntropy) {
            $findings.Add((New-Finding -Module 'DNS' -Severity 'Medium' `
                -Title "Supheli uzun DNS alt-alani: $parent" `
                -Detail ("En uzun alt-alan {0} karakter, entropi {1:N2}. Kodlanmis tek-seferlik sorgu olabilir." -f $maxLen, $maxEnt) `
                -Entity $parent `
                -Evidence @{ Parent=$parent; MaxLen=$maxLen; MaxEntropy=[math]::Round($maxEnt,2) } `
                -Mitre @('T1071.004','T1048')))
        }
    }
    return $findings
}

# --- Canli ---------------------------------------------------------------
function Get-DnsNames {
    try { $cache = @(Get-DnsClientCache -ErrorAction Stop) }
    catch { return @() }
    return @($cache | ForEach-Object { $_.Entry } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Invoke-DnsModule {
    [CmdletBinding()]
    param()
    $names = @(Get-DnsNames)
    if ($names.Count -eq 0) {
        Write-Host "    (not: DNS onbellegi bos/okunamadi; bu katman yalnizca onbellekteki adlari gorur)" -ForegroundColor DarkYellow
    }
    return (Invoke-DnsAnalysis -Names $names)
}
