# Modul 9 birim testi: DNS tunneling analizi. Sentetik adlar; ag/disk yok.
$ErrorActionPreference = 'Stop'
$det = Split-Path $PSScriptRoot -Parent
. (Join-Path $det 'modules\Core.ps1'); . (Join-Path $det 'modules\Mod-Dns.ps1')

$pass=0; $fail=0
function Check($name,$cond){ if($cond){$script:pass++;Write-Host "[GECTI] $name" -ForegroundColor Green}else{$script:fail++;Write-Host "[KALDI] $name" -ForegroundColor Red} }

# Entropi ve parent yardimcilari
Check "E1) entropi('aaaa')=0"        ([math]::Abs((Get-ShannonEntropy 'aaaa')) -lt 0.001)
Check "E2) entropi('abcd')=2"        ([math]::Abs((Get-ShannonEntropy 'abcd') - 2.0) -lt 0.001)
Check "P1) parent(a.b.example.com)=example.com" ((Get-ParentDomain 'a.b.example.com') -eq 'example.com')
Check "P2) parent(x.site.com.tr)=site.com.tr"   ((Get-ParentDomain 'x.site.com.tr') -eq 'site.com.tr')

function Hex($n){ $s=''; while($s.Length -lt $n){ $s += [Guid]::NewGuid().ToString('N') }; return $s.Substring(0,$n) }

$names = New-Object System.Collections.Generic.List[string]
# 1) Tunneling: 20 farkli 40-hex alt-alan -> evil.com
1..20 | ForEach-Object { $names.Add("$(Hex 40).tunnel.evil.com") }
# 2) Normal kisa: google.com
$names.Add('www.google.com'); $names.Add('mail.google.com'); $names.Add('accounts.google.com')
# 3) CDN: cok ama kisa/dusuk-entropi -> cdn-provider.com
1..20 | ForEach-Object { $names.Add("node$_.cdn-provider.com") }
# 4) Tekil cok uzun -> attacker.net
$names.Add("$(Hex 50).data.attacker.net")

$f = @(Invoke-DnsAnalysis -Names @($names))
function Sev($parent){ $x=@($f|Where-Object{$_.Evidence['Parent'] -eq $parent}); if($x.Count){$x[0].Severity}else{'-'} }

Check "1) tunnel (20x40hex) evil.com -> High"       ((Sev 'evil.com') -eq 'High')
Check "2) normal google.com -> yok"                 ((Sev 'google.com') -eq '-')
Check "3) CDN cok-ama-kisa -> yok (fan-out FP yok)" ((Sev 'cdn-provider.com') -eq '-')
Check "4) tekil uzun attacker.net -> Medium"        ((Sev 'attacker.net') -eq 'Medium')

Write-Host ""
$col = if($fail -eq 0){'Green'}else{'Red'}
Write-Host ("SONUC: $pass gecti, $fail kaldi") -ForegroundColor $col
