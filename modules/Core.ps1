# ============================================================================
#  Core.ps1  -  IsThereAnyone ortak altyapisi
#  Bulgu (finding) modeli, onem puanlama, imza ve konum guven yardimcilari.
#  Her modul buradaki fonksiyonlari kullanir; tek kaynak = tutarli puanlama.
# ============================================================================
Set-StrictMode -Version Latest

# --- Onem seviyeleri ve sayisal agirliklari -------------------------------
# Her bulgunun bir agirligi var; sonra bunlari varlik (surec/baglanti) basina
# toplayip risk skoru cikaracagiz. Tek sinyal degil, sinyal TOPLAMI konusur.
$script:SeverityWeight = @{
    'Info'     = 0
    'Low'      = 10
    'Medium'   = 40
    'High'     = 70
    'Critical' = 100
}

function New-Finding {
    # Tum moduller bulgulari bu ortak sema ile uretir.
    param(
        [Parameter(Mandatory)][string]$Module,
        [Parameter(Mandatory)][ValidateSet('Info','Low','Medium','High','Critical')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [string]$Detail = '',
        [string]$Entity = '',
        [hashtable]$Evidence = @{},
        [string[]]$Mitre = @()
    )
    [pscustomobject]@{
        Time     = (Get-Date)
        Module   = $Module
        Severity = $Severity
        Weight   = $script:SeverityWeight[$Severity]
        Title    = $Title
        Detail   = $Detail
        Entity   = $Entity
        Evidence = $Evidence
        Mitre    = $Mitre
    }
}

# --- Konum guveni ----------------------------------------------------------
# Mantik: Windows ve Program Files altindan calisan imzali ikililer normaldir.
# Kullanicinin yazabildigi dizinlerden (AppData, Temp, Downloads, ProgramData,
# Public) calisan bir exe tek basina suclu degildir ama SUPHE katsayisini
# yukseltir - cunku zararli yazilim calisabilmek icin genelde oraya duser.
$script:UserWritablePatterns = @(
    '\\AppData\\',
    '\\Local\\Temp\\',
    '\\Windows\\Temp\\',
    '\\Temp\\',
    '\\Downloads\\',
    '\\Users\\Public\\',
    '\\Public\\',
    '\\ProgramData\\'
)

function Test-UserWritablePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    foreach ($pat in $script:UserWritablePatterns) {
        if ($Path -match $pat) { return $true }
    }
    return $false
}

# --- Imza (Authenticode) dogrulama ----------------------------------------
# Mantik: Imzali + gecerli + taninan yayinci = guven. Imzasiz veya gecersiz
# imza, ozellikle guvensiz konumla birleserek suphe uretir. Ayni exe'yi
# tekrar tekrar dogrulamamak icin yola gore onbellege aliyoruz (performans).
$script:SigCache = @{}

function Get-SignatureInfo {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return [pscustomobject]@{ Status='NoPath'; Signer=''; IsMicrosoft=$false; IsTrusted=$false }
    }
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }

    $info = [pscustomobject]@{ Status='Unknown'; Signer=''; IsMicrosoft=$false; IsTrusted=$false }
    if (-not (Test-Path -LiteralPath $Path)) {
        $info.Status = 'NoFile'
        $script:SigCache[$Path] = $info
        return $info
    }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $signer = ''
        if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
        $info = [pscustomobject]@{
            Status      = [string]$sig.Status
            Signer      = $signer
            IsMicrosoft = [bool]($signer -match 'O=Microsoft Corporation')
            IsTrusted   = [bool]($sig.Status -eq 'Valid')
        }
    } catch {
        $info = [pscustomobject]@{ Status='Error'; Signer=''; IsMicrosoft=$false; IsTrusted=$false }
    }
    $script:SigCache[$Path] = $info
    return $info
}

# --- Yonetici mi? ----------------------------------------------------------
# Bazi moduller (ETW, bazi surec yollari) tam kapsam icin admin ister.
function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# --- Kullanici bosta kalma suresi (saniye) --------------------------------
# Mantik: Kimse klavye/fareye dokunmazken CPU/GPU tam gaz calisiyorsa bu,
# arka planda madencilik icin guclu bir sinyaldir (oyun/render genelde kullanici
# aktifken olur). GetLastInputInfo son girdi anini verir; simdiki tick ile farki
# bosta gecen suredir. Tur bir kez derlenir (tekrar dot-source'ta yeniden derlenmez).
function Get-IdleSeconds {
    if (-not ([System.Management.Automation.PSTypeName]'IsThereAnyone.NativeIdle').Type) {
        Add-Type -Namespace IsThereAnyone -Name NativeIdle -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);
[StructLayout(LayoutKind.Sequential)] public struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
public static double GetIdle() {
    LASTINPUTINFO lii = new LASTINPUTINFO();
    lii.cbSize = (uint)Marshal.SizeOf(lii);
    if (!GetLastInputInfo(ref lii)) { return 0; }
    uint tick = (uint)Environment.TickCount;
    return (tick - lii.dwTime) / 1000.0;
}
'@ -ErrorAction SilentlyContinue
    }
    try { return [double][IsThereAnyone.NativeIdle]::GetIdle() } catch { return 0.0 }
}

# --- Guven seviyesi (uc durumlu) ------------------------------------------
# ONEMLI AYRIM: "gercekten imzasiz" != "inceleyemedim". Admin olmadan bazi
# SYSTEM/baska-kullanici surecilerinin yolu okunamaz (Status='NoPath') ve
# bunu "guvensiz" saymak yanlis pozitif uretir. Bu yuzden:
#   Trusted   : gecerli imza
#   Untrusted : dosya okundu ve imza GERCEKTEN kotu (NotSigned/HashMismatch...)
#   Unknown   : yol/dosya okunamadi ya da hata - yetki eksik / belirsiz, SUCLAMA YOK
$script:BadSigStatuses = @('NotSigned','HashMismatch','NotTrusted','UnknownError','NotSupportedFileFormat','Incompatible')

function Get-TrustLevel {
    param($SigInfo)
    if ($null -eq $SigInfo) { return 'Unknown' }
    if ($SigInfo.IsTrusted) { return 'Trusted' }
    if ($script:BadSigStatuses -contains $SigInfo.Status) { return 'Untrusted' }
    return 'Unknown'
}

# --- Uzak adres siniflandirma ---------------------------------------------
# Mantik: Bir baglanti "disariya" mi gidiyor anlamak icin IP'yi siniflariz.
# Loopback (kendisi), Private (ev/is agi - RFC1918), LinkLocal, Multicast =
# ic/zararsiz. Public = gercek internet; exfil/C2 analizinin odagi budur.
function Get-AddressClass {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return 'Unknown' }
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$addr)) { return 'Unknown' }
    if ([System.Net.IPAddress]::IsLoopback($addr)) { return 'Loopback' }
    $bytes = $addr.GetAddressBytes()

    if ($addr.AddressFamily -eq 'InterNetwork') {
        # --- IPv4 ---
        $b0 = [int]$bytes[0]; $b1 = [int]$bytes[1]
        if ($b0 -eq 0)   { return 'Unspecified' }              # 0.0.0.0
        if ($b0 -eq 10)  { return 'Private' }                  # 10/8
        if ($b0 -eq 172 -and $b1 -ge 16 -and $b1 -le 31) { return 'Private' }  # 172.16/12
        if ($b0 -eq 192 -and $b1 -eq 168) { return 'Private' } # 192.168/16
        if ($b0 -eq 169 -and $b1 -eq 254) { return 'LinkLocal' }
        if ($b0 -ge 224 -and $b0 -le 239) { return 'Multicast' }
        return 'Public'
    }
    else {
        # --- IPv6 ---
        if ($Ip -eq '::') { return 'Unspecified' }
        if ($addr.IsIPv6LinkLocal)  { return 'LinkLocal' }
        if ($addr.IsIPv6Multicast)  { return 'Multicast' }
        if (([int]$bytes[0] -band 0xFE) -eq 0xFC) { return 'Private' }  # ULA fc00::/7
        return 'Public'
    }
}
