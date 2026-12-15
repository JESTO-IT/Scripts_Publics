#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Controle en LECTURE SEULE de trois failles IIS de decembre 2026 sur un serveur Windows :
    NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705) et contournement de chemin IIS
    (CVE-2026-105519).

.DESCRIPTION
    A lancer une fois, dans une console PowerShell ouverte en administrateur. Le script ne modifie
    rien sur le serveur : seul le dossier de rapport est cree.

    1. Correctifs
       - NemesIIS     : version de chaque copie de System.Web.dll (disque et GAC, v2 et v4) comparee
                        aux versions corrigees du 08/12/2026. Une seule copie en retard suffit.
       - iis2bleed    : build Windows (UBR) compare au build corrige du 08/12/2026, KB presents.
       - CVE-2026-105519 : build Windows (UBR) compare au build de la mise a jour hors bande du
                        10/12/2026 (cumulative, elle corrige aussi iis2bleed), KB et hotpatch presents.
       - Redemarrage en attente : un KB installe sans redemarrage ne protege pas.
    2. Exposition : IIS, ASP.NET, sites et liaisons, HTTPS, HTTP/2 et HTTP/3 (registre http.sys),
       noms courts 8.3, machineKey explicites, authentification Forms avec regles d'acces.
    3. Journaux IIS et HTTPERR : motifs NemesIIS, user-agents d'exploitation, IP publiees, noms de
       web shells, recherche de machineKey, sequences iis2bleed (404 sur nom 8.3 puis 206) et
       contournement de chemin (refus puis 200 sur une variante du meme chemin).
    4. Journaux Windows : erreurs ASP.NET, echecs ViewState (1316), plantages bugcheck 0x3B / 0x12E,
       services installes, comptes crees, demarrages PowerShell (400, commandes encodees decodees),
       blocs de script PowerShell (4104), modifications Defender (5007), telechargements BITS,
       et, s'ils existent, audit 4688 et Sysmon pour les processus lances par w3wp.exe.
    5. Fichiers : web shells dans toutes les racines web (contenu analyse, quelle que soit la date),
       fichiers et dossiers deposes connus, empreintes SHA-256 publiees, cache de compilation
       ASP.NET, cache d'URL de certutil.
    6. Persistance : cles Run, dossiers Demarrage, taches planifiees, services, abonnements WMI,
       comptes svc_iis*, exclusions Defender.
    7. Instantane : processus lances par w3wp.exe, connexions et cache DNS vers les indicateurs publies.

    Indicateurs consolides le 11/12/2026 a partir des publications de Microsoft, CERT-EU, Huntress,
    Field Effect, Bitdefender, Rapid7, Elastic Security Labs, Cynet, Blackpoint, ThreatDefence et
    des chercheurs d'iis2bleed. Les builds et KB viennent de ces publications : a confirmer sur le
    Security Update Guide de Microsoft.

    Limites : sans EDR, Sysmon ni audit 4688, l'historique complet des processus lances par IIS
    n'existe pas ; le code execute uniquement en memoire ne laisse pas de fichier. Un resultat vide
    n'est donc pas une preuve d'absence de compromission. Les journaux IIS enregistrent les chemins
    decodes : certaines variantes encodees ne sont visibles que dans les journaux d'un proxy ou WAF.

.PARAMETER Since
    Date de debut de la recherche, au format AAAA-MM-JJ. Par defaut 2026-12-01.

.PARAMETER OutputFolder
    Dossier racine du rapport. Par defaut C:\Temp\IIS-Dec2026.

.PARAMETER MaxDisplay
    Nombre maximal de lignes de journaux IIS affichees (toutes sont dans le CSV).

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Check-IIS-Dec2026.ps1

.NOTES
    Version : 2.1 - 2026-12-15 (v2.1 : reduction des faux positifs - le handler suspect n'est plus
              cherche dans les web.config du framework (.ashx/SimpleHandlerFactory par defaut) ; les
              scanners de traversee /.../ ne sont plus etiquetes NemesIIS ; binaires signes Microsoft
              et dossier bin\roslyn exclus ; archives .zip/.tar en INFO ; fichiers d'application modifies
              regroupes en une ligne ; connexions sortantes de w3wp vers un port base de donnees ignorees.)
    Version : 2.0 - 2026-12-15 (v2.0 : indicateurs consolides au 14/12 - Field Effect, watchTowr,
              Huntress, Elastic ; web shells default_jsbg.ashx, sh.aspx et App_Web compiles ; handler
              .q7x et en-tete X-Correlation-ID dans web.config ; marqueur NEMESIIS-RCE fractionne ;
              comptes svc32, services zc<chiffres>, ruches zcj_*.hiv. v1.1 : copies de System.Web.dll
              regroupees par famille. v1.0 : heure d'installation des correctifs, dates des DLL.)
    Auteur  : Jesto Informatique
    Contexte : serveur Windows, Windows PowerShell 5.1 ou PowerShell 7, administrateur requis.
              Fichier 100 % ASCII (messages sans accents) pour rester lisible quel que soit l'encodage.
#>

[CmdletBinding()]
param(
    [string]$Since = '2026-12-01',
    [string]$OutputFolder = 'C:\Temp\IIS-Dec2026',
    [int]$MaxDisplay = 40
)

$ErrorActionPreference = 'Continue'
$scriptVersion = '2.1'
$sinceDate = [datetime]::ParseExact($Since, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
$runStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportFolder = Join-Path -Path $OutputFolder -ChildPath ("{0}-{1}" -f $env:COMPUTERNAME, $runStamp)
if (-not (Test-Path -Path $reportFolder)) { New-Item -Path $reportFolder -ItemType Directory -Force | Out-Null }

Write-Host "Failles IIS de decembre 2026 (NemesIIS, iis2bleed, CVE-2026-105519) - controle en lecture seule sur $env:COMPUTERNAME depuis le $Since ..." -ForegroundColor Cyan
Write-Host "Analyse en cours (plusieurs minutes possibles), le resultat complet s'affichera a la fin." -ForegroundColor Cyan

# =============================================================================================
# Outils
# =============================================================================================
$findings = New-Object System.Collections.ArrayList
$coverage = New-Object System.Collections.ArrayList
$info = [ordered]@{}
$verdicts = [ordered]@{}

function Add-Finding {
    param([string]$Severity, [string]$Category, [string]$Detail, [string]$Path = '')
    [void]$findings.Add([PSCustomObject]@{ Severite = $Severity; Categorie = $Category; Detail = $Detail; Chemin = $Path })
}
function Add-Coverage {
    param([string]$Text)
    [void]$coverage.Add($Text)
}
function Get-SharedLines {
    # Lit un fichier meme s'il est ouvert en ecriture (journaux IIS en cours)
    param([string]$Path)
    $stream = $null
    $reader = $null
    try {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
        while ($null -ne ($line = $reader.ReadLine())) { $line }
    } finally {
        if ($reader) { $reader.Dispose() }
        if ($stream) { $stream.Dispose() }
    }
}
function Get-SharedText {
    param([string]$Path, [int]$MaxBytes = 2MB)
    try {
        $fileInfo = Get-Item -Path $Path -ErrorAction Stop
        if ($fileInfo.Length -gt $MaxBytes) { return $null }
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $reader = New-Object System.IO.StreamReader($stream, $true)
            return $reader.ReadToEnd()
        } finally {
            $stream.Dispose()
        }
    } catch {
        return $null
    }
}
function Test-VersionAtLeast {
    param([string]$Actual, [string]$Expected)
    try { return ([version]$Actual -ge [version]$Expected) } catch { return $false }
}
function Get-CleanFileVersion {
    param([string]$Path)
    if (-not (Test-Path -Path $Path)) { return $null }
    $versionInfo = (Get-Item -Path $Path -ErrorAction SilentlyContinue).VersionInfo
    $raw = $versionInfo.FileVersion
    if ($raw -match '^(\d+\.\d+\.\d+\.\d+)') { return $Matches[1] }
    if ($versionInfo.FileMajorPart -ne $null) { return ("{0}.{1}.{2}.{3}" -f $versionInfo.FileMajorPart, $versionInfo.FileMinorPart, $versionInfo.FileBuildPart, $versionInfo.FilePrivatePart) }
    return $raw
}
function Get-EventsSafe {
    # Lecture d'un journal Windows ; renvoie un tableau (vide si aucun evenement) et note la couverture
    param([hashtable]$Filter, [string]$Label, [int]$MaxEvents = 20000, [string]$LogName = '', [string]$XPath = '')
    try {
        if ($XPath) {
            $events = @(Get-WinEvent -LogName $LogName -FilterXPath $XPath -MaxEvents $MaxEvents -ErrorAction Stop)
        } else {
            $events = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop)
        }
        Add-Coverage ("{0} : {1} evenement(s) lu(s)." -f $Label, $events.Count)
        return ,$events
    } catch {
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') {
            Add-Coverage "$Label : aucun evenement sur la periode."
        } elseif ($_.FullyQualifiedErrorId -match 'NoMatchingLogsFound|LogNotFound') {
            Add-Coverage "$Label : journal absent ou desactive."
        } else {
            Add-Coverage "$Label : non lu ($($_.Exception.Message))."
        }
        return ,@()
    }
}
function Get-ShortText {
    param([string]$Text, [int]$Max = 220)
    if (-not $Text) { return '' }
    $flat = ($Text -replace '\s+', ' ').Trim()
    if ($flat.Length -gt $Max) { return $flat.Substring(0, $Max) + '...' }
    return $flat
}

# =============================================================================================
# Indicateurs publies (consolides le 11/12/2026)
# =============================================================================================
$iocIps = @(
    # Sources d'exploitation et scanners (Blackpoint, Rapid7, Bitdefender, ThreatDefence)
    '203.55.81.2', '38.99.82.151', '23.154.136.177', '38.91.106.5', '38.114.123.5', '38.107.226.234',
    '67.220.72.79', '169.197.142.15', '38.114.120.119', '38.143.66.60', '38.75.137.171', '38.91.106.108',
    '38.91.107.112', '23.166.88.28', '23.166.88.129', '23.166.88.228', '67.220.7.79', '67.220.73.34',
    '67.220.85.202', '68.168.29.21', '68.168.29.23', '68.164.5.119', '91.224.92.155', '211.167.49.15',
    '104.248.167.239', '64.227.29.56', '149.71.98.81', '177.72.161.228',
    # Hebergement de charges, C2, mineurs (Huntress, Field Effect, Bitdefender, Elastic, Cynet)
    '149.104.111.71', '149.104.111.81', '149.104.83.63', '130.94.109.54', '38.33.137.165', '38.33.137.163',
    '38.33.137.145', '38.33.129.162', '38.33.135.99', '212.83.162.37', '179.43.175.22', '45.248.9.172',
    '45.86.68.64', '129.226.91.205', '38.102.85.181', '45.39.198.18', '132.243.175.158', '149.56.17.168',
    '134.255.225.217', '180.71.194.241', '38.242.137.130', '59.96.60.100', '104.243.43.115', '182.255.88.100',
    '177.231.251.14', '130.12.182.25', '186.240.199.73', '69.48.229.90', '144.208.127.163', '162.35.108.23',
    '2.57.122.129', '172.105.169.125', '154.66.106.155', '91.92.43.233', '104.223.123.137',
    # Ajouts consolides au 14/12 (Field Effect, watchTowr) : hotes de charge, C2, infrastructure
    '179.43.140.215', '144.31.6.10', '172.245.80.44', '198.200.58.21', '198.46.87.192', '162.243.23.150',
    '160.30.50.119', '146.19.49.222', '167.150.100.93', '170.231.239.86', '206.189.117.150', '176.111.224.22',
    '107.172.10.154', '168.232.86.184', '185.93.68.89', '176.120.22.147', '156.246.93.111', '23.166.88.6',
    # Scanners nemesiis-go (DigitalOcean) et outils NemesIIS sans exploitation
    '64.227.72.63', '165.22.200.180', '188.166.120.117', '178.62.234.98', '167.71.76.59', '178.128.246.176',
    '178.128.254.135', '159.223.230.42', '68.183.1.199', '188.166.51.155', '178.128.255.164', '167.71.66.220',
    '167.99.45.48', '178.62.233.225', '167.86.122.185', '5.189.159.37', '103.94.227.35', '43.133.180.96',
    '195.178.110.106', '154.201.91.13', '45.248.159.181', '132.243.219.70', '85.155.15.137', '202.162.101.218',
    '191.217.215.31'
)
$iocIpSet = @{}
foreach ($ip in $iocIps) { $iocIpSet[$ip] = $true }
$iocIpRegexPart = ($iocIps | ForEach-Object { [regex]::Escape($_) }) -join '|'

$iocDomains = @(
    'kaquanhao.oss-cn-hongkong.aliyuncs.com', 'td-pool-01.f1push-eino.workers.dev', 'c05.45-39-198-18.sslip.io',
    '888317.xyz', 'gulf.moneroocean.stream', 'moneroocean.stream', 'xmr-eu1.nanopool.org', 'localaiphotoshop.com',
    'near-copper-alligator.myfilebase.com', 'un.info.np', 'docushare.b-cdn.net', '179.43.175.22.nip.io',
    'foxxdentalpbx.mtechli.com', 'pub-9156483da38d45109355f96a7ae12cc1.r2.dev',
    '179.43.140.215.nip.io', 'f1push-eino.workers.dev'
)
$iocDomainRegexPart = ($iocDomains | ForEach-Object { [regex]::Escape($_) }) -join '|'

# Marqueurs et noms vus dans les commandes, scripts et sorties des attaquants
$iocTextRegex = New-Object System.Text.RegularExpressions.Regex(
    ('NEMESIIS|ENDNMSS|ARTEX-|HELLO_PS|ZCANARY|MARKEROK|__NO_WEBCONFIG__|\bNMT\d+-\d+-\d\b|\bHG[0-9a-f]{8}\b|Wmdrb|Jzoxe|RMSpQ|avkiller|v8agent|winhost\.exe|nm-helper|netsrv\.exe|tesst\.json|FinalNimAgent|GodPotato|Invoke-ConPtyShell|EfsRuntime\.cs|recovery-stage|Administrator_svc|/Swagger/(Display|Define|Activate|Demonstrate)/|filebin\.net/nemesiis|ValidationKeyInternal|DecryptionKeyInternal|default_jsbg|X-Correlation-ID|poc_nemesiis_rce|\bkh_(of|ef)[0-9a-z]*|zcj_sam|zcj_sys|suFvKXWtWck|\bsvc_iis[0-9a-f]{6}\b|\bsvc32\b|\bhwmjob\b|\bSysSh2\b|pdbehhhxzp|\bZV7HqjIjz5\b|\b1hu1\.exe|\bwx\.exe|Online\.dll|\bzc\d{14,}\b|WinComponent|WinWatchdog|' + $iocDomainRegexPart + '|' + $iocIpRegexPart),
    [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')

$downloadCradleRegex = '(?i)DownloadString|DownloadFile|DownloadData|Net\.WebClient|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Start-BitsTransfer|certutil[^|]*-urlcache|FromBase64String'
$execRegex = '(?i)\biex\b|Invoke-Expression|\.Invoke\(|Start-Process|Reflection\.Assembly'

$iocHashes = @{
    '92E0EF107B8F1091B57D552075417D246CB2ECE5ABEF48C85DA58D63C4BB7BBD' = 'script x (chargeur, telecharge nw.exe)'
    'F004643FE2538EAE4051661E0A567498D46C81C934BF0E0A8EA2ED454E39CC41' = 'nw.exe (TDGate / relais mineur)'
    '848B00A1917641C94C516F7DF6F76CD15430067227FDCB8DBEFB75645C8F2259' = 'cve.exe'
    '64E12790CE9C2034A88F5AB07BBCE5FF7F44A0709E06B908A52DF239B0AB8CDB' = 'WINMM.dll (side-loading, variante E)'
    '9783CDD475C54EC21A035B5035C80329FA14BE830C71C7C133DE06ED98AD86D8' = 'zoom.exe detourne (variante E)'
    '42F6AD2519861FA5A4B95EC8BEBC6F37C600C6F68ACCCB1410E0BECF990603C7' = 'zoom.exe detourne (Elastic)'
    'A976F0D51770B827DC18A34203D5553D09C95834183E8A614B648CE5F8963E01' = 'config_oegzvp.tmp (variante E)'
    '0C1ABD84493B0F6B8599C643FDFA448C3F48B50035F2DF16E09F4D1F803E39B7' = 'rancongiciel Mallox (svchost.XXXXX.exe)'
    '56813D5B3E613D332CB471B1A777C111A87CB16BFA568A23B639F7BC16B17666' = 'dropper nvm.exe'
    '1A7E72BA208A6BF250530FF5B7796FDA7AA23FB7DB9DDCDE0F894675B48529C0' = 'recovery-stage.ps1'
    '1E2D3265E4B6EB47F79A5B0AA7C81E809AECE78F302B328054DCE44BE4E11E96' = 'Administrator_svc.ps1'
    '3759C83512FB5E5012177285393A5DDCC3B221CA426373DA997D5DD7DC029ADB' = 'script batch f (installe le mineur netsrv)'
    '5CA0E85CCAE777EE3E0FFCF3588BC7FE03229753F4E9E49331426EF7A28C1257' = 'charge hebergee sur Aliyun (NukeRAT)'
    '904F2BA6D5A4D7D1987170F87D21B6D8C2CB32DC17BB2A3576E168EA2FD6DBB9' = 'EfsRuntime.cs.gz'
    '90A17FD47FE1042CD86AE32FBA8D9A5CCDEF6162578D9C384FE534112700FB64' = 'Invoke-ConPtyShell.ps1'
    '99D8CAC47B4375CC521D625FDBB3EF80DD735FB0B698C79B5D43DAC1FB974820' = 'web shell ASPX ancien'
    '9A8E9D587B570D4074F1C8317B163AA8D0C566EFD88F294D9D85BC7776352A28' = 'GodPotato-NET4.exe'
    '27B17A1EBE7CE651ECE0CB3A4992C8E696E0D83703613ADB97F9B1446BD65768' = 'grs.exe (GodPotato non signe)'
    '9B37D451A5FF56A337A5398713326E98B07F70C672E3A1FD642DFC68A016D97B' = 'dropper de mineur Rust agent-windows-stable'
    'A50D9954C0A50E5804065A8165B18571048160200249766BFA2F75D03C8CB6D0' = 'svchost malveillant'
    '7AE476E5512CFC5A1B8E43047FFD4E9D04B0E5D4BA80DB5E1C0F3C99F655EBFE' = 'FinalNimAgent.exe / iis2.exe'
    '0D3F761873A729132988C52770E8AA379724E582BF37FC917C07E05BED1A7FA3' = 'tesst.json (config mineur)'
    '30F1D6969E87AFD2412BE26DCD1BF2327345A76F718C40BDDD5691F6123D28A2' = 'netsrv.exe (mineur)'
    '29034AFDC04C9BA19B0C14C4F62AC3ADECEBD161366F4DCB511F170B47BC4FAA' = 'netsrv.exe (mineur)'
    '958313A5D79F9746DFC993F86B27F14A5B1AFDE8828C4CE6B1A250317EB2A93E' = 'v8agent.exe / winsvc.exe (ARTEX-FLEET)'
    '49802358D111C1E28A9919F50CC3E42F146381EC27BF3135C32035866FF3F377' = 'Wmdrb (stager Cobalt Strike)'
    'BFB26C32A47B6DDD438B9073067353A3B7DC8083402E7CB5B2330FF89FDE023D' = 'file.exe (chargeur de shellcode)'
    'B97191AD4BDD5A681304D037E1D09870DCA0A82A7C35F98CDC69B3B53C770410' = 'winhost.exe'
    '874821F875CD379AFCC8A041AEAE03233B1CA38E70CE813F1695253BA9BA3235' = 'agent.exe / logon32.exe'
    'B42CB4F7C7F085403E2E4FA58DF1F5E781807BC13021EA982BA0ECEA3E97352F' = 'nxc.exe (NetExec)'
    'D5046CDC58E9DEFB778D7C2EDA85FCABF03D50DFD8F9CEFB3B1F5B03FE1718EC' = 'D1.exe'
    'D68DA6F6700869D5BAE41A9DF9EB88AE2C6D58FA3CA57F527E7D3EE9E8F83BC8' = 'C.exe'
    '2F87B0754E7E7DAE88E753E29A890D65F0C3EDCB6FE688FC97FD8237AFB71495' = 'D4.exe'
    '69C51DEECD92D7B1BE6436D8FD81C49A6E6A6E4298210CF1DD13331647EB63B1' = 'D3.exe'
    '359DA271D6EDF327C626A7048780F8EAA30F4DF0564DA5D905686B8B4AFE4D64' = 'D2.exe'
    '9F43186FF13C5FF299C1B52B7BA1BFB82F7A48C7CD9620C9D66A58B99A565363' = 'S2.exe'
    # Ajouts consolides au 14/12 (Field Effect, watchTowr)
    '02C0FD66BEFA3EF31122FA7DCECF43510C1F067E93E43A0427EF98A72BCDECB0' = 'default_jsbg.ashx (web shell a en-tete X-Correlation-ID)'
    'F7AD94DD80C54168EB486024DD143143543C0E930E4D6789D37B49C3D4088579' = 'avkiller_2d.zip (desactivation EDR)'
    'F55DA5A1644F748D0FE6B7EE101A81DF3F6C061A6E45D887A31F0A33B3B2CB79' = 'outillage du chargeur fileless'
    '0B197845E99680FEA65F703410A63B44DFEE66341CA3EE240127F6D6CE27C2DC' = 'outillage du chargeur fileless'
    '768C0CDBDEB30C0A261EABEE8286FC673A6852D18AC920BC77B0EBA2C54E5075' = 'outillage du chargeur fileless'
    '9BBE13477917DE0D3DCC1DF205F8B0E02DC718C352535782AB0EFF4E4CAD5364' = 'outillage du chargeur fileless'
    '9448ECDF33EE8EEC45A7F9B77419D33FC26BEDE73A0E91202767F4968584E6DD' = 'outillage du chargeur fileless'
    '8F5017D7EF7275B104EB17FEB92A83B93CA3FB2288541E4489FA8E03211C12E7' = 'outillage du chargeur fileless'
    'BC732CE1F66A627DC1F8C65E31E5BB032986694938A312171DE3A1594AF3246C' = 'outillage du chargeur fileless'
    'E6C868B117119C29BEB7D369093F8EE9690EFACBA12A8F666CDC139CA757EF9C' = 'outillage du chargeur fileless'
    '9E684735A1345C850383ABFAFD7856D76AE00B0CC115B54E0E6A712A39BC41AB' = 'outillage du chargeur fileless'
    '08647765735ED01360A42D314B5E322CE38BE7AE93F3C6031D26349F1F764856' = 'outillage du chargeur fileless'
    '0391933F6BFDB120518AFDF9821B4400D7A1A8FF3062EBAE004714A8C07F3C93' = 'artefact watchTowr (NemesIIS)'
    '0E71A911E48A1FFCC9CEC9360AEC694ECFAAB0334CE7A160087B2DDB93B0508E' = 'artefact watchTowr (NemesIIS)'
    '189F357BBD2D63C055E3ECBF2C59A9E8037A68A703FE056DE34A7E0B210B0AC6' = 'artefact watchTowr (NemesIIS)'
    '43ACB92C5B662F95037A3FA7CFE5FB321C4907364E120B6E13E2ED42C024BD21' = 'artefact watchTowr (NemesIIS)'
    '581A0C3368A327AF66BECD559C2741D7EF92E9C52ACE9526B8F2BC8867E9CB7D' = 'artefact watchTowr (NemesIIS)'
    '58E485B4CEC9F6B78FF7956F5CAF895A4BE458F49F3BF616AC922F8E15D1694B' = 'artefact watchTowr (NemesIIS)'
    '62521ED82230A0EA3B995BD11719521E5BF17ABB70F67A94D01FB638AB79ED45' = 'artefact watchTowr (NemesIIS)'
    '66C870377151DD55C26508E949663DEC1841185FA13151C58B70EF6AE0BB713E' = 'artefact watchTowr (NemesIIS)'
    '88B08F341F2302607CC16F71CB6779B4094D2AF693E2837E992E3238250B78C9' = 'artefact watchTowr (NemesIIS)'
    'B4997B6A00218A8294A8E43DE523380ABCF70DA14FE68EA6EE3FF9935FAB92BE' = 'artefact watchTowr (NemesIIS)'
    'D2FCF28897DDC2137141D838B734664FF7592E03FCD467A433A51CB4976B4FB1' = 'artefact watchTowr (NemesIIS)'
    'E996FD5DAC9FFC8576F342C49EF540C0A313D8CBABE17572C7EBE7C6197A1CEA' = 'artefact watchTowr (NemesIIS)'
}

# Noms de fichiers deposes (dossiers temporaires, Public, ProgramData)
$knownDropRegex = '(?i)^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|KB\d+\.tmp|svchost2\.exe|rb\.ps1|b\.dat|gp\.exe|grs\.exe|GodPotato-NET[24]\.exe|s\.b64|ncl\.b64|s\.tar|nm-helper\.exe|netsvc\.exe|netsrv\.exe|tesst\.json|m15\.dll|m25\.exe|iis2\.exe|cve\.exe|nw\.exe|nvm\.exe|zz\.exe|winsvc\.exe|v8agent\.exe|winhost\.exe|whsvc\.bat|whdl_curl\.log|AGHelper_x64\.exe|config_oegzvp\.tmp|hdbnljaf.*|zz_probe\.txt|inst\d+\.hta|p\d+\.hta|rns\.exe|ms-render\.exe|cfa64\.exe|FinalNimAgent\.exe|Administrator_svc\.ps1|recovery-stage\.ps1|EfsRuntime\.cs(\.gz)?|Invoke-ConPtyShell\.ps1|avkiller_2d\.zip|nxc\.exe|default_jsbg\.ashx|zcj_sam\.hiv|zcj_sys\.hiv|poc_nemesiis_rce\.txt|1hu1\.exe|wx\.exe|Online\.dll|svchost\.exe_\d\.b64|kh_(of|ef)[0-9a-z]+)$'
# Noms ambigus, signales seulement dans C:\Windows\Temp, Public, ProgramData et profils de service ou de pool
$contextDropRegex = '(?i)^(svc\.exe|svchost\.exe|p\.ps1|i\.bat|b\.bat|t\d*\.vbs|m\.hta|zoom\.exe|WINMM\.dll|sspicli\.dll|mswsock\.dll|updater\.exe|client\.exe|main\.exe|zz\.exe|file\.exe|z\.txt|o|e)$'
$knownDropFolders = @("$env:ProgramData\netsvc", "$env:ProgramData\WinHost")

# Noms de web shells publies
$webShellNameRegex = '(?i)^(w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|nxw3b\.aspx|shell\.aspx|sh\.aspx|default_jsbg\.ashx|settings_prod_.*\.aspx|App_Web_default\.aspx\.[0-9a-z]+\.[0-9a-z-]+\.dll|zz_probe\.txt|.*\.q7x)$'

# Motifs de requete (journaux IIS, insensibles a la casse ; Unicode ecrit en \uXXXX)
$nemesMarkerRegex = New-Object System.Text.RegularExpressions.Regex(
    '%E2%80%9[CD]|%E2%80%A[89]|%u20(1c|1d|28|29)|%EF%BC%82|%uff02|[\u201C\u201D\u2028\u2029\uFF02]|aspnet_webadmin|winsxs|Shared[+\s]Sub[+\s]New|HttpContext\.Current\.Response|Sub[+\s]R\(__ctrl\)|\bo_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|NEMESIIS|ENDNMSS',
    [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')
$stemStartRegex = New-Object System.Text.RegularExpressions.Regex('^/:[\u201D\uFF02"?],1\)', [System.Text.RegularExpressions.RegexOptions]'Compiled')
$userAgentRegex = New-Object System.Text.RegularExpressions.Regex('Nemesiis|NemesIIS-PoC|Killworld|NemesIIS-Key|iis2bleed', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')
$keyHuntRegex = New-Object System.Text.RegularExpressions.Regex('machinekey|validationkey|decryptionkey|autogenkey', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')
$shellRequestRegex = New-Object System.Text.RegularExpressions.Regex('/(w[0-9a-f]{8}|_vti_[0-9a-f]{6}|nxw3b|shell|sh|settings_prod_[^/]*)\.aspx|/default_jsbg\.ashx|\.q7x\b', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')
$shortNameRegex = New-Object System.Text.RegularExpressions.Regex('~\d', [System.Text.RegularExpressions.RegexOptions]'Compiled')
$equivalenceRegex = New-Object System.Text.RegularExpressions.Regex('::\$DATA|//|%5c|\\|;|[. ]/|[. ]$|~\d', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')

function Get-NormalizedPath {
    # Forme canonique d'un chemin pour reperer les variantes equivalentes (CVE-2026-105519)
    param([string]$Stem)
    $value = $Stem.ToLowerInvariant() -replace '%5c', '/' -replace '\\', '/'
    $value = $value -replace '::\$data', '' -replace ';[^/]*', ''
    $value = $value -replace '/+', '/'
    $value = $value -replace '[. ]+(?=/|$)', ''
    return $value.TrimEnd('/')
}

# =============================================================================================
# 0. Systeme
# =============================================================================================
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$osBuild = [int]$os.BuildNumber
$ubr = [int](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
$isServer = ($os.ProductType -ne 1)
$info['Serveur'] = $env:COMPUTERNAME
$info['Systeme'] = "{0} (build {1}.{2})" -f $os.Caption, $osBuild, $ubr
$info['Dernier demarrage'] = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
$info['PowerShell'] = $PSVersionTable.PSVersion.ToString()

$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)
$hotfixIds = @($hotfixes | ForEach-Object { $_.HotFixID })
$rebootCbs = Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$rebootWu = Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$rebootPending = $rebootCbs -or $rebootWu
$info['Redemarrage en attente'] = if ($rebootPending) { 'OUI (CBS={0}, WindowsUpdate={1})' -f $rebootCbs, $rebootWu } else { 'non' }
$info['Fuseau horaire du serveur'] = "{0} (journaux IIS horodates en UTC)" -f (Get-TimeZone -ErrorAction SilentlyContinue).Id

# Heure exacte d'installation des mises a jour : historique Windows Update et journal Setup (Servicing)
$installTimes = @{}
try {
    $updateSession = New-Object -ComObject 'Microsoft.Update.Session'
    $searcher = $updateSession.CreateUpdateSearcher()
    $historyCount = $searcher.GetTotalHistoryCount()
    if ($historyCount -gt 0) {
        foreach ($entry in @($searcher.QueryHistory(0, [math]::Min($historyCount, 300)))) {
            if ($entry.Date -lt $sinceDate.AddDays(-7)) { continue }
            if ($entry.Title -match '(KB\d{6,7})') {
                $kb = $Matches[1]
                $when = ([datetime]$entry.Date).ToLocalTime()
                $result = switch ($entry.ResultCode) { 2 { 'reussie' } 3 { 'reussie avec erreurs' } 4 { 'ECHEC' } 5 { 'annulee' } default { "code $($entry.ResultCode)" } }
                if (-not $installTimes.ContainsKey($kb) -or $installTimes[$kb].Date -lt $when) { $installTimes[$kb] = [PSCustomObject]@{ KB = $kb; Date = $when; Resultat = $result; Source = 'Windows Update' } }
            }
        }
    }
    Add-Coverage "Historique Windows Update lu ($historyCount entree(s))."
} catch {
    Add-Coverage "Historique Windows Update non lu ($($_.Exception.Message))."
}
$servicingEvents = Get-EventsSafe -Filter @{ LogName = 'Setup'; Id = 2; StartTime = $sinceDate.AddDays(-7) } -Label 'Journal Setup (installations de paquets)'
foreach ($servicingEvent in $servicingEvents) {
    if ($servicingEvent.Message -match '(KB\d{6,7})') {
        $kb = $Matches[1]
        if (-not $installTimes.ContainsKey($kb)) { $installTimes[$kb] = [PSCustomObject]@{ KB = $kb; Date = $servicingEvent.TimeCreated; Resultat = 'installe'; Source = 'journal Setup' } }
    }
}
foreach ($hotfix in @($hotfixes | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $sinceDate.AddDays(-7) })) {
    if (-not $installTimes.ContainsKey($hotfix.HotFixID)) { $installTimes[$hotfix.HotFixID] = [PSCustomObject]@{ KB = $hotfix.HotFixID; Date = $hotfix.InstalledOn; Resultat = 'installe (jour seulement)'; Source = 'Get-HotFix' } }
}
$recentInstalls = @($installTimes.Values | Sort-Object -Property Date)
$info['Mises a jour recentes (heure locale)'] = if ($recentInstalls) { ($recentInstalls | ForEach-Object { "{0} le {1} ({2}, {3})" -f $_.KB, $_.Date.ToString('yyyy-MM-dd HH:mm'), $_.Resultat, $_.Source }) -join ' | ' } else { 'aucune depuis le ' + $sinceDate.AddDays(-7).ToString('yyyy-MM-dd') }
$lastInstall = $recentInstalls | Where-Object { $_.Resultat -match 'reussie|installe' -and $_.Source -ne 'Get-HotFix' } | Select-Object -Last 1
if ($lastInstall -and $lastInstall.Date -gt $os.LastBootUpTime) {
    $rebootPending = $true
    $info['Redemarrage en attente'] = "OUI : {0} installe le {1}, apres le dernier demarrage du {2}" -f $lastInstall.KB, $lastInstall.Date.ToString('yyyy-MM-dd HH:mm'), $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
    Add-Finding 'ELEVE' 'Correctif' ("Mise a jour {0} installee le {1}, apres le dernier demarrage ({2}) : elle n'est pas active." -f $lastInstall.KB, $lastInstall.Date.ToString('yyyy-MM-dd HH:mm'), $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm'))
}
foreach ($failed in @($recentInstalls | Where-Object { $_.Resultat -eq 'ECHEC' })) {
    if (-not ($recentInstalls | Where-Object { $_.KB -eq $failed.KB -and $_.Resultat -match 'reussie' })) { Add-Finding 'ELEVE' 'Correctif' ("Echec d'installation de {0} le {1}." -f $failed.KB, $failed.Date.ToString('yyyy-MM-dd HH:mm')) }
}

# =============================================================================================
# 1. Exposition IIS / ASP.NET
# =============================================================================================
$w3svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
$iisInstalled = [bool]$w3svc
$info['Service IIS (W3SVC)'] = if ($w3svc) { "{0} / demarrage {1}" -f $w3svc.Status, $w3svc.StartType } else { 'absent' }

$featureState = [ordered]@{}
if (Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue) {
    foreach ($feature in (Get-WindowsFeature -Name 'Web-Server', 'Web-Asp-Net45', 'Web-Asp-Net', 'Web-ASP', 'Web-Net-Ext45', 'Web-Net-Ext', 'RDS-Web-Access', 'RDS-Gateway' -ErrorAction SilentlyContinue)) {
        $featureState[$feature.Name] = [string]$feature.InstallState
    }
} else {
    foreach ($featureName in 'IIS-WebServer', 'IIS-ASPNET45', 'IIS-ASPNET', 'IIS-ASP') {
        $optional = Get-WindowsOptionalFeature -Online -FeatureName $featureName -ErrorAction SilentlyContinue
        if ($optional) { $featureState[$featureName] = [string]$optional.State }
    }
}
$info['Roles web'] = ($featureState.GetEnumerator() | ForEach-Object { "{0}={1}" -f $_.Key, $_.Value }) -join ' ; '
$aspNetInstalled = [bool]($featureState.GetEnumerator() | Where-Object { $_.Key -match 'Asp-?Net|ASPNET' -and $_.Value -match 'Installed|Enabled' })
$products = @()
if (Test-Path -Path "$env:WINDIR\Web\RDWeb") { $products += 'RD Web Access' }
if ($featureState['RDS-Gateway'] -eq 'Installed') { $products += 'Passerelle RD' }
if ($env:ExchangeInstallPath -or (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15')) { $products += 'Exchange' }
if (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0') { $products += 'SharePoint' }
if (Test-Path -Path "$env:ProgramFiles\Windows Server\Bin\WebApps") { $products += 'Windows Server Essentials' }
$info['Produits web detectes'] = if ($products) { $products -join ', ' } else { 'aucun produit particulier' }

$webAdminAvailable = $false
if (Get-Module -ListAvailable -Name WebAdministration) {
    Import-Module -Name WebAdministration -ErrorAction SilentlyContinue
    $webAdminAvailable = [bool](Get-Command -Name Get-Website -ErrorAction SilentlyContinue)
}
$siteRoots = @()
$httpsBindings = @()
$poolNames = @()
if ($webAdminAvailable) {
    $sites = @(Get-Website -ErrorAction SilentlyContinue)
    $info['Sites IIS'] = ($sites | ForEach-Object {
        $bindings = ($_.bindings.Collection | ForEach-Object { "{0} {1}{2}" -f $_.protocol, $_.bindingInformation, $(if ($_.sslFlags) { " (sslFlags=$($_.sslFlags))" } else { '' }) }) -join ', '
        "{0} [{1}] : {2}" -f $_.name, $_.state, $bindings
    }) -join ' | '
    foreach ($site in $sites) { $httpsBindings += @($site.bindings.Collection | Where-Object { $_.protocol -eq 'https' }) }
    $siteRoots += ($sites | ForEach-Object { $_.physicalPath })
    $siteRoots += (Get-WebApplication -ErrorAction SilentlyContinue | ForEach-Object { $_.physicalPath })
    $siteRoots += (Get-WebVirtualDirectory -ErrorAction SilentlyContinue | ForEach-Object { $_.physicalPath })
    $poolNames = @(Get-ChildItem -Path 'IIS:\AppPools' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
} elseif ($iisInstalled) {
    Add-Coverage 'Module WebAdministration absent : sites, journaux et modules IIS lus aux emplacements par defaut.'
}
$siteRoots += "$env:SystemDrive\inetpub\wwwroot", "$env:WINDIR\Web\RDWeb", "$env:ProgramFiles\Windows Server\Bin\WebApps"
if ($env:ExchangeInstallPath) { $siteRoots += (Join-Path -Path $env:ExchangeInstallPath -ChildPath 'FrontEnd\HttpProxy'), (Join-Path -Path $env:ExchangeInstallPath -ChildPath 'ClientAccess') }
$siteRoots = @($siteRoots | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path -Path $_ } | Sort-Object -Unique)
# Racines imbriquees : ne garder que les racines de plus haut niveau pour le parcours recursif
$topRoots = @()
foreach ($root in ($siteRoots | Sort-Object -Property Length)) {
    $isNested = $false
    foreach ($top in $topRoots) { if ($root.TrimEnd('\').StartsWith($top.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) { $isNested = $true; break } }
    if (-not $isNested) { $topRoots += $root }
}
$info['Liaisons HTTPS'] = $httpsBindings.Count

# HTTP/2, HTTP/3 (http.sys)
$httpParams = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
$http2Tls = if ($httpParams -and $null -ne $httpParams.EnableHttp2Tls) { [int]$httpParams.EnableHttp2Tls } else { $null }
$http2Clear = if ($httpParams -and $null -ne $httpParams.EnableHttp2Cleartext) { [int]$httpParams.EnableHttp2Cleartext } else { $null }
$http3 = if ($httpParams -and $null -ne $httpParams.EnableHttp3) { [int]$httpParams.EnableHttp3 } else { $null }
$http2Enabled = ($http2Tls -ne 0) -or ($http2Clear -eq 1)
$info['HTTP/2 et HTTP/3 (registre http.sys)'] = "EnableHttp2Tls={0} ; EnableHttp2Cleartext={1} ; EnableHttp3={2} (vide = valeur par defaut ; HTTP/2 actif par defaut sur HTTPS)" -f $(if ($null -eq $http2Tls) { 'defaut' } else { $http2Tls }), $(if ($null -eq $http2Clear) { 'defaut' } else { $http2Clear }), $(if ($null -eq $http3) { 'defaut' } else { $http3 })
$httpSysVersion = Get-CleanFileVersion -Path "$env:WINDIR\System32\drivers\http.sys"
$info['http.sys'] = $httpSysVersion

# Noms courts 8.3 (condition de lecture de web.config par iis2bleed)
$fsKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -ErrorAction SilentlyContinue
$dot3Text = @()
if ($fsKey -and $null -ne $fsKey.NtfsDisable8dot3NameCreation) { $dot3Text += "NtfsDisable8dot3NameCreation=$($fsKey.NtfsDisable8dot3NameCreation) (0=actif partout, 1=desactive, 2=par volume, 3=desactive sauf volume systeme)" }
foreach ($drive in @($topRoots | ForEach-Object { $_.Substring(0, 2) } | Sort-Object -Unique)) {
    $query = (& fsutil.exe 8dot3name query $drive 2>$null) -join ' '
    if ($query) { $dot3Text += "$drive : $(Get-ShortText -Text $query -Max 160)" }
}
$info['Noms courts 8.3'] = $dot3Text -join ' | '

# web.config : machineKey explicites et authentification Forms avec regles d'acces
$machineKeyFiles = @()
$formsAuthFiles = @()
$runAllManaged = @()
$rogueHandlerFiles = @()
$configCandidates = @()
foreach ($root in $topRoots) { $configCandidates += @(Get-ChildItem -Path $root -Recurse -File -Filter 'web.config' -ErrorAction SilentlyContinue) }
$configCandidates += @(Get-ChildItem -Path "$env:WINDIR\Microsoft.NET\Framework*\v*\Config\*.config" -File -ErrorAction SilentlyContinue)
$tempDirectories = @()
foreach ($configFile in $configCandidates) {
    $text = Get-SharedText -Path $configFile.FullName
    if (-not $text) { continue }
    if ($text -match '(?is)<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[0-9a-f]{16,}') { $machineKeyFiles += $configFile.FullName }
    if ($text -match '(?is)<authentication[^>]*mode\s*=\s*"Forms"' -and $text -match '(?is)<location\s+path|<authorization>') { $formsAuthFiles += $configFile.FullName }
    if ($text -match '(?is)runAllManagedModulesForAllRequests\s*=\s*"true"') { $runAllManaged += $configFile.FullName }
    if ($configFile.FullName -notmatch '(?i)\\Microsoft\.NET\\Framework' -and $text -match '(?is)(path="[^"]*\.q7x"|<add[^>]*verb[^>]*path="[^"]*\.q7x"|default_jsbg|X-Correlation-ID|type="[^"]*,\s*App_Web_[0-9a-z]{6,})') { $rogueHandlerFiles += $configFile.FullName }
    if ($text -match '(?is)<compilation[^>]*tempDirectory\s*=\s*"([^"]+)"') { $tempDirectories += [Environment]::ExpandEnvironmentVariables($Matches[1]) }
}
$info['machineKey explicites (web.config)'] = if ($machineKeyFiles) { "{0} : {1}" -f $machineKeyFiles.Count, ($machineKeyFiles -join ' ; ') } else { 'aucun' }
$info['Authentification Forms avec regles d''acces'] = if ($formsAuthFiles) { "{0} : {1}" -f $formsAuthFiles.Count, ($formsAuthFiles -join ' ; ') } else { 'aucune' }
foreach ($rogue in @($rogueHandlerFiles | Sort-Object -Unique)) { Add-Finding 'CRITIQUE' 'Web shell' 'web.config declarant un handler suspect (.q7x, default_jsbg, X-Correlation-ID ou type App_Web) : signature de web shell NemesIIS.' $rogue }
Add-Coverage ("Fichiers de configuration analyses : {0}" -f $configCandidates.Count)

# =============================================================================================
# 2. Correctifs
# =============================================================================================
# --- NemesIIS : toutes les copies de System.Web.dll
$release = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
if ($release -ge 533320) {
    $netBranch = '4.8.1'; $fixed4 = '4.8.9366.0'
} elseif ($release -ge 528040) {
    $netBranch = '4.8'; $fixed4 = '4.8.4813.0'
} elseif ($release -ge 394802) {
    $netBranch = '4.6.2 a 4.7.2'; $fixed4 = '4.7.4152.0'
} elseif ($release) {
    $netBranch = 'anterieure a 4.6.2 (non supportee)'; $fixed4 = $null
} else {
    $netBranch = 'absente'; $fixed4 = $null
}
$info['.NET Framework 4.x'] = "{0} (Release {1})" -f $netBranch, $release
switch ($osBuild) {
    14393 { $fixed2 = '2.0.50727.8990' }
    17763 { $fixed2 = '2.0.50727.9077' }
    default { $fixed2 = '2.0.50727.9192' }
}
$systemWebPaths = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\assembly\GAC_32\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\System.Web.dll",
    "$env:WINDIR\assembly\GAC_64\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\assembly\GAC_32\System.Web\2.0.0.0__b03f5f7f11d50a3a\System.Web.dll"
)
$webDllLate = @()
$webDllText = @()
foreach ($dllPath in $systemWebPaths) {
    $dllVersion = Get-CleanFileVersion -Path $dllPath
    if (-not $dllVersion) { continue }
    $expected = if ($dllVersion -like '2.*') { $fixed2 } else { $fixed4 }
    $ok = ($null -ne $expected) -and (Test-VersionAtLeast -Actual $dllVersion -Expected $expected)
    $dllDate = (Get-Item -Path $dllPath -ErrorAction SilentlyContinue).LastWriteTime.ToString('yyyy-MM-dd HH:mm')
    $webDllText += ("{0} = {1} du {2} ({3})" -f ($dllPath -replace [regex]::Escape($env:WINDIR), '%WINDIR%'), $dllVersion, $dllDate, $(if ($ok) { 'OK' } else { "corrigee : $expected" }))
    if (-not $ok) { $webDllLate += [PSCustomObject]@{ Famille = $(if ($dllVersion -like '2.*') { 'ASP.NET 2.0/3.5' } else { 'ASP.NET 4.x' }); Version = $dllVersion; Attendu = $expected } }
}
$info['System.Web.dll (toutes copies)'] = if ($webDllText) { $webDllText -join ' | ' } else { 'aucune copie trouvee' }
$netKbs = 'KB5137282', 'KB5137284', 'KB5137285', 'KB5137287', 'KB5137288', 'KB5137289', 'KB5137290', 'KB5137295', 'KB5134786', 'KB5139772'
$netKbFound = @($hotfixIds | Where-Object { $netKbs -contains $_ })
$info['KB .NET de decembre (indicatif)'] = if ($netKbFound) { $netKbFound -join ', ' } else { 'aucun' }

if (-not $iisInstalled -or -not $aspNetInstalled) {
    $verdicts['NemesIIS (CVE-2026-142748)'] = 'NON EXPOSE : IIS ou ASP.NET non installe (mettre quand meme .NET Framework a jour).'
} elseif ($osBuild -lt 14393) {
    $verdicts['NemesIIS (CVE-2026-142748)'] = 'EXPOSE SANS CORRECTIF : Windows Server 2012 / 2012 R2 ou anterieur. Couper l''acces Internet et migrer.'
    Add-Finding 'CRITIQUE' 'Correctif NemesIIS' 'Systeme sans correctif publie pour CVE-2026-142748.'
} elseif ($release -and $null -eq $fixed4) {
    $verdicts['NemesIIS (CVE-2026-142748)'] = 'EXPOSE : .NET Framework 4.x anterieur a 4.6.2, hors support.'
    Add-Finding 'CRITIQUE' 'Correctif NemesIIS' 'Version de .NET Framework non supportee.'
} elseif ($webDllLate.Count -eq 0 -and $webDllText.Count -gt 0) {
    $verdicts['NemesIIS (CVE-2026-142748)'] = if ($rebootPending) { 'CORRIGE SUR DISQUE, REDEMARRAGE EN ATTENTE : vulnerable jusqu''au redemarrage.' } else { 'CORRIGE : toutes les copies de System.Web.dll sont au niveau du 08/12/2026.' }
    if ($rebootPending) { Add-Finding 'ELEVE' 'Correctif NemesIIS' 'Redemarrage en attente apres mise a jour.' }
} else {
    $verdicts['NemesIIS (CVE-2026-142748)'] = if ($netKbFound -or $rebootPending) { 'NON CORRIGE (mise a jour presente ou en cours) : redemarrer puis relancer ce script.' } else { 'EXPOSE : mise a jour .NET Framework du 08/12/2026 absente.' }
    foreach ($group in @($webDllLate | Group-Object -Property Famille)) {
        $versions = ($group.Group | ForEach-Object { $_.Version } | Sort-Object -Unique) -join ', '
        Add-Finding 'CRITIQUE' 'Correctif NemesIIS' ("System.Web.dll {0} en retard : {1} copie(s) en {2}, version corrigee {3} (detail dans System.Web.dll toutes copies)." -f $group.Name, $group.Count, $versions, $group.Group[0].Attendu)
    }
}

# --- iis2bleed et CVE-2026-105519 : build Windows (UBR) et KB
# Cle : build ; Bleed = UBR corrige le 08/12, Oob = UBR de la mise a jour hors bande du 10/12 (cumulative)
$buildTable = @{
    'S14393' = @{ Bleed = $null; BleedKb = @(); Oob = 9784; OobKb = @('KB5143581'); Label = 'Windows Server 2016' }
    'S17763' = @{ Bleed = 9623; BleedKb = @('KB5134640'); Oob = 9625; OobKb = @('KB5143582'); Label = 'Windows Server 2019' }
    'S20348' = @{ Bleed = 6016; BleedKb = @('KB5133464'); Oob = 6019; OobKb = @('KB5143584'); Label = 'Windows Server 2022' }
    'S26100' = @{ Bleed = 34029; BleedKb = @('KB5134635', 'KB5134633'); Oob = 34034; OobKb = @('KB5143580', 'KB5143588'); Label = 'Windows Server 2025' }
    'C14393' = @{ Bleed = $null; BleedKb = @(); Oob = 9784; OobKb = @('KB5143581'); Label = 'Windows 10 1607' }
    'C17763' = @{ Bleed = 9623; BleedKb = @('KB5134640'); Oob = 9625; OobKb = @('KB5143582'); Label = 'Windows 10 1809' }
    'C19044' = @{ Bleed = 7940; BleedKb = @('KB5134642'); Oob = 7943; OobKb = @('KB5143583'); Label = 'Windows 10 21H2' }
    'C19045' = @{ Bleed = 7940; BleedKb = @('KB5134642'); Oob = 7943; OobKb = @('KB5143583'); Label = 'Windows 10 22H2' }
    'C26100' = @{ Bleed = 10248; BleedKb = @('KB5135566', 'KB5135659'); Oob = 10251; OobKb = @('KB5143579', 'KB5143587'); Label = 'Windows 11 24H2' }
    'C26200' = @{ Bleed = 10248; BleedKb = @('KB5135566', 'KB5135659'); Oob = 10251; OobKb = @('KB5143579', 'KB5143587'); Label = 'Windows 11 25H2' }
    'C26300' = @{ Bleed = 10248; BleedKb = @('KB5135566', 'KB5135659'); Oob = 10251; OobKb = @('KB5143579', 'KB5143587'); Label = 'Windows 11 26H2' }
    'C28000' = @{ Bleed = 3779; BleedKb = @('KB5135564'); Oob = 3782; OobKb = @('KB5143578'); Label = 'Windows 11 26H1' }
}
$buildKey = "{0}{1}" -f $(if ($isServer) { 'S' } else { 'C' }), $osBuild
$buildRow = $buildTable[$buildKey]
$oobKbFound = @()
$bleedKbFound = @()
if ($buildRow) {
    $oobKbFound = @($hotfixIds | Where-Object { $buildRow.OobKb -contains $_ })
    $bleedKbFound = @($hotfixIds | Where-Object { $buildRow.BleedKb -contains $_ })
    $info['Builds corriges attendus'] = "{0} : iis2bleed >= {1}.{2} ; CVE-2026-105519 >= {1}.{3}" -f $buildRow.Label, $osBuild, $(if ($buildRow.Bleed) { $buildRow.Bleed } else { 'non publie' }), $buildRow.Oob
}
$info['KB Windows de decembre presents'] = (@($bleedKbFound) + @($oobKbFound) | Sort-Object -Unique) -join ', '
$oobFixed = $buildRow -and (($ubr -ge $buildRow.Oob) -or ($oobKbFound | Where-Object { $_ -in 'KB5143587', 'KB5143588' }))
$oobInstalledNotActive = $buildRow -and -not $oobFixed -and $oobKbFound.Count -gt 0
$bleedFixed = $buildRow -and ($oobFixed -or ($buildRow.Bleed -and $ubr -ge $buildRow.Bleed) -or ($bleedKbFound | Where-Object { $_ -in 'KB5134633', 'KB5135659' }))

# Verdict iis2bleed
$bleedExposed = $iisInstalled -and (($httpsBindings.Count -gt 0 -and $http2Enabled) -or $http3 -eq 1 -or $http2Clear -eq 1)
if (-not $buildRow) {
    $verdicts['iis2bleed (CVE-2026-145705)'] = "A VERIFIER : build $osBuild absent du tableau des correctifs (systeme non couvert ou hors support)."
    Add-Finding 'ELEVE' 'Correctif iis2bleed' "Build $osBuild sans correctif connu : verifier sur le Security Update Guide de Microsoft."
} elseif ($osBuild -eq 14393) {
    $verdicts['iis2bleed (CVE-2026-145705)'] = 'A VERIFIER : Windows Server 2016 absent du bulletin du 08/12. Desactiver HTTP/2 et HTTP/3 si un site HTTPS est expose.'
    Add-Finding 'MOYEN' 'Correctif iis2bleed' 'Windows Server 2016 hors bulletin iis2bleed : statut a confirmer aupres de Microsoft.'
} elseif ($bleedFixed -and -not $rebootPending) {
    $verdicts['iis2bleed (CVE-2026-145705)'] = 'CORRIGE.'
} elseif ($bleedFixed) {
    $verdicts['iis2bleed (CVE-2026-145705)'] = 'CORRIGE, REDEMARRAGE EN ATTENTE (une autre mise a jour attend un redemarrage).'
} elseif ($bleedExposed) {
    $verdicts['iis2bleed (CVE-2026-145705)'] = if ($bleedKbFound -or $rebootPending) { 'NON ACTIF : mise a jour installee, redemarrage necessaire. Exposition HTTP/2 ou HTTP/3 presente.' } else { 'EXPOSE : mise a jour du 08/12/2026 absente et HTTP/2 ou HTTP/3 actif sur HTTPS. Puis rotation des machineKey.' }
    Add-Finding 'CRITIQUE' 'Correctif iis2bleed' ("Build {0}.{1} inferieur a {0}.{2} avec HTTP/2 ou HTTP/3 actif." -f $osBuild, $ubr, $buildRow.Bleed)
} else {
    $verdicts['iis2bleed (CVE-2026-145705)'] = 'NON CORRIGE, exposition reduite (pas de HTTPS IIS avec HTTP/2 ou HTTP/3 detecte ; un autre service http.sys peut l''etre). Mettre a jour.'
    Add-Finding 'ELEVE' 'Correctif iis2bleed' ("Build {0}.{1} inferieur a {0}.{2}." -f $osBuild, $ubr, $buildRow.Bleed)
}
if ($machineKeyFiles.Count -gt 0 -and -not ($bleedFixed -and -not $rebootPending)) {
    Add-Finding 'ELEVE' 'iis2bleed' ("{0} web.config avec machineKey explicite sur un serveur non corrige : chaine d'execution de code possible. Apres correction, renouveler ces cles." -f $machineKeyFiles.Count)
}

# Verdict CVE-2026-105519
if (-not $buildRow) {
    $verdicts['Contournement de chemin (CVE-2026-105519)'] = "A VERIFIER : build $osBuild absent du tableau des correctifs hors bande."
} elseif (-not $iisInstalled) {
    $verdicts['Contournement de chemin (CVE-2026-105519)'] = if ($oobFixed) { 'NON EXPOSE (IIS absent) et CORRIGE.' } else { 'NON EXPOSE : IIS absent (installer quand meme la mise a jour hors bande).' }
} elseif ($oobFixed -and -not $rebootPending) {
    $verdicts['Contournement de chemin (CVE-2026-105519)'] = 'CORRIGE.'
} elseif ($oobFixed) {
    $verdicts['Contournement de chemin (CVE-2026-105519)'] = 'CORRIGE, REDEMARRAGE EN ATTENTE (une autre mise a jour attend un redemarrage).'
} elseif ($oobInstalledNotActive) {
    $verdicts['Contournement de chemin (CVE-2026-105519)'] = 'NON ACTIF : mise a jour hors bande installee mais build inchange, redemarrage obligatoire.'
    Add-Finding 'CRITIQUE' 'Correctif CVE-2026-105519' ("KB {0} installe mais build {1}.{2} inferieur a {1}.{3} : redemarrer." -f ($oobKbFound -join ', '), $osBuild, $ubr, $buildRow.Oob)
} elseif ($formsAuthFiles.Count -gt 0) {
    $verdicts['Contournement de chemin (CVE-2026-105519)'] = 'EXPOSE : mise a jour hors bande du 10/12/2026 absente et authentification Forms avec regles d''acces presente. Faille exploitee (CISA KEV).'
    Add-Finding 'CRITIQUE' 'Correctif CVE-2026-105519' ("Build {0}.{1} inferieur a {0}.{2} ; {3} application(s) Forms concernee(s)." -f $osBuild, $ubr, $buildRow.Oob, $formsAuthFiles.Count)
} else {
    $verdicts['Contournement de chemin (CVE-2026-105519)'] = 'NON CORRIGE : mise a jour hors bande absente (pas d''authentification Forms detectee, exposition reduite mais non exclue). Mettre a jour.'
    Add-Finding 'ELEVE' 'Correctif CVE-2026-105519' ("Build {0}.{1} inferieur a {0}.{2}." -f $osBuild, $ubr, $buildRow.Oob)
}

# =============================================================================================
# 3. Journaux IIS et HTTPERR
# =============================================================================================
$logDirs = @()
if ($webAdminAvailable) {
    $logDirs += (Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/siteDefaults/logFile' -ErrorAction SilentlyContinue).directory
    $logDirs += (Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/log/centralW3CLogFile' -ErrorAction SilentlyContinue).directory
    $logDirs += (Get-Website -ErrorAction SilentlyContinue | ForEach-Object { $_.logFile.directory })
}
$logDirs += "$env:SystemDrive\inetpub\logs\LogFiles"
$logDirs = @($logDirs | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path -Path $_ } | Sort-Object -Unique)
$httpErrDir = "$env:WINDIR\System32\LogFiles\HTTPERR"

$logHits = New-Object System.Collections.ArrayList
$logFilesRead = 0
$logLinesRead = 0
$logFiles = @()
if ($logDirs.Count -gt 0) { $logFiles += @(Get-ChildItem -Path $logDirs -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate }) }
if (Test-Path -Path $httpErrDir) { $logFiles += @(Get-ChildItem -Path $httpErrDir -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate }) }
$logFiles = @($logFiles | Sort-Object -Property FullName -Unique | Sort-Object -Property LastWriteTime)

$deniedByIp = @{}      # CVE-2026-105519 : chemins refuses par client
$shortNameByIp = @{}   # iis2bleed : client ayant demande un nom 8.3

function Add-LogHit {
    param($Parts, $FieldIndex, [string]$Line, [string]$Reasons, [string]$File, [string]$ClientIp, [string]$Status)
    $dateValue = if ($FieldIndex.ContainsKey('date') -and $FieldIndex.ContainsKey('time')) { "{0} {1}" -f $Parts[$FieldIndex['date']], $Parts[$FieldIndex['time']] } else { '' }
    [void]$logHits.Add([PSCustomObject]@{
        DateUTC = $dateValue; IP = $ClientIp; Statut = $Status; Raisons = $Reasons; Fichier = $File; Ligne = (Get-ShortText -Text $Line -Max 320)
    })
}

foreach ($logFile in $logFiles) {
    $fieldIndex = @{}
    $iIp = -1; $iStem = -1; $iQuery = -1; $iStatus = -1; $iAgent = -1; $iUser = -1
    try {
        foreach ($line in (Get-SharedLines -Path $logFile.FullName)) {
            if ($line.StartsWith('#')) {
                if ($line.StartsWith('#Fields:')) {
                    $fieldIndex = @{}
                    $names = $line.Substring(8).Trim().Split(' ')
                    for ($i = 0; $i -lt $names.Count; $i++) { $fieldIndex[$names[$i]] = $i }
                    $iIp = if ($fieldIndex.ContainsKey('c-ip')) { $fieldIndex['c-ip'] } elseif ($fieldIndex.ContainsKey('src-ip')) { $fieldIndex['src-ip'] } else { -1 }
                    $iStem = if ($fieldIndex.ContainsKey('cs-uri-stem')) { $fieldIndex['cs-uri-stem'] } elseif ($fieldIndex.ContainsKey('cs-uri')) { $fieldIndex['cs-uri'] } else { -1 }
                    $iQuery = if ($fieldIndex.ContainsKey('cs-uri-query')) { $fieldIndex['cs-uri-query'] } else { -1 }
                    $iStatus = if ($fieldIndex.ContainsKey('sc-status')) { $fieldIndex['sc-status'] } else { -1 }
                    $iAgent = if ($fieldIndex.ContainsKey('cs(User-Agent)')) { $fieldIndex['cs(User-Agent)'] } else { -1 }
                    $iUser = if ($fieldIndex.ContainsKey('cs-username')) { $fieldIndex['cs-username'] } else { -1 }
                }
                continue
            }
            $logLinesRead++
            $parts = $line.Split(' ')
            $count = $parts.Count
            $clientIp = if ($iIp -ge 0 -and $iIp -lt $count) { $parts[$iIp] } else { '' }
            $stem = if ($iStem -ge 0 -and $iStem -lt $count) { $parts[$iStem] } else { '' }
            $query = if ($iQuery -ge 0 -and $iQuery -lt $count) { $parts[$iQuery] } else { '' }
            $status = if ($iStatus -ge 0 -and $iStatus -lt $count) { $parts[$iStatus] } else { '' }
            $userAgent = if ($iAgent -ge 0 -and $iAgent -lt $count) { $parts[$iAgent] } else { '' }
            $userName = if ($iUser -ge 0 -and $iUser -lt $count) { $parts[$iUser] } else { '' }

            $reasons = @()
            if ($nemesMarkerRegex.IsMatch($line)) { $reasons += 'motif NemesIIS' }
            if ($stem -and $stemStartRegex.IsMatch($stem)) { $reasons += 'chemin /:",1)' }
            if ($userAgent -and $userAgentRegex.IsMatch($userAgent)) { $reasons += 'user-agent d''exploitation' }
            if ($clientIp -and $iocIpSet.ContainsKey($clientIp)) { $reasons += 'IP publiee' }
            if ($shellRequestRegex.IsMatch($stem)) { $reasons += 'nom de web shell publie' }
            if ($keyHuntRegex.IsMatch($stem + ' ' + $query)) { $reasons += 'recherche de machineKey' }
            if ($stem.Length -gt 259) { $reasons += "URL longue ($($stem.Length) car.)" }

            # iis2bleed : nom 8.3 demande puis reponse 206 au meme client
            if ($stem -and $shortNameRegex.IsMatch($stem)) {
                if ($clientIp) { $shortNameByIp[$clientIp] = $true }
                $reasons += 'nom court 8.3 (sonde iis2bleed ou scanner)'
            }
            if ($status -eq '206' -and $clientIp -and $shortNameByIp.ContainsKey($clientIp)) { $reasons += 'reponse 206 apres sonde 8.3 (sequence iis2bleed)' }

            # CVE-2026-105519 : refus puis 200 sur une variante equivalente du meme chemin
            if ($stem -and $clientIp -and $status) {
                $normalized = Get-NormalizedPath -Stem $stem
                if ($status -match '^(301|302|401|403)$') {
                    if (-not $deniedByIp.ContainsKey($clientIp)) { $deniedByIp[$clientIp] = @{} }
                    $deniedByIp[$clientIp][$normalized] = $true
                } elseif ($status -eq '200' -and $equivalenceRegex.IsMatch($stem)) {
                    if ($deniedByIp.ContainsKey($clientIp) -and $deniedByIp[$clientIp].ContainsKey($normalized)) {
                        $reasons += 'refus puis 200 sur une variante du chemin (CVE-2026-105519)'
                    } elseif ((-not $userName -or $userName -eq '-') -and $normalized -match '/(admin|manage|secure|report|upload|export|api|config)') {
                        $reasons += 'variante de chemin protege servie en 200 sans utilisateur (CVE-2026-105519 ?)'
                    }
                }
            }
            if ($reasons.Count -gt 0) { Add-LogHit -Parts $parts -FieldIndex $fieldIndex -Line $line -Reasons ($reasons -join ', ') -File $logFile.FullName -ClientIp $clientIp -Status $status }
        }
        $logFilesRead++
    } catch {
        Add-Coverage "Journal non lu : $($logFile.FullName) ($($_.Exception.Message))"
    }
}
Add-Coverage ("Journaux IIS/HTTPERR : {0} fichier(s), {1} ligne(s) lues depuis le {2} dans : {3}" -f $logFilesRead, $logLinesRead, $Since, ((@($logDirs) + $httpErrDir) -join ', '))
if ($logHits.Count -gt 0) {
    $strongHits = @($logHits | Where-Object { $_.Raisons -match 'NemesIIS|chemin /:|user-agent|IP publiee|web shell|machineKey|206 apres|refus puis 200' })
    $weakHits = @($logHits | Where-Object { $_.Raisons -notmatch 'NemesIIS|chemin /:|user-agent|IP publiee|web shell|machineKey|206 apres|refus puis 200' })
    if ($strongHits.Count -gt 0) {
        $ipSummary = ($strongHits | Group-Object -Property IP | Sort-Object -Property Count -Descending | Select-Object -First 10 | ForEach-Object { "{0} ({1})" -f $_.Name, $_.Count }) -join ', '
        $reasonSummary = ($strongHits | ForEach-Object { $_.Raisons -split ', ' } | Group-Object | Sort-Object -Property Count -Descending | Select-Object -First 8 | ForEach-Object { "{0} ({1})" -f $_.Name, $_.Count }) -join ', '
        Add-Finding 'ELEVE' 'Journaux IIS' ("{0} requete(s) suspecte(s). Motifs : {1}. Sources principales : {2}. Le code HTTP ne permet pas de conclure." -f $strongHits.Count, $reasonSummary, $ipSummary)
    }
    if ($weakHits.Count -gt 0) { Add-Finding 'MOYEN' 'Journaux IIS' ("{0} requete(s) a verifier (URL longues, noms 8.3, variantes de chemin), souvent des scanners." -f $weakHits.Count) }
    $logHits | Export-Csv -Path (Join-Path -Path $reportFolder -ChildPath 'journaux-iis-suspects.csv') -NoTypeInformation -Delimiter ';' -Encoding UTF8
}

# =============================================================================================
# 4. Journaux Windows (sources disponibles sans EDR)
# =============================================================================================
# Application : erreurs ASP.NET de traversee, echecs ViewState
$appEvents = Get-EventsSafe -Filter @{ LogName = 'Application'; StartTime = $sinceDate; Id = 1309, 1316, 1310 } -Label 'Journal Application (ASP.NET 1309/1310/1316)'
$traversal = @($appEvents | Where-Object { $_.Message -match 'leading \.\. to exit above the top directory|Impossible d.utiliser un \.\. de d.but|aspnet_webadmin|WinSxS' })
if ($traversal.Count -gt 0) {
    $first = ($traversal | Sort-Object -Property TimeCreated | Select-Object -First 1).TimeCreated.ToString('yyyy-MM-dd HH:mm')
    Add-Finding 'ELEVE' 'Journal Application' "$($traversal.Count) erreur(s) ASP.NET de traversee ou visant WinSxS (tentatives NemesIIS), premiere le $first."
}
$viewState = @($appEvents | Where-Object { $_.Id -eq 1316 })
if ($viewState.Count -gt 0) {
    Add-Finding 'MOYEN' 'Journal Application' "$($viewState.Count) echec(s) de validation ViewState (1316) : normal juste apres une rotation de machineKey, sinon possible ViewState forge avec une cle volee."
}

# Systeme : services installes, plantages iis2bleed
$serviceEvents = Get-EventsSafe -Filter @{ LogName = 'System'; Id = 7045; StartTime = $sinceDate } -Label 'Journal Systeme (services installes 7045)'
foreach ($serviceEvent in $serviceEvents) {
    $serviceText = Get-ShortText -Text (($serviceEvent.Message -split "`r?`n" | Where-Object { $_ -match ':' } | Select-Object -First 3) -join ' / ') -Max 260
    $severity = if ($iocTextRegex.IsMatch($serviceEvent.Message) -or $serviceEvent.Message -match '(?i)\\(Windows\\Temp|Users\\Public|ProgramData|AppData)\\|powershell|cmd\.exe') { 'ELEVE' } else { 'MOYEN' }
    Add-Finding $severity 'Persistance' ("Service installe le {0} : {1}" -f $serviceEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm'), $serviceText) ''
}
$crashEvents = Get-EventsSafe -Filter @{ LogName = 'System'; Id = 1001; StartTime = $sinceDate } -Label 'Journal Systeme (plantages 1001)'
foreach ($crash in @($crashEvents | Where-Object { $_.Message -match '(?i)0x0000003b|0x0000012e|\b0x3b\b|\b0x12e\b' })) {
    Add-Finding 'ELEVE' 'iis2bleed' ("Plantage systeme le {0} avec un code (0x3B ou 0x12E) typique d'une requete iis2bleed : {1}" -f $crash.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text $crash.Message -Max 160)) ''
}

# Securite : comptes, audit de processus, lecture de la page WinSxS
$accountEvents = Get-EventsSafe -Filter @{ LogName = 'Security'; Id = 4720, 4732; StartTime = $sinceDate } -Label 'Journal Securite (comptes 4720/4732)'
foreach ($accountEvent in $accountEvents) {
    $label = if ($accountEvent.Id -eq 4720) { 'Compte cree' } else { 'Membre ajoute a un groupe local' }
    $severity = if ($accountEvent.Message -match '(?i)svc_iis') { 'CRITIQUE' } else { 'ELEVE' }
    Add-Finding $severity 'Comptes' ("{0} le {1} : {2}" -f $label, $accountEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text (($accountEvent.Message -split "`r?`n" | Where-Object { $_ -match '(?i)(Account Name|Nom du compte|Group Name|Nom du groupe)' }) -join ' / ') -Max 200)) ''
}
$sinceUtc = $sinceDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.000Z')
$w3wpXPath = "*[System[(EventID=4688) and TimeCreated[@SystemTime>='$sinceUtc']] and EventData[Data[@Name='ParentProcessName']='C:\Windows\System32\inetsrv\w3wp.exe' or Data[@Name='ParentProcessName']='C:\Windows\SysWOW64\inetsrv\w3wp.exe' or Data[@Name='ParentProcessName']='C:\WINDOWS\system32\inetsrv\w3wp.exe']]"
$procEvents = Get-EventsSafe -LogName 'Security' -XPath $w3wpXPath -Label 'Journal Securite (audit de processus 4688, parent w3wp.exe)' -MaxEvents 5000
foreach ($procEvent in $procEvents) {
    $severity = if ($iocTextRegex.IsMatch($procEvent.Message) -or $procEvent.Message -match '(?i)\\(cmd|powershell|pwsh|whoami|certutil|mshta|rundll32|net1?|nltest|curl)\.exe') { 'CRITIQUE' } else { 'MOYEN' }
    $commandLine = ($procEvent.Message -split "`r?`n" | Where-Object { $_ -match '(?i)(New Process Name|Nom du nouveau processus|Process Command Line|Ligne de commande)' }) -join ' / '
    Add-Finding $severity 'Processus (4688)' ("Processus lance par w3wp.exe le {0} : {1}" -f $procEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text $commandLine -Max 300)) ''
}
$objectEvents = Get-EventsSafe -Filter @{ LogName = 'Security'; Id = 4663; StartTime = $sinceDate } -Label 'Journal Securite (acces aux objets 4663)' -MaxEvents 20000
$winsxsReads = @($objectEvents | Where-Object { $_.Message -match '(?i)aspnet_webadmin' -and $_.Message -match '(?i)w3wp\.exe' })
if ($winsxsReads.Count -gt 0) { Add-Finding 'CRITIQUE' 'Journal Securite' "$($winsxsReads.Count) lecture(s) de la page WinSxS aspnet_webadmin par w3wp.exe (4663) : signature NemesIIS." }

# Sysmon (si present)
$sysmonEvents = Get-EventsSafe -Filter @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $sinceDate } -Label 'Sysmon (creations de processus)' -MaxEvents 100000
foreach ($sysmonEvent in @($sysmonEvents | Where-Object { $_.Message -match '(?i)ParentImage:.*\\w3wp\.exe' })) {
    $severity = if ($iocTextRegex.IsMatch($sysmonEvent.Message) -or $sysmonEvent.Message -match '(?i)Image:.*\\(cmd|powershell|pwsh|whoami|certutil|mshta|rundll32|net1?|nltest|curl)\.exe') { 'CRITIQUE' } else { 'MOYEN' }
    $commandLine = ($sysmonEvent.Message -split "`r?`n" | Where-Object { $_ -match '^(Image|CommandLine):' }) -join ' / '
    Add-Finding $severity 'Processus (Sysmon)' ("Processus lance par w3wp.exe le {0} : {1}" -f $sysmonEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text $commandLine -Max 300)) ''
}

# PowerShell : demarrages (400, ligne de commande complete) et blocs de script (4104)
function Get-DecodedCommand {
    param([string]$Text)
    if ($Text -match '(?i)\s[-/]e[a-z]*\s+([A-Za-z0-9+/=]{16,})') {
        try { return [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])) } catch { return '' }
    }
    return ''
}
$psStartEvents = Get-EventsSafe -Filter @{ LogName = 'Windows PowerShell'; Id = 400; StartTime = $sinceDate } -Label 'Journal Windows PowerShell (demarrages 400)' -MaxEvents 50000
$psFlagged = 0
foreach ($psEvent in $psStartEvents) {
    $hostLine = ($psEvent.Message -split "`r?`n" | Where-Object { $_ -match 'HostApplication=' } | Select-Object -First 1)
    if (-not $hostLine) { continue }
    $decoded = Get-DecodedCommand -Text $hostLine
    $fullText = $hostLine + ' ' + $decoded
    $severity = $null
    if ($iocTextRegex.IsMatch($fullText)) { $severity = 'CRITIQUE' } elseif ($fullText -match $downloadCradleRegex -and $fullText -match $execRegex) { $severity = 'ELEVE' }
    if ($severity -and $psFlagged -lt 40) {
        $psFlagged++
        $shown = if ($decoded) { "decode : $decoded" } else { $hostLine }
        Add-Finding $severity 'PowerShell (400)' ("Demarrage PowerShell le {0} : {1}" -f $psEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text $shown -Max 300)) ''
    }
}
$scriptBlocks = Get-EventsSafe -Filter @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $sinceDate } -Label 'Journal PowerShell/Operational (blocs de script 4104)' -MaxEvents 20000
$sbFlagged = 0
foreach ($scriptBlock in $scriptBlocks) {
    $severity = $null
    if ($iocTextRegex.IsMatch($scriptBlock.Message)) { $severity = 'CRITIQUE' } elseif ($scriptBlock.LevelDisplayName -match 'Warning|Avertissement' -and $scriptBlock.Message -match $downloadCradleRegex -and $scriptBlock.Message -match $execRegex) { $severity = 'ELEVE' }
    if ($severity -and $sbFlagged -lt 40) {
        $sbFlagged++
        Add-Finding $severity 'PowerShell (4104)' ("Bloc de script le {0} : {1}" -f $scriptBlock.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text $scriptBlock.Message -Max 300)) ''
    }
}

# Defender : modifications de configuration (exclusions ajoutees)
$defenderChanges = Get-EventsSafe -Filter @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5007, 5001, 5010, 5012; StartTime = $sinceDate } -Label 'Journal Defender (modifications 5001/5007/5010/5012)'
foreach ($change in @($defenderChanges | Where-Object { $_.Id -ne 5007 -or $_.Message -match '(?i)\\Exclusions\\' })) {
    $severity = if ($change.Id -ne 5007 -or $change.Message -match '(?i)netsvc|comsvcs|\\Temp|ProgramData|Users\\Public|WinHost') { 'ELEVE' } else { 'MOYEN' }
    Add-Finding $severity 'Defender' ("Modification Defender le {0} (evenement {1}) : {2}" -f $change.TimeCreated.ToString('yyyy-MM-dd HH:mm'), $change.Id, (Get-ShortText -Text $change.Message -Max 260)) ''
}

# BITS : telechargements
$bitsEvents = Get-EventsSafe -Filter @{ LogName = 'Microsoft-Windows-Bits-Client/Operational'; Id = 59, 60; StartTime = $sinceDate } -Label 'Journal BITS (transferts 59/60)'
foreach ($bitsEvent in @($bitsEvents | Where-Object { $iocTextRegex.IsMatch($_.Message) -or $_.Message -match 'https?://\d{1,3}(\.\d{1,3}){3}' } | Select-Object -First 20)) {
    $severity = if ($iocTextRegex.IsMatch($bitsEvent.Message)) { 'CRITIQUE' } else { 'MOYEN' }
    Add-Finding $severity 'Telechargement (BITS)' ("Transfert BITS le {0} : {1}" -f $bitsEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text $bitsEvent.Message -Max 260)) ''
}

# =============================================================================================
# 5. Fichiers
# =============================================================================================
# Dossiers surveilles : listes completes des executables recents. Autres profils : noms et empreintes.
$watchedFolders = @("$env:WINDIR\Temp", "$env:PUBLIC", "$env:ProgramData", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\Temp", "$env:WINDIR\System32\config\systemprofile\AppData\Local\Temp")
$otherFolders = @()
$profileDirs = @(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(All Users|Default User|Default)$' })
foreach ($profileDir in $profileDirs) {
    $profileTemp = Join-Path -Path $profileDir.FullName -ChildPath 'AppData\Local\Temp'
    if (-not (Test-Path -Path $profileTemp)) { continue }
    $isPoolProfile = ($poolNames -contains $profileDir.Name) -or ($profileDir.Name -match '(?i)^(\.NET v|Classic \.NET AppPool|DefaultAppPool|MSExchange|SharePoint)')
    if ($isPoolProfile) { $watchedFolders += $profileTemp } else { $otherFolders += $profileTemp }
}
$watchedFolders = @($watchedFolders | Where-Object { Test-Path -Path $_ } | Sort-Object -Unique)
$filesToHash = New-Object System.Collections.ArrayList
$recentWatched = New-Object System.Collections.ArrayList
foreach ($folder in ($watchedFolders + $otherFolders)) {
    $isWatched = $watchedFolders -contains $folder
    $isProgramData = ($folder -eq $env:ProgramData)
    $items = if ($isProgramData) { @(Get-ChildItem -Path $folder -File -Force -ErrorAction SilentlyContinue) } else { @(Get-ChildItem -Path $folder -File -Recurse -Force -ErrorAction SilentlyContinue) }
    foreach ($item in $items) {
        if ($item.Name -match $knownDropRegex -or ($isWatched -and $item.Name -cmatch $contextDropRegex -and $item.LastWriteTime -ge $sinceDate)) {
            Add-Finding 'ELEVE' 'Fichier connu' ("Nom de fichier publie dans les campagnes IIS de decembre (modifie le {0})." -f $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $item.FullName
        }
        if ($item.LastWriteTime -ge $sinceDate -and $item.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|js|hta|tmp|b64|aspx|dat|zip|gz|json)$' -and $item.Length -lt 60MB) {
            [void]$filesToHash.Add($item)
            if ($isWatched -and $item.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|hta)$') { [void]$recentWatched.Add($item) }
        }
    }
    $scope = if ($isWatched) { 'noms, empreintes et executables recents' } else { 'noms et empreintes' }
    Add-Coverage "Dossier analyse ($scope) : $folder"
}
foreach ($dropFolder in $knownDropFolders) {
    if (Test-Path -Path $dropFolder) { Add-Finding 'CRITIQUE' 'Fichier connu' 'Dossier publie dans les campagnes IIS de decembre (mineur ou implant).' $dropFolder }
}
foreach ($folder in $watchedFolders + $otherFolders) {
    foreach ($staging in @(Get-ChildItem -Path $folder -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'EdgeComponentStaging' -or ($_.Name -match '^W\d+$' -and (Test-Path -Path (Join-Path -Path $_.FullName -ChildPath 'zoom.exe'))) })) {
        Add-Finding 'CRITIQUE' 'Fichier connu' 'Dossier de depot publie (Python embarque EdgeComponentStaging ou side-loading zoom.exe).' $staging.FullName
    }
}
foreach ($mallox in @(Get-ChildItem -Path "$env:WINDIR\System32" -File -Filter 'svchost.*.exe' -ErrorAction SilentlyContinue)) {
    if ($mallox.Name -match '^svchost\.[A-Za-z0-9]{5}\.exe$') { Add-Finding 'CRITIQUE' 'Rancongiciel' 'Nom de fichier du rancongiciel Mallox observe apres exploitation NemesIIS.' $mallox.FullName; [void]$filesToHash.Add($mallox) }
}

# Racines web : web shells (contenu analyse quelle que soit la date), executables deposes
$shellContentRegex = '(?i)eval\s*\(\s*Request|Request\.Item\s*\[|Process\.Start|ProcessStartInfo|Assembly\.Load\s*\(|Convert\.FromBase64String\s*\(\s*Request|cmd\.exe\s*/c|WScript\.Shell|CreateObject\s*\(\s*"WScript|System\.Diagnostics\.Process'
$inputRegex = '(?i)Request\s*(\[|\.(Item|Form|QueryString|Params|Files|InputStream|BinaryRead|Headers|Cookies))'
$webScanned = 0
$siteModified = New-Object System.Collections.ArrayList
function Test-SignedMicrosoft {
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop
        return ($sig.Status -eq 'Valid' -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -match '(?i)Microsoft (Corporation|Windows)')
    } catch { return $false }
}
foreach ($root in $topRoots) {
    Add-Coverage "Racine web analysee : $root"
    foreach ($webFile in @(Get-ChildItem -Path $root -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        $isRecent = $webFile.LastWriteTime -ge $sinceDate -or $webFile.CreationTime -ge $sinceDate
        # Dossiers de l'outil de compilation ASP.NET (Roslyn) : binaires Microsoft legitimes
        $isCompilerDir = $webFile.DirectoryName -match '(?i)\\bin\\roslyn(\\|$)'
        if ($webFile.Name -match $webShellNameRegex) {
            Add-Finding 'CRITIQUE' 'Web shell' ("Nom de fichier publie (web shell des campagnes de decembre), modifie le {0}." -f $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $webFile.FullName
            [void]$filesToHash.Add($webFile)
            continue
        }
        if ($webFile.Extension -match '^\.(aspx|ashx|asmx|asax|asp|cshtml|vbhtml|svc|soap|cer|asa)$') {
            $webScanned++
            $content = Get-SharedText -Path $webFile.FullName -MaxBytes 1MB
            if ($content) {
                $hasExec = $content -match $shellContentRegex
                $hasInput = $content -match $inputRegex
                $isClassicAsp = $webFile.Extension -match '^\.(asp|asa)$'
                if ($iocTextRegex.IsMatch($content)) {
                    Add-Finding 'CRITIQUE' 'Web shell' 'Page contenant un indicateur des campagnes de decembre.' $webFile.FullName
                } elseif ($hasExec -and $hasInput) {
                    # ASP classique : beaucoup de fichiers applicatifs (database.asp, helpers) lisent Request
                    # et instancient des objets ; severite reduite et verification humaine attendue.
                    $severity = if ($isClassicAsp) { 'MOYEN' } elseif ($isRecent) { 'ELEVE' } else { 'MOYEN' }
                    $note = if ($isClassicAsp) { ' (ASP classique : souvent un fichier applicatif legitime, a confirmer)' } else { '' }
                    Add-Finding $severity 'Web shell possible' ("Page qui execute du code a partir de la requete (modifiee le {0}).{1}" -f $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $note) $webFile.FullName
                } elseif ($isRecent) {
                    [void]$siteModified.Add(("{0} ({1})" -f $webFile.FullName, $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))
                }
            }
            if ($webFile.Name -match '^_vti_[0-9a-f]{6}') {
                Add-Finding 'ELEVE' 'Web shell possible' 'Page au nom _vti_ dans une racine web : motif de web shell NemesIIS.' $webFile.FullName
            }
        } elseif ($isRecent -and -not $isCompilerDir -and $webFile.Extension -match '^\.(exe|bat|cmd|ps1|vbs|hta|b64)$') {
            if (Test-SignedMicrosoft -Path $webFile.FullName) {
                [void]$siteModified.Add(("{0} (signe Microsoft, {1})" -f $webFile.FullName, $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))
            } else {
                Add-Finding 'ELEVE' 'Fichier depose' ("Executable ou script cree dans une racine web le {0} (non signe Microsoft ; ex. copie de certutil, implant)." -f $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $webFile.FullName
                [void]$filesToHash.Add($webFile)
            }
        } elseif ($isRecent -and $webFile.Extension -match '^\.(tar|zip|7z|gz)$') {
            [void]$siteModified.Add(("{0} (archive, {1})" -f $webFile.FullName, $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))
            [void]$filesToHash.Add($webFile)
        } elseif ($isRecent -and -not $isCompilerDir -and $webFile.Extension -match '^\.(config|dll)$') {
            [void]$siteModified.Add(("{0} ({1})" -f $webFile.FullName, $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))
        }
    }
}
if ($siteModified.Count -gt 0) {
    Add-Finding 'INFO' 'Site modifie' ("{0} fichier(s) d'application modifie(s) ou ajoute(s) depuis le {1} dans les racines web (normal sur une application active et apres l'installation des correctifs ; a confronter aux journaux IIS). Exemples : {2}" -f $siteModified.Count, $Since, (($siteModified | Select-Object -First 6) -join ' ; '))
}
Add-Coverage "Pages web dynamiques analysees (contenu) : $webScanned"
Add-Coverage "Fichiers d'application recents regroupes (Site modifie) : $($siteModified.Count)"

foreach ($file in $filesToHash) {
    $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    if ($hash -and $iocHashes.ContainsKey($hash)) { Add-Finding 'CRITIQUE' 'Empreinte connue' "SHA-256 publie : $($iocHashes[$hash])." $file.FullName }
}
if ($recentWatched.Count -gt 0) {
    $list = ($recentWatched | Select-Object -First 15 | ForEach-Object { "{0} ({1})" -f $_.FullName, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }) -join ' ; '
    Add-Finding 'INFO' 'Executables recents' "$($recentWatched.Count) executable(s) ou script(s) crees depuis le $Since dans les dossiers temporaires systeme / Public / ProgramData / profils de pool (a verifier) : $list"
}

# Cache de compilation ASP.NET (y compris tempDirectory personnalises)
$tempAspRoots = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files"
) + $tempDirectories | Where-Object { $_ -and (Test-Path -Path $_) } | Sort-Object -Unique
$compiledRecent = 0
foreach ($tempRoot in $tempAspRoots) {
    Add-Coverage "Cache ASP.NET analyse : $tempRoot"
    foreach ($cacheFile in @(Get-ChildItem -Path $tempRoot -Recurse -File -Include '*.vb', '*.cs', '*.compiled' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate })) {
        $hit = Select-String -Path $cacheFile.FullName -Pattern '(?i)#ExternalSource.*([\u201C\u201D\u2028\u2029\uFF02]|winsxs|aspnet_webadmin)|virtualPath="[^"]*([\u201C\u201D\u2028\u2029\uFF02]|winsxs|aspnet_webadmin)|NEMESIIS' -List -ErrorAction SilentlyContinue
        if ($hit) { Add-Finding 'CRITIQUE' 'Cache ASP.NET' 'Fichier de compilation contenant une injection NemesIIS (page compilee sur ce serveur).' $cacheFile.FullName }
    }
    foreach ($dir in @(Get-ChildItem -Path $tempRoot -Recurse -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)winsxs|aspnet_webadmin' })) {
        Add-Finding 'CRITIQUE' 'Cache ASP.NET' 'Dossier de compilation lie a la page WinSxS ciblee par NemesIIS.' $dir.FullName
    }
    $compiledRecent += @(Get-ChildItem -Path $tempRoot -Recurse -File -Include 'App_Web_*.dll', '*.compiled' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate }).Count
}
if ($compiledRecent -gt 0) { Add-Finding 'INFO' 'Cache ASP.NET' "$compiledRecent element(s) compile(s) depuis le $Since (normal apres un redemarrage ou un deploiement ; a rapprocher des journaux IIS)." }

# Cache d'URL de certutil (telechargements certutil -urlcache)
$cryptnetDirs = @("$env:WINDIR\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData", "$env:WINDIR\ServiceProfiles\LocalService\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData")
$cryptnetDirs += @($profileDirs | ForEach-Object { Join-Path -Path $_.FullName -ChildPath 'AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData' })
$cryptnetFlagged = 0
foreach ($cryptnetDir in @($cryptnetDirs | Where-Object { Test-Path -Path $_ })) {
    foreach ($metaFile in @(Get-ChildItem -Path $cryptnetDir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate })) {
        try {
            $bytes = [System.IO.File]::ReadAllBytes($metaFile.FullName)
            $urlText = [System.Text.Encoding]::Unicode.GetString($bytes)
            $url = if ($urlText -match '(https?://[\x21-\x7E]+)') { $Matches[1] } else { '' }
        } catch {
            continue
        }
        if (-not $url) { continue }
        $isIoc = $iocTextRegex.IsMatch($url)
        $isRawIp = $url -match '^https?://\d{1,3}(\.\d{1,3}){3}[:/]'
        $isExe = $url -match '(?i)\.(exe|dll|ps1|bat|hta|vbs|b64|zip|png)(\?|$)' -and $url -notmatch '(?i)microsoft|windowsupdate|digicert|verisign|globalsign|sectigo|letsencrypt|entrust|godaddy|msocsp|pki\.goog'
        if (($isIoc -or $isRawIp -or $isExe) -and $cryptnetFlagged -lt 30) {
            $cryptnetFlagged++
            $severity = if ($isIoc) { 'CRITIQUE' } else { 'ELEVE' }
            Add-Finding $severity 'Telechargement (certutil)' ("URL dans le cache certutil le {0} : {1}" -f $metaFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), (Get-ShortText -Text $url -Max 200)) $metaFile.FullName
        }
    }
    Add-Coverage "Cache d'URL certutil analyse : $cryptnetDir"
}

# =============================================================================================
# 6. Persistance
# =============================================================================================
$suspiciousCommandRegex = '(?i)\\(Windows\\Temp|Users\\Public|AppData\\Local\\Temp)\\|-e(nc|ncodedcommand)?\s|frombase64string|\biex\b|invoke-expression|downloadstring|downloadfile|invoke-webrequest|\birm\b|invoke-restmethod|certutil|bitsadmin|mshta|https?://'
$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce')
$runKeys += @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run" })
foreach ($key in $runKeys) {
    $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($prop in $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' }) {
        $value = [string]$prop.Value
        if ($prop.Name -match '^(WinComponent|WinUpdate|WinWatchdog|WinHost)$' -or $iocTextRegex.IsMatch($value) -or $value -match '(?i)winsvc\.exe|winhost\.exe') {
            Add-Finding 'CRITIQUE' 'Persistance' "Valeur Run publiee ($($prop.Name)) : $value" $key
        } elseif ($value -match $suspiciousCommandRegex -or $value -match '(?i)\\ProgramData\\[^\\]+\.exe') {
            Add-Finding 'ELEVE' 'Persistance' "Valeur Run suspecte ($($prop.Name)) : $value" $key
        }
    }
}
$startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") + @($profileDirs | ForEach-Object { Join-Path -Path $_.FullName -ChildPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
foreach ($startupDir in @($startupDirs | Where-Object { Test-Path -Path $_ })) {
    foreach ($startupItem in @(Get-ChildItem -Path $startupDir -File -Force -ErrorAction SilentlyContinue)) {
        if ($startupItem.Name -match '(?i)^(WinComponent\.lnk|MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd)$') {
            Add-Finding 'CRITIQUE' 'Persistance' 'Element de demarrage publie dans les campagnes de decembre.' $startupItem.FullName
        } elseif ($startupItem.Extension -match '^\.(cmd|bat|ps1|vbs|js|hta|exe)$' -and $startupItem.LastWriteTime -ge $sinceDate) {
            Add-Finding 'ELEVE' 'Persistance' ("Script ou executable ajoute au demarrage le {0}." -f $startupItem.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $startupItem.FullName
        }
    }
}
foreach ($taskFile in @(Get-ChildItem -Path "$env:WINDIR\System32\Tasks" -Recurse -File -Force -ErrorAction SilentlyContinue)) {
    $isRecent = $taskFile.LastWriteTime -ge $sinceDate
    $isMicrosoft = $taskFile.FullName -match '\\Tasks\\Microsoft\\'
    if ($taskFile.Name -match '^(WinComponent|WinUpdate|WinWatchdog|WinHostUpdate|WinHostBoot|WindowsTask|MicrosoftEdgeUpdateTask[0-9a-f]{4})$') {
        Add-Finding 'CRITIQUE' 'Persistance' ("Tache planifiee publiee dans les campagnes de decembre (modifiee le {0})." -f $taskFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $taskFile.FullName
        continue
    }
    if ($isMicrosoft -and -not $isRecent) { continue }
    try {
        [xml]$taskXml = Get-Content -Path $taskFile.FullName -Raw -ErrorAction Stop
        $actions = @($taskXml.Task.Actions.Exec | ForEach-Object { ("{0} {1}" -f $_.Command, $_.Arguments).Trim() } | Where-Object { $_ })
    } catch {
        Add-Coverage "Tache planifiee non lue : $($taskFile.FullName)"
        continue
    }
    foreach ($action in $actions) {
        $expanded = [Environment]::ExpandEnvironmentVariables($action)
        if ($iocTextRegex.IsMatch($expanded) -or $expanded -match '(?i)winsvc\.exe|winhost\.exe|netsvc\.exe') {
            Add-Finding 'CRITIQUE' 'Persistance' ("Tache planifiee avec un indicateur publie : {0}" -f $action) $taskFile.FullName
        } elseif ($isRecent -and $expanded -match $suspiciousCommandRegex) {
            Add-Finding 'ELEVE' 'Persistance' ("Tache planifiee creee ou modifiee le {0} avec une commande suspecte : {1}" -f $taskFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $action) $taskFile.FullName
        } elseif ($isRecent -and -not $isMicrosoft -and $expanded -match '(?i)\\ProgramData\\|\\AppData\\|\b(powershell|pwsh|cmd|wscript|cscript|rundll32|regsvr32)(\.exe)?\b') {
            Add-Finding 'MOYEN' 'Persistance' ("Tache planifiee creee ou modifiee le {0}, commande a verifier : {1}" -f $taskFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $action) $taskFile.FullName
        }
    }
}
foreach ($service in @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)) {
    $servicePath = [string]$service.PathName
    if ($iocTextRegex.IsMatch($servicePath) -or $servicePath -match '(?i)winsvc\.exe|winhost\.exe|netsvc\.exe|nm-helper') {
        Add-Finding 'CRITIQUE' 'Persistance' ("Service avec un indicateur publie : {0} -> {1}" -f $service.Name, $servicePath) ''
    } elseif ($servicePath -match '(?i)\\(Windows\\Temp|Users\\Public|AppData\\Local\\Temp)\\|-enc|frombase64string|downloadstring') {
        Add-Finding 'ELEVE' 'Persistance' ("Service lance depuis un dossier temporaire ou par commande encodee : {0} -> {1}" -f $service.Name, $servicePath) ''
    }
}
$wmiConsumers = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer' -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'SCM Event Log Consumer' })
foreach ($consumer in $wmiConsumers) {
    $consumerText = "{0} {1} {2}" -f $consumer.Name, $consumer.CommandLineTemplate, $consumer.ScriptText
    $severity = if ($iocTextRegex.IsMatch($consumerText) -or $consumerText -match $suspiciousCommandRegex) { 'ELEVE' } else { 'MOYEN' }
    Add-Finding $severity 'Persistance' ("Abonnement WMI ({0}) : {1}" -f $consumer.CimClass.CimClassName, (Get-ShortText -Text $consumerText -Max 200)) ''
}
Add-Coverage "Abonnements WMI non standard : $($wmiConsumers.Count)"

# Comptes
foreach ($user in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
    if ($user.Name -match '(?i)^svc_iis[0-9a-f]{6}$|^svc_iis') {
        Add-Finding 'CRITIQUE' 'Comptes' ("Compte local {0} : motif des comptes administrateurs crees apres GodPotato (svc_iis + 6 hex)." -f $user.Name) ''
    } elseif ($user.PasswordLastSet -and $user.PasswordLastSet -ge $sinceDate) {
        Add-Finding 'MOYEN' 'Comptes' ("Compte local {0} : mot de passe defini le {1} (creation ou changement)." -f $user.Name, $user.PasswordLastSet.ToString('yyyy-MM-dd HH:mm')) ''
    }
}
foreach ($groupSid in 'S-1-5-32-544', 'S-1-5-32-555') {
    $label = if ($groupSid -eq 'S-1-5-32-544') { 'Administrateurs locaux' } else { 'Utilisateurs du Bureau a distance' }
    try {
        $info[$label] = (@(Get-LocalGroupMember -SID $groupSid -ErrorAction Stop | ForEach-Object { $_.Name }) -join ', ')
    } catch {
        $info[$label] = 'non lisible'
    }
}

# Microsoft Defender
if (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mpStatus) {
        $signatureDate = if ($mpStatus.AntivirusSignatureLastUpdated) { $mpStatus.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') } else { 'inconnue' }
        $info['Microsoft Defender'] = "protection temps reel : {0} ; signatures du {1}" -f $mpStatus.RealTimeProtectionEnabled, $signatureDate
        if (-not $mpStatus.RealTimeProtectionEnabled) { Add-Finding 'ELEVE' 'Defender' 'Protection en temps reel desactivee (les campagnes de decembre tentent de desactiver les antivirus).' '' }
        foreach ($detection in @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $sinceDate })) {
            Add-Finding 'ELEVE' 'Defender' ("Detection le {0} : menace {1}, processus {2}, ressources {3}" -f $detection.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'), $detection.ThreatID, $detection.ProcessName, (Get-ShortText -Text ($detection.Resources -join ', ') -Max 200)) ''
        }
        $preferences = Get-MpPreference -ErrorAction SilentlyContinue
        $exclusions = @($preferences.ExclusionPath) + @($preferences.ExclusionProcess) + @($preferences.ExclusionExtension) | Where-Object { $_ }
        foreach ($exclusion in $exclusions) {
            if ($exclusion -match '(?i)netsvc|WinHost|comsvcs\.dll|\\Windows\\Temp|\\Users\\Public|^C:\\ProgramData\\?$|^[A-Z]:\\?$|\.exe$' -and $exclusion -notmatch '(?i)\\Program Files') {
                Add-Finding 'ELEVE' 'Defender' "Exclusion Defender suspecte : $exclusion" ''
            } else {
                Add-Finding 'INFO' 'Defender' "Exclusion Defender a verifier : $exclusion" ''
            }
        }
    } else {
        $info['Microsoft Defender'] = 'inactif ou non lisible (autre antivirus ?)'
    }
} else {
    $info['Microsoft Defender'] = 'non installe'
}

# Modules IIS hors dossiers standard
if ($webAdminAvailable) {
    foreach ($module in @(Get-WebGlobalModule -ErrorAction SilentlyContinue)) {
        $image = [Environment]::ExpandEnvironmentVariables([string]$module.Image)
        if ($image -and $image -notmatch '(?i)\\System32\\inetsrv\\|\\SysWOW64\\inetsrv\\|\\Microsoft\.NET\\Framework(64)?\\v[24]\.|\\Program Files( \(x86\))?\\(IIS|Microsoft|Common Files\\microsoft shared|Exchange)') {
            Add-Finding 'MOYEN' 'Module IIS' "Module global hors dossier standard : $($module.Name)" $image
        }
    }
}

# =============================================================================================
# 7. Instantane : processus, connexions, cache DNS
# =============================================================================================
$allProcesses = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
$w3wpIds = @($allProcesses | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
$info['Processus w3wp.exe actifs'] = $w3wpIds.Count
$queue = New-Object System.Collections.Queue
foreach ($id in $w3wpIds) { $queue.Enqueue($id) }
$seen = @{}
while ($queue.Count -gt 0) {
    $parentId = $queue.Dequeue()
    foreach ($child in @($allProcesses | Where-Object { $_.ParentProcessId -eq $parentId -and $_.Name -ne 'conhost.exe' })) {
        if ($seen.ContainsKey($child.ProcessId)) { continue }
        $seen[$child.ProcessId] = $true
        $severity = if ($child.Name -match '(?i)^(cmd|powershell|pwsh|whoami|hostname|ipconfig|net1?|nltest|certutil|curl|reg|schtasks|findstr|tasklist|netstat|systeminfo|rundll32|mshta|cscript|wscript|bitsadmin|wmic|arp|route|tar)\.exe$' -or $iocTextRegex.IsMatch([string]$child.CommandLine)) { 'CRITIQUE' } else { 'MOYEN' }
        Add-Finding $severity 'Processus' ("Processus lance par IIS en ce moment : {0} (PID {1}) {2}" -f $child.Name, $child.ProcessId, (Get-ShortText -Text $child.CommandLine -Max 260)) ''
        $queue.Enqueue($child.ProcessId)
    }
}
foreach ($process in @($allProcesses | Where-Object { $_.CommandLine -and $iocTextRegex.IsMatch($_.CommandLine) -and -not $seen.ContainsKey($_.ProcessId) -and $_.ProcessId -ne $PID })) {
    Add-Finding 'CRITIQUE' 'Processus' ("Processus avec un indicateur publie : {0} (PID {1}) {2}" -f $process.Name, $process.ProcessId, (Get-ShortText -Text $process.CommandLine -Max 260)) ''
}
if (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    foreach ($connection in @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $iocIpSet.ContainsKey($_.RemoteAddress) })) {
        $owner = ($allProcesses | Where-Object { $_.ProcessId -eq $connection.OwningProcess } | Select-Object -First 1).Name
        Add-Finding 'CRITIQUE' 'Reseau' ("Connexion {0} vers une IP publiee {1}:{2} (processus {3})" -f $connection.State, $connection.RemoteAddress, $connection.RemotePort, $owner) ''
    }
    $dbPorts = 1433, 1434, 3306, 5432, 1521, 1522, 27017, 6379, 11211, 5000, 8080
    $w3wpOut = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $w3wpIds -contains $_.OwningProcess -and $_.RemoteAddress -notmatch '^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80|0\.0\.0\.0)' -and $_.LocalPort -notin 80, 443 -and $_.RemotePort -notin $dbPorts })
    $w3wpOutUnique = @($w3wpOut | Select-Object -Property RemoteAddress, RemotePort -Unique)
    foreach ($connection in ($w3wpOutUnique | Select-Object -First 10)) {
        $severity = if ($iocIpSet.ContainsKey($connection.RemoteAddress)) { 'CRITIQUE' } else { 'INFO' }
        Add-Finding $severity 'Reseau' ("Connexion sortante de w3wp.exe vers {0}:{1} (hors base de donnees ; API externe legitime ?)" -f $connection.RemoteAddress, $connection.RemotePort) ''
    }
}
if (Get-Command -Name Get-DnsClientCache -ErrorAction SilentlyContinue) {
    foreach ($dnsEntry in @(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match "(?i)($iocDomainRegexPart|moneroocean|nanopool|minexmr|supportxmr|xmrig|\.nip\.io$|\.sslip\.io$|workers\.dev$|\.r2\.dev$|filebin\.net$)" })) {
        $severity = if ($dnsEntry.Entry -match "(?i)($iocDomainRegexPart|moneroocean|nanopool|minexmr|supportxmr|xmrig)") { 'CRITIQUE' } else { 'MOYEN' }
        Add-Finding $severity 'Reseau' ("Nom resolu recemment (cache DNS) : {0} -> {1}" -f $dnsEntry.Entry, $dnsEntry.Data) ''
    }
    Add-Coverage 'Cache DNS du serveur analyse (noms de domaines publies, pools de minage, services de depot).'
}

# =============================================================================================
# Rapport (affiche en une fois)
# =============================================================================================
$severityOrder = @{ 'CRITIQUE' = 0; 'ELEVE' = 1; 'MOYEN' = 2; 'INFO' = 3 }
$sortedFindings = @($findings | Sort-Object -Property @{ Expression = { $severityOrder[$_.Severite] } }, Categorie)
$suspicious = @($sortedFindings | Where-Object { $_.Severite -ne 'INFO' -and $_.Categorie -notmatch '^Correctif' -and -not ($_.Categorie -eq 'iis2bleed' -and $_.Detail -notmatch 'Plantage') })

$report = New-Object System.Text.StringBuilder
[void]$report.AppendLine('==================== FAILLES IIS DE DECEMBRE 2026 ====================')
[void]$report.AppendLine(("Controle du {0} - recherche depuis le {1} - script Check-IIS-Dec2026 v{2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $Since, $scriptVersion))
[void]$report.AppendLine('')
foreach ($entry in $verdicts.GetEnumerator()) { [void]$report.AppendLine(("{0,-44}: {1}" -f $entry.Key, $entry.Value)) }
[void]$report.AppendLine('')
if ($suspicious.Count -gt 0) {
    [void]$report.AppendLine(("TRACES : {0} element(s) suspect(s) a examiner (detail ci-dessous)." -f $suspicious.Count))
} else {
    [void]$report.AppendLine('TRACES : aucun element suspect trouve (ce n''est pas une preuve d''absence de compromission, voir la couverture).')
}
[void]$report.AppendLine('')
[void]$report.AppendLine('-------------------- SYSTEME ET EXPOSITION --------------------')
foreach ($entry in $info.GetEnumerator()) { [void]$report.AppendLine(("{0} : {1}" -f $entry.Key, $entry.Value)) }
[void]$report.AppendLine('')
[void]$report.AppendLine('-------------------- CONSTATS --------------------')
if ($sortedFindings.Count -eq 0) {
    [void]$report.AppendLine('Aucun constat.')
} else {
    foreach ($finding in $sortedFindings) {
        $pathText = if ($finding.Chemin) { " [$($finding.Chemin)]" } else { '' }
        [void]$report.AppendLine(("[{0}] {1} : {2}{3}" -f $finding.Severite, $finding.Categorie, $finding.Detail, $pathText))
    }
}
if ($logHits.Count -gt 0) {
    [void]$report.AppendLine('')
    [void]$report.AppendLine(("-------------------- JOURNAUX IIS : {0} LIGNE(S) SUSPECTE(S) ({1} premieres, toutes dans le CSV) --------------------" -f $logHits.Count, [math]::Min($logHits.Count, $MaxDisplay)))
    $displayHits = @($logHits | Sort-Object -Property @{ Expression = { if ($_.Raisons -match 'NemesIIS|chemin /:|user-agent|IP publiee|web shell|machineKey|206 apres|refus puis 200') { 0 } else { 1 } } } | Select-Object -First $MaxDisplay)
    foreach ($hit in $displayHits) { [void]$report.AppendLine(("{0} | {1} | {2} | {3} | {4}" -f $hit.DateUTC, $hit.IP, $hit.Statut, $hit.Raisons, $hit.Ligne)) }
}
[void]$report.AppendLine('')
[void]$report.AppendLine('-------------------- COUVERTURE --------------------')
foreach ($line in $coverage) { [void]$report.AppendLine(" - $line") }
[void]$report.AppendLine(' - Non couvert : historique des processus lances par IIS sans audit 4688 ni Sysmon, code execute en memoire sans fichier, variantes encodees visibles seulement dans un proxy ou un WAF.')
[void]$report.AppendLine('')
[void]$report.AppendLine('-------------------- A FAIRE --------------------')
[void]$report.AppendLine(' - Correctifs : mise a jour .NET Framework du 08/12/2026 (NemesIIS) ET mise a jour Windows hors bande du 10/12/2026 (CVE-2026-105519, cumulative, inclut iis2bleed), puis REDEMARRER et relancer ce script.')
[void]$report.AppendLine(' - En attendant : retirer le serveur d''Internet ou filtrer les IP ; contre iis2bleed, EnableHttp2Tls=0, EnableHttp2Cleartext=0, EnableHttp3=0 sous HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters puis redemarrage (casse gRPC).')
[void]$report.AppendLine(' - Apres correction : renouveler les machineKey explicites (iis2bleed peut les avoir lues) et les secrets des web.config ; sur un serveur unique, preferer les cles auto-generees.')
[void]$report.AppendLine(' - Constat CRITIQUE ou ELEVE hors correctif : isoler le serveur AVANT de le redemarrer, conserver ce dossier, les journaux IIS et les fichiers suspects, prevenir Jesto Informatique.')
[void]$report.AppendLine(' - Compromission confirmee : reinitialiser les mots de passe du pool, des comptes de service et des chaines de connexion, regenerer les machineKey, reconstruire si plus que de la reconnaissance a ete execute.')
[void]$report.AppendLine('')
[void]$report.AppendLine("Rapport enregistre dans : $reportFolder (merci de renvoyer ce dossier compresse).")

$reportText = $report.ToString()
$reportText | Out-File -FilePath (Join-Path -Path $reportFolder -ChildPath 'rapport.txt') -Encoding UTF8
$sortedFindings | Export-Csv -Path (Join-Path -Path $reportFolder -ChildPath 'constats.csv') -NoTypeInformation -Delimiter ';' -Encoding UTF8

Write-Host ''
Write-Output $reportText
