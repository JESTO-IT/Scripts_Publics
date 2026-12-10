#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Verification NemesIIS (CVE-2026-142748) : exposition, niveau de correctif et traces d'exploitation.

.DESCRIPTION
    Script en LECTURE SEULE, a lancer une fois sur un serveur Windows IIS, dans une console
    PowerShell ouverte en administrateur. Il ne modifie rien sur le serveur (seul le dossier de
    rapport est cree).

    Controles realises :
      1. Exposition    : role IIS, ASP.NET 3.5 / 4.x, ASP classique, sites et liaisons.
      2. Correctif     : version de System.Web.dll comparee aux versions corrigees du
                         8 decembre 2026, KB de decembre presents, redemarrage en attente.
      3. Journaux IIS  : motifs d'exploitation connus, URL de plus de 259 caracteres,
                         adresses IP publiees (emplacement des journaux lu dans la config IIS),
                         plus les journaux HTTPERR.
      4. Journal Application : erreurs ASP.NET " Cannot use a leading .. to exit above the top directory ".
      5. Fichiers      : fichiers deposes connus (C:\Windows\Temp, C:\Users\Public, ProgramData,
                         dossiers temporaires des profils), web shells dans les sites,
                         cache de compilation ASP.NET, empreintes SHA-256 publiees.
      6. Persistance   : cles Run, dossier Demarrage, taches planifiees, services installes
                         (evenement 7045), comptes crees (4720) ou ajoutes a un groupe (4732),
                         exclusions et detections Microsoft Defender, modules IIS hors dossiers standard.
      7. Instantane    : processus lances en ce moment par w3wp.exe et connexions reseau
                         vers les adresses publiees.

    Tous les resultats sont affiches en une fois a la fin et enregistres dans le dossier de rapport
    (rapport texte + CSV des lignes de journaux IIS suspectes), a renvoyer a Jesto Informatique.

    Limites : sans audit de creation de processus ni Sysmon, l'historique des processus lances par
    IIS n'est pas disponible ; un resultat vide n'est donc pas une preuve d'absence de compromission.
    Les versions corrigees et les KB proviennent des publications de Microsoft relayees par des
    editeurs de securite ; elles restent a confirmer sur le Security Update Guide de Microsoft.

.PARAMETER Since
    Date de debut de la recherche, au format AAAA-MM-JJ. Par defaut 2026-12-01 (la faille a ete
    signalee a Microsoft le 2 decembre).

.PARAMETER OutputFolder
    Dossier racine du rapport. Par defaut C:\Temp\NemesIIS.

.PARAMETER MaxDisplay
    Nombre maximal de lignes de journaux IIS affichees dans le rapport (toutes sont dans le CSV).

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Check-NemesIIS.ps1

.NOTES
    Version : 1.1 - 2026-12-10 (v1.1 : fichier 100 % ASCII, lecture des journaux independante de la langue, moins de faux positifs sur les taches planifiees et les executables recents)
    Auteur  : Jesto Informatique
    Contexte : Autre (serveur client), Windows PowerShell 5.1 ou PowerShell 7, administrateur requis.
#>

[CmdletBinding()]
param(
    [string]$Since = '2026-12-01',
    [string]$OutputFolder = 'C:\Temp\NemesIIS',
    [int]$MaxDisplay = 40
)

$ErrorActionPreference = 'Continue'
$sinceDate = [datetime]::ParseExact($Since, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
$runStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportFolder = Join-Path -Path $OutputFolder -ChildPath ("{0}-{1}" -f $env:COMPUTERNAME, $runStamp)
if (-not (Test-Path -Path $reportFolder)) { New-Item -Path $reportFolder -ItemType Directory -Force | Out-Null }

Write-Host "NemesIIS (CVE-2026-142748) - controle en lecture seule sur $env:COMPUTERNAME depuis le $Since ..." -ForegroundColor Cyan
Write-Host "Analyse en cours, le resultat complet s'affichera a la fin." -ForegroundColor Cyan

# ---------------------------------------------------------------------------------------------
# Collecte
# ---------------------------------------------------------------------------------------------
$findings = New-Object System.Collections.ArrayList
$coverage = New-Object System.Collections.ArrayList
$info = [ordered]@{}

function Add-Finding {
    param([string]$Severity, [string]$Category, [string]$Detail, [string]$Path = '')
    [void]$findings.Add([PSCustomObject]@{ Severite = $Severity; Categorie = $Category; Detail = $Detail; Chemin = $Path })
}
function Add-Coverage {
    param([string]$Text)
    [void]$coverage.Add($Text)
}

# Indicateurs publies (Huntress, Field Effect, Bitdefender, Blackpoint, ThreatDefence ; 9-10/12/2026)
$iocIps = @(
    '203.55.81.2', '38.99.82.151', '23.154.136.177', '38.91.106.5', '38.114.123.5', '38.107.226.234',
    '67.220.72.79', '169.197.142.15', '38.114.120.119', '38.143.66.60', '38.75.137.171', '38.91.106.108',
    '38.91.107.112', '23.166.88.28', '23.166.88.129', '23.166.88.228', '67.220.7.79', '67.220.73.34',
    '67.220.85.202', '68.168.29.21', '68.168.29.23', '68.164.5.119', '149.104.111.71', '38.33.137.165',
    '38.33.137.163', '38.33.137.145', '38.33.129.162', '38.33.135.99', '212.83.162.37', '149.71.98.81',
    '177.72.161.228', '179.43.175.22', '45.248.9.172', '45.86.68.64', '129.226.91.205', '38.102.85.181',
    '45.39.198.18', '132.243.175.158'
)
$iocIpSet = @{}
foreach ($ip in $iocIps) { $iocIpSet[$ip] = $true }

$iocHashes = @{
    '92E0EF107B8F1091B57D552075417D246CB2ECE5ABEF48C85DA58D63C4BB7BBD' = 'Script loader (variante D)'
    'F004643FE2538EAE4051661E0A567498D46C81C934BF0E0A8EA2ED454E39CC41' = 'nw.exe (TDGate)'
    '848B00A1917641C94C516F7DF6F76CD15430067227FDCB8DBEFB75645C8F2259' = 'cve.exe'
    '64E12790CE9C2034A88F5AB07BBCE5FF7F44A0709E06B908A52DF239B0AB8CDB' = 'WINMM.dll (side-loading, variante E)'
    '9783CDD475C54EC21A035B5035C80329FA14BE830C71C7C133DE06ED98AD86D8' = 'zoom.exe utilise pour le side-loading (variante E)'
    'A976F0D51770B827DC18A34203D5553D09C95834183E8A614B648CE5F8963E01' = 'config_oegzvp.tmp (variante E)'
    '0C1ABD84493B0F6B8599C643FDFA448C3F48B50035F2DF16E09F4D1F803E39B7' = 'Rancongiciel Mallox (svchost.XXXXX.exe)'
    '56813D5B3E613D332CB471B1A777C111A87CB16BFA568A23B639F7BC16B17666' = 'Dropper nvm.exe'
}

# Motifs de requete (insensibles a la casse). Les caracteres Unicode sont ecrits en \uXXXX.
$markerRegex = New-Object System.Text.RegularExpressions.Regex(
    '%E2%80%9[CD]|%E2%80%A[89]|%u20(1c|1d|28|29)|%EF%BC%82|%uff02|[\u201C\u201D\u2028\u2029\uFF02]|aspnet_webadmin|winsxs|/\.{3,}/|Shared[+\s]Sub[+\s]New|HttpContext\.Current\.Response|Sub[+\s]R\(__ctrl\)|\bo_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|NEMESIIS|ENDNMSS',
    [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')
$stemStartRegex = New-Object System.Text.RegularExpressions.Regex('^/:[\u201D\uFF02"?],1\)', [System.Text.RegularExpressions.RegexOptions]'Compiled')

function Get-SharedLines {
    # Lit un fichier meme s'il est ouvert en ecriture par IIS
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

function Test-VersionAtLeast {
    param([string]$Actual, [string]$Expected)
    try { return ([version]$Actual -ge [version]$Expected) } catch { return $false }
}

function Get-CleanFileVersion {
    param([string]$Path)
    if (-not (Test-Path -Path $Path)) { return $null }
    $raw = (Get-Item -Path $Path -ErrorAction SilentlyContinue).VersionInfo.FileVersion
    if ($raw -match '^(\d+\.\d+\.\d+\.\d+)') { return $Matches[1] }
    return $raw
}

# --- 0. Systeme -------------------------------------------------------------------------------
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$osBuild = [int]$os.BuildNumber
$info['Serveur'] = $env:COMPUTERNAME
$info['Systeme'] = "{0} (build {1}.{2})" -f $os.Caption, $os.BuildNumber, (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
$info['Dernier demarrage'] = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
$info['PowerShell'] = $PSVersionTable.PSVersion.ToString()

# --- 1. Exposition ----------------------------------------------------------------------------
$w3svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
$info['Service IIS (W3SVC)'] = if ($w3svc) { "{0} / demarrage {1}" -f $w3svc.Status, $w3svc.StartType } else { 'absent' }

$featureState = [ordered]@{}
if (Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue) {
    foreach ($feature in (Get-WindowsFeature -Name 'Web-Server', 'Web-Asp-Net45', 'Web-Asp-Net', 'Web-ASP', 'Web-Net-Ext45', 'Web-Net-Ext' -ErrorAction SilentlyContinue)) {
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
$iisInstalled = [bool]$w3svc

$webAdminAvailable = [bool](Get-Module -ListAvailable -Name WebAdministration)
$siteRoots = @()
if ($webAdminAvailable) {
    Import-Module -Name WebAdministration -ErrorAction SilentlyContinue
    $sites = @(Get-Website -ErrorAction SilentlyContinue)
    $info['Sites IIS'] = ($sites | ForEach-Object {
        $bindings = ($_.bindings.Collection | ForEach-Object { "{0} {1}" -f $_.protocol, $_.bindingInformation }) -join ', '
        "{0} [{1}] : {2}" -f $_.name, $_.state, $bindings
    }) -join ' | '
    $siteRoots += ($sites | ForEach-Object { $_.physicalPath })
    $siteRoots += (Get-WebApplication -ErrorAction SilentlyContinue | ForEach-Object { $_.physicalPath })
    $siteRoots += (Get-WebVirtualDirectory -ErrorAction SilentlyContinue | ForEach-Object { $_.physicalPath })
} else {
    Add-Coverage 'Module WebAdministration absent : sites, journaux IIS et modules lus aux emplacements par defaut.'
}
$siteRoots += "$env:SystemDrive\inetpub\wwwroot"
$siteRoots = @($siteRoots | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path -Path $_ } | Sort-Object -Unique)

# --- 2. Niveau de correctif -------------------------------------------------------------------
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

$dll4Candidates = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
)
$dll4Versions = @($dll4Candidates | ForEach-Object { Get-CleanFileVersion -Path $_ } | Where-Object { $_ })
$dll4Lowest = $dll4Versions | Sort-Object -Property { [version]$_ } | Select-Object -First 1
$info['System.Web.dll 4.x'] = if ($dll4Lowest) { "{0} (corrigee : {1})" -f $dll4Lowest, $fixed4 } else { 'absente' }

switch ($osBuild) {
    14393 { $fixed2 = '2.0.50727.8990' }
    17763 { $fixed2 = '2.0.50727.9077' }
    { $_ -ge 20348 } { $fixed2 = '2.0.50727.9192' }
    default { $fixed2 = $null }
}
$dll2 = Get-CleanFileVersion -Path "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
$info['System.Web.dll 2.0 (ASP.NET 3.5)'] = if ($dll2) { "{0} (corrigee : {1})" -f $dll2, $fixed2 } else { 'absente' }

$decemberKbs = 'KB5137282', 'KB5137284', 'KB5137287', 'KB5137288', 'KB5137285', 'KB5137289', 'KB5137290', 'KB5137295', 'KB5134786', 'KB5139772'
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)
$kbFound = @($hotfixes | Where-Object { $decemberKbs -contains $_.HotFixID })
$info['KB de decembre presents'] = if ($kbFound) { ($kbFound | ForEach-Object { "{0} ({1})" -f $_.HotFixID, $(if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { 'date inconnue' }) }) -join ', ' } else { 'aucun' }
$info['Mises a jour installees depuis le 08/12'] = (($hotfixes | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge [datetime]'2026-12-08' } | ForEach-Object { $_.HotFixID }) -join ', ')

$rebootPending = (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$info['Redemarrage en attente'] = if ($rebootPending) { 'OUI' } else { 'non' }

# Verdict
$patch4Ok = ($null -eq $fixed4) -or (-not $dll4Lowest) -or (Test-VersionAtLeast -Actual $dll4Lowest -Expected $fixed4)
$patch2Ok = (-not $dll2) -or ($null -eq $fixed2) -or (Test-VersionAtLeast -Actual $dll2 -Expected $fixed2)
if (-not $iisInstalled -or -not $aspNetInstalled) {
    $verdict = 'NON EXPOSE : IIS ou ASP.NET non installe (mettre quand meme a jour .NET Framework).'
} elseif ($osBuild -lt 14393) {
    $verdict = 'EXPOSE SANS CORRECTIF : Windows Server 2012 / 2012 R2 ou anterieur, aucun correctif publie. Couper l''acces Internet et migrer.'
    Add-Finding 'CRITIQUE' 'Correctif' 'Systeme sans correctif publie pour CVE-2026-142748.'
} elseif ($null -eq $fixed4 -and $release) {
    $verdict = 'EXPOSE : .NET Framework 4.x anterieur a 4.6.2, hors support. Mettre a niveau .NET Framework.'
    Add-Finding 'CRITIQUE' 'Correctif' 'Version de .NET Framework non supportee.'
} elseif ($patch4Ok -and $patch2Ok -and -not $rebootPending) {
    $verdict = 'CORRIGE : System.Web.dll au niveau du correctif du 8 decembre 2026.'
} elseif ($patch4Ok -and $patch2Ok -and $rebootPending) {
    $verdict = 'CORRIGE SUR DISQUE MAIS REDEMARRAGE EN ATTENTE : le serveur reste vulnerable jusqu''au redemarrage.'
    Add-Finding 'ELEVE' 'Correctif' 'Redemarrage en attente apres mise a jour.'
} elseif ($kbFound -or $rebootPending) {
    $verdict = 'NON CORRIGE (mise a jour presente ou en cours, redemarrage necessaire) : redemarrer puis relancer ce script.'
    Add-Finding 'CRITIQUE' 'Correctif' 'System.Web.dll anterieure a la version corrigee malgre une mise a jour installee ou en attente.'
} else {
    $verdict = 'EXPOSE : correctif .NET Framework de decembre 2026 absent.'
    Add-Finding 'CRITIQUE' 'Correctif' "System.Web.dll $dll4Lowest anterieure a $fixed4."
}

# --- 3. Journaux IIS et HTTPERR ---------------------------------------------------------------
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
if ($logDirs.Count -gt 0) {
    $logFiles += @(Get-ChildItem -Path $logDirs -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate })
}
if (Test-Path -Path $httpErrDir) {
    $logFiles += @(Get-ChildItem -Path $httpErrDir -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate })
}
foreach ($logFile in $logFiles) {
    $fieldIndex = @{}
    try {
        foreach ($line in (Get-SharedLines -Path $logFile.FullName)) {
            if ($line.StartsWith('#')) {
                if ($line.StartsWith('#Fields:')) {
                    $fieldIndex = @{}
                    $names = $line.Substring(8).Trim().Split(' ')
                    for ($i = 0; $i -lt $names.Count; $i++) { $fieldIndex[$names[$i]] = $i }
                }
                continue
            }
            $logLinesRead++
            $parts = $line.Split(' ')
            $clientIp = if ($fieldIndex.ContainsKey('c-ip') -and $parts.Count -gt $fieldIndex['c-ip']) { $parts[$fieldIndex['c-ip']] } elseif ($fieldIndex.ContainsKey('src-ip') -and $parts.Count -gt $fieldIndex['src-ip']) { $parts[$fieldIndex['src-ip']] } else { '' }
            $stem = if ($fieldIndex.ContainsKey('cs-uri-stem') -and $parts.Count -gt $fieldIndex['cs-uri-stem']) { $parts[$fieldIndex['cs-uri-stem']] } elseif ($fieldIndex.ContainsKey('cs-uri') -and $parts.Count -gt $fieldIndex['cs-uri']) { $parts[$fieldIndex['cs-uri']] } else { '' }
            $reasons = @()
            if ($markerRegex.IsMatch($line)) { $reasons += 'motif d''exploitation' }
            if ($stem -and $stemStartRegex.IsMatch($stem)) { $reasons += 'chemin /:",1)' }
            if ($stem.Length -gt 259) { $reasons += "URL longue ($($stem.Length) car.)" }
            if ($clientIp -and $iocIpSet.ContainsKey($clientIp)) { $reasons += 'IP publiee' }
            if ($reasons.Count -gt 0) {
                $status = if ($fieldIndex.ContainsKey('sc-status') -and $parts.Count -gt $fieldIndex['sc-status']) { $parts[$fieldIndex['sc-status']] } else { '' }
                $dateValue = if ($fieldIndex.ContainsKey('date') -and $fieldIndex.ContainsKey('time')) { "{0} {1}" -f $parts[$fieldIndex['date']], $parts[$fieldIndex['time']] } else { '' }
                $shown = if ($line.Length -gt 300) { $line.Substring(0, 300) + '...' } else { $line }
                [void]$logHits.Add([PSCustomObject]@{
                    DateUTC = $dateValue; IP = $clientIp; Statut = $status; Raisons = ($reasons -join ', ')
                    Fichier = $logFile.FullName; Ligne = $shown
                })
            }
        }
        $logFilesRead++
    } catch {
        Add-Coverage "Journal non lu : $($logFile.FullName) ($($_.Exception.Message))"
    }
}
Add-Coverage ("Journaux IIS/HTTPERR : {0} fichier(s), {1} ligne(s) lues depuis le {2} dans : {3}" -f $logFilesRead, $logLinesRead, $Since, (($logDirs + $httpErrDir) -join ', '))
if ($logHits.Count -gt 0) {
    $exploitHits = @($logHits | Where-Object { $_.Raisons -match 'motif|chemin|IP publiee' })
    $longOnly = $logHits.Count - $exploitHits.Count
    if ($exploitHits.Count -gt 0) {
        $ipSummary = ($exploitHits | Group-Object -Property IP | Sort-Object -Property Count -Descending | Select-Object -First 10 | ForEach-Object { "{0} ({1})" -f $_.Name, $_.Count }) -join ', '
        Add-Finding 'ELEVE' 'Journaux IIS' ("{0} requete(s) avec motif d'exploitation ou IP publiee. Sources principales : {1}. Le code HTTP ne permet pas de conclure." -f $exploitHits.Count, $ipSummary)
    }
    if ($longOnly -gt 0) { Add-Finding 'MOYEN' 'Journaux IIS' "$longOnly requete(s) avec une URL de plus de 259 caracteres sans autre motif (a verifier, peut etre legitime)." }
    $logHits | Export-Csv -Path (Join-Path -Path $reportFolder -ChildPath 'journaux-iis-suspects.csv') -NoTypeInformation -Delimiter ';' -Encoding UTF8
}

# --- 4. Journal Application -------------------------------------------------------------------
try {
    $appErrors = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $sinceDate } -ErrorAction Stop |
        Where-Object { $_.Message -match 'Cannot use a leading \.\. to exit above the top directory|Impossible d.utiliser un \.\. de d.but' })
    Add-Coverage "Journal Application lu ($($appErrors.Count) erreur(s) de traversee ASP.NET)."
    if ($appErrors.Count -gt 0) {
        $first = ($appErrors | Sort-Object -Property TimeCreated | Select-Object -First 1).TimeCreated.ToString('yyyy-MM-dd HH:mm')
        Add-Finding 'ELEVE' 'Journal Application' "$($appErrors.Count) erreur(s) ASP.NET " leading .. " (tentatives d'exploitation), premiere le $first."
    }
} catch {
    if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { Add-Coverage 'Journal Application lu (aucun evenement sur la periode).' } else { Add-Coverage "Journal Application non lu ($($_.Exception.Message))." }
}

# --- 5. Fichiers ------------------------------------------------------------------------------
$knownNameRegex = '^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|KB\d+\.tmp|svc\.exe|svchost\.exe|p\.ps1|gp\.exe|s\.b64|nm-helper\.exe|netsvc\.exe|m15\.dll|iis2\.exe|cve\.exe|nw\.exe|nvm\.exe|b\.bat|winsvc\.exe|AGHelper_x64\.exe|zoom\.exe|WINMM\.dll|config_oegzvp\.tmp|hdbnljaf.*|zz_probe\.txt|w[0-9a-f]{8}\.aspx)$'
# Dossiers surveilles : listes des executables recents (C:\Windows\Temp, Public, ProgramData,
# profils de service et des pools IIS). Profils des autres comptes : noms et empreintes seulement.
$poolNames = @()
if ($webAdminAvailable) { $poolNames = @(Get-ChildItem -Path 'IIS:\AppPools' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) }
$watchedFolders = @("$env:WINDIR\Temp", "$env:PUBLIC", "$env:ProgramData", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\Temp", "$env:WINDIR\System32\config\systemprofile\AppData\Local\Temp")
$otherFolders = @()
foreach ($profileDir in @(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue)) {
    $profileTemp = Join-Path -Path $profileDir.FullName -ChildPath 'AppData\Local\Temp'
    if (-not (Test-Path -Path $profileTemp)) { continue }
    $isPoolProfile = ($poolNames -contains $profileDir.Name) -or ($profileDir.Name -match '(?i)^(\.NET v|Classic \.NET AppPool|DefaultAppPool)')
    if ($isPoolProfile) { $watchedFolders += $profileTemp } else { $otherFolders += $profileTemp }
}
$watchedFolders = @($watchedFolders | Where-Object { Test-Path -Path $_ })
$filesToHash = New-Object System.Collections.ArrayList
$recentWatched = New-Object System.Collections.ArrayList
foreach ($folder in ($watchedFolders + $otherFolders)) {
    $isWatched = $watchedFolders -contains $folder
    $isProgramData = ($folder -eq $env:ProgramData)
    $items = if ($isProgramData) { @(Get-ChildItem -Path $folder -File -Force -ErrorAction SilentlyContinue) } else { @(Get-ChildItem -Path $folder -File -Recurse -Force -ErrorAction SilentlyContinue) }
    foreach ($item in $items) {
        if ($item.Name -match $knownNameRegex) {
            Add-Finding 'ELEVE' 'Fichier connu' ("Nom de fichier publie dans les campagnes NemesIIS (modifie le {0})." -f $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $item.FullName
        }
        if ($item.LastWriteTime -ge $sinceDate -and $item.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|js|hta|tmp|b64|aspx)$' -and $item.Length -lt 60MB) {
            [void]$filesToHash.Add($item)
            if ($isWatched -and $item.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|hta)$') { [void]$recentWatched.Add($item) }
        }
    }
    $scope = if ($isWatched) { 'noms, empreintes et executables recents' } else { 'noms et empreintes' }
    Add-Coverage "Dossier analyse ($scope) : $folder"
}
if (Test-Path -Path "$env:ProgramData\netsvc") { Add-Finding 'ELEVE' 'Fichier connu' 'Dossier publie dans les campagnes NemesIIS.' "$env:ProgramData\netsvc" }
foreach ($mallox in @(Get-ChildItem -Path "$env:WINDIR\System32" -File -Filter 'svchost.*.exe' -ErrorAction SilentlyContinue)) {
    if ($mallox.Name -match '^svchost\.[A-Za-z0-9]{5}\.exe$') { Add-Finding 'CRITIQUE' 'Rancongiciel' 'Nom de fichier du rancongiciel Mallox observe apres exploitation NemesIIS.' $mallox.FullName; [void]$filesToHash.Add($mallox) }
}
foreach ($file in $filesToHash) {
    $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    if ($hash -and $iocHashes.ContainsKey($hash)) { Add-Finding 'CRITIQUE' 'Empreinte connue' "SHA-256 publie : $($iocHashes[$hash])." $file.FullName }
}
$recentExecutables = @($recentWatched)
if ($recentExecutables.Count -gt 0) {
    $list = ($recentExecutables | Select-Object -First 15 | ForEach-Object { "{0} ({1})" -f $_.FullName, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }) -join ' ; '
    Add-Finding 'INFO' 'Executables recents' "$($recentExecutables.Count) executable(s) ou script(s) crees depuis le $Since dans les dossiers temporaires / Public / ProgramData (a verifier) : $list"
}

# Web shells dans les sites
$execRegex = '(?i)Process\.Start|ProcessStartInfo|Assembly\.Load|\beval\s*\(|cmd\.exe|powershell|CreateObject\(\s*["'']WScript'
$inputRegex = '(?i)Request\s*(\[|\.(Item|Form|QueryString|Params|Files))'
foreach ($root in $siteRoots) {
    Add-Coverage "Racine web analysee : $root"
    foreach ($webFile in @(Get-ChildItem -Path $root -Recurse -File -Include '*.aspx', '*.ashx', '*.asmx', '*.asax', '*.asp', '*.config', '*.dll', '*.txt' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate })) {
        if ($webFile.Name -match '^(w[0-9a-f]{8}\.aspx|zz_probe\.txt)$') {
            Add-Finding 'CRITIQUE' 'Web shell' 'Nom de fichier publie (web shell NemesIIS).' $webFile.FullName
            continue
        }
        if ($webFile.Extension -match '^\.(aspx|ashx|asmx|asax|asp)$') {
            $content = Get-Content -Path $webFile.FullName -Raw -ErrorAction SilentlyContinue
            if ($content -and $content -match $execRegex -and $content -match $inputRegex) {
                Add-Finding 'ELEVE' 'Web shell possible' ("Page modifiee le {0} qui execute des commandes a partir de la requete." -f $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $webFile.FullName
            } else {
                Add-Finding 'INFO' 'Site modifie' ("Page modifiee le {0} (deploiement legitime ?)." -f $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $webFile.FullName
            }
        } elseif ($webFile.Extension -match '^\.(config|dll)$') {
            Add-Finding 'INFO' 'Site modifie' ("Fichier modifie le {0} (deploiement legitime ?)." -f $webFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $webFile.FullName
        }
    }
}

# Cache de compilation ASP.NET
$tempAspRoots = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files"
) | Where-Object { Test-Path -Path $_ }
$compiledRecent = 0
foreach ($tempRoot in $tempAspRoots) {
    Add-Coverage "Cache ASP.NET analyse : $tempRoot"
    foreach ($source in @(Get-ChildItem -Path $tempRoot -Recurse -File -Include '*.vb', '*.cs' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate })) {
        $hit = Select-String -Path $source.FullName -Pattern '(?i)#ExternalSource.*([\u201C\u201D\u2028\u2029\uFF02]|winsxs|aspnet_webadmin)|NEMESIIS' -List -ErrorAction SilentlyContinue
        if ($hit) { Add-Finding 'CRITIQUE' 'Cache ASP.NET' 'Source generee contenant une injection NemesIIS (page compilee sur ce serveur).' $source.FullName }
    }
    $winsxsDirs = @(Get-ChildItem -Path $tempRoot -Recurse -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)winsxs|aspnet_webadmin' })
    foreach ($dir in $winsxsDirs) { Add-Finding 'CRITIQUE' 'Cache ASP.NET' 'Dossier de compilation lie a la page WinSxS ciblee par NemesIIS.' $dir.FullName }
    $compiledRecent += @(Get-ChildItem -Path $tempRoot -Recurse -File -Include 'App_Web_*.dll', '*.compiled' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate }).Count
}
if ($compiledRecent -gt 0) { Add-Finding 'INFO' 'Cache ASP.NET' "$compiledRecent assemblage(s) compile(s) depuis le $Since (normal apres un redemarrage ou un deploiement ; a rapprocher des journaux IIS)." }

# --- 6. Persistance ---------------------------------------------------------------------------
$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce')
$runKeys += @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run" })
foreach ($key in $runKeys) {
    $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($prop in $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' }) {
        $value = [string]$prop.Value
        if ($prop.Name -match '^(WinComponent|WinUpdate|WinWatchdog)$') {
            Add-Finding 'CRITIQUE' 'Persistance' "Valeur Run publiee ($($prop.Name)) : $value" $key
        } elseif ($value -match '(?i)\\(Windows\\Temp|Users\\Public|ProgramData|AppData\\Local\\Temp)\\|-enc|encodedcommand|iex|downloadstring') {
            Add-Finding 'ELEVE' 'Persistance' "Valeur Run suspecte ($($prop.Name)) : $value" $key
        }
    }
}
if (Test-Path -Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk") {
    Add-Finding 'CRITIQUE' 'Persistance' 'Raccourci de demarrage publie.' "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk"
}
foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
    if ($task.TaskName -match '^(WinComponent|WinUpdate|WinWatchdog)$') {
        Add-Finding 'CRITIQUE' 'Persistance' "Tache planifiee publiee : $($task.TaskPath)$($task.TaskName)" ''
    }
}
$taskHighRegex = '(?i)\\(Windows\\Temp|Users\\Public|AppData\\Local\\Temp)\\|-e(nc|ncodedcommand)?\s|frombase64string|\biex\b|invoke-expression|downloadstring|downloadfile|invoke-webrequest|\birm\b|invoke-restmethod|certutil|bitsadmin|mshta|https?://'
foreach ($taskFile in @(Get-ChildItem -Path "$env:WINDIR\System32\Tasks" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $sinceDate -and $_.FullName -notmatch '\\Tasks\\Microsoft\\' })) {
    try {
        [xml]$taskXml = Get-Content -Path $taskFile.FullName -Raw -ErrorAction Stop
        $actions = @($taskXml.Task.Actions.Exec | ForEach-Object { ("{0} {1}" -f $_.Command, $_.Arguments).Trim() } | Where-Object { $_ })
    } catch {
        Add-Coverage "Tache planifiee non lue : $($taskFile.FullName)"
        continue
    }
    $when = $taskFile.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
    foreach ($action in $actions) {
        $expanded = [Environment]::ExpandEnvironmentVariables($action)
        if ($expanded -match $taskHighRegex) {
            Add-Finding 'ELEVE' 'Persistance' ("Tache planifiee creee ou modifiee le {0} avec une commande suspecte : {1}" -f $when, $action) $taskFile.FullName
        } elseif ($expanded -match '(?i)\\ProgramData\\|\\AppData\\|\b(powershell|pwsh|cmd|wscript|cscript|rundll32|regsvr32)(\.exe)?\b') {
            Add-Finding 'MOYEN' 'Persistance' ("Tache planifiee creee ou modifiee le {0}, commande a verifier : {1}" -f $when, $action) $taskFile.FullName
        }
    }
}
try {
    $services = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $sinceDate } -ErrorAction Stop)
    Add-Coverage "Journal Systeme lu ($($services.Count) service(s) installe(s))."
    foreach ($serviceEvent in $services) {
        Add-Finding 'MOYEN' 'Persistance' ("Service installe le {0} : {1}" -f $serviceEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm'), (($serviceEvent.Message -split "`r?`n" | Where-Object { $_ -match ':' } | Select-Object -First 3) -join ' / ')) ''
    }
} catch {
    if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { Add-Coverage 'Journal Systeme lu (aucun service installe).' } else { Add-Coverage "Journal Systeme non lu ($($_.Exception.Message))." }
}
try {
    $accountEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4732; StartTime = $sinceDate } -ErrorAction Stop)
    Add-Coverage "Journal Securite lu ($($accountEvents.Count) creation(s) de compte / ajout(s) a un groupe)."
    foreach ($accountEvent in $accountEvents) {
        $label = if ($accountEvent.Id -eq 4720) { 'Compte cree' } else { 'Membre ajoute a un groupe local' }
        Add-Finding 'ELEVE' 'Comptes' ("{0} le {1}." -f $label, $accountEvent.TimeCreated.ToString('yyyy-MM-dd HH:mm')) ''
    }
} catch {
    if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { Add-Coverage 'Journal Securite lu (aucune creation de compte ni ajout a un groupe).' } else { Add-Coverage "Journal Securite non lu ou audit inactif ($($_.Exception.Message))." }
}
try {
    $adminMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.Name })
    $info['Administrateurs locaux'] = $adminMembers -join ', '
} catch {
    $info['Administrateurs locaux'] = (net localgroup administrators 2>$null | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch '^(The command|La commande)' }) -join ', '
}
$recentPasswords = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.PasswordLastSet -and $_.PasswordLastSet -ge $sinceDate })
foreach ($user in $recentPasswords) {
    Add-Finding 'MOYEN' 'Comptes' ("Compte local {0} : mot de passe defini le {1} (creation ou changement)." -f $user.Name, $user.PasswordLastSet.ToString('yyyy-MM-dd HH:mm')) ''
}

# Microsoft Defender
if (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mpStatus) {
        $signatureDate = if ($mpStatus.AntivirusSignatureLastUpdated) { $mpStatus.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') } else { 'inconnue' }
        $info['Microsoft Defender'] = "protection temps reel : {0} ; signatures du {1}" -f $mpStatus.RealTimeProtectionEnabled, $signatureDate
        $detections = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $sinceDate })
        foreach ($detection in $detections) {
            Add-Finding 'ELEVE' 'Defender' ("Detection le {0} : menace {1}, processus {2}, ressources {3}" -f $detection.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'), $detection.ThreatID, $detection.ProcessName, ($detection.Resources -join ', ')) ''
        }
        $preferences = Get-MpPreference -ErrorAction SilentlyContinue
        $exclusions = @($preferences.ExclusionPath) + @($preferences.ExclusionProcess) + @($preferences.ExclusionExtension) | Where-Object { $_ }
        if ($exclusions.Count -gt 0) { Add-Finding 'INFO' 'Defender' ("Exclusions Defender a verifier : {0}" -f ($exclusions -join ', ')) '' }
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
        if ($image -and $image -notmatch '(?i)\\System32\\inetsrv\\|\\SysWOW64\\inetsrv\\|\\Microsoft\.NET\\Framework(64)?\\v[24]\.') {
            Add-Finding 'MOYEN' 'Module IIS' "Module global hors dossier standard : $($module.Name)" $image
        }
    }
}

# --- 7. Instantane : processus et connexions -------------------------------------------------
$allProcesses = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
$w3wpIds = @($allProcesses | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
$info['Processus w3wp.exe actifs'] = $w3wpIds.Count
$descendants = New-Object System.Collections.ArrayList
$queue = New-Object System.Collections.Queue
foreach ($id in $w3wpIds) { $queue.Enqueue($id) }
while ($queue.Count -gt 0) {
    $parentId = $queue.Dequeue()
    foreach ($child in @($allProcesses | Where-Object { $_.ParentProcessId -eq $parentId -and $_.Name -ne 'conhost.exe' })) {
        [void]$descendants.Add($child)
        $queue.Enqueue($child.ProcessId)
    }
}
foreach ($child in $descendants) {
    $severity = if ($child.Name -match '(?i)^(cmd|powershell|pwsh|whoami|hostname|ipconfig|net1?|certutil|curl|reg|schtasks|findstr|tasklist|netstat|systeminfo|rundll32|mshta|cscript|wscript)\.exe$') { 'CRITIQUE' } else { 'MOYEN' }
    Add-Finding $severity 'Processus' ("Processus lance par IIS en ce moment : {0} (PID {1}) {2}" -f $child.Name, $child.ProcessId, $child.CommandLine) ''
}
if (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    foreach ($connection in @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $iocIpSet.ContainsKey($_.RemoteAddress) })) {
        $owner = ($allProcesses | Where-Object { $_.ProcessId -eq $connection.OwningProcess } | Select-Object -First 1).Name
        Add-Finding 'CRITIQUE' 'Reseau' ("Connexion {0} vers une IP publiee {1}:{2} (processus {3})" -f $connection.State, $connection.RemoteAddress, $connection.RemotePort, $owner) ''
    }
}

# ---------------------------------------------------------------------------------------------
# Rapport (affiche en une fois)
# ---------------------------------------------------------------------------------------------
$severityOrder = @{ 'CRITIQUE' = 0; 'ELEVE' = 1; 'MOYEN' = 2; 'INFO' = 3 }
$sortedFindings = @($findings | Sort-Object -Property { $severityOrder[$_.Severite] })
$suspicious = @($sortedFindings | Where-Object { $_.Severite -ne 'INFO' -and $_.Categorie -ne 'Correctif' })

$report = New-Object System.Text.StringBuilder
[void]$report.AppendLine('==================== NemesIIS (CVE-2026-142748) ====================')
[void]$report.AppendLine(("Controle du {0} - recherche depuis le {1} - script Check-NemesIIS v1.1" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $Since))
[void]$report.AppendLine('')
[void]$report.AppendLine("VERDICT CORRECTIF : $verdict")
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
    foreach ($hit in ($logHits | Select-Object -First $MaxDisplay)) {
        [void]$report.AppendLine(("{0} | {1} | {2} | {3} | {4}" -f $hit.DateUTC, $hit.IP, $hit.Statut, $hit.Raisons, $hit.Ligne))
    }
}
[void]$report.AppendLine('')
[void]$report.AppendLine('-------------------- COUVERTURE --------------------')
foreach ($line in $coverage) { [void]$report.AppendLine(" - $line") }
[void]$report.AppendLine(' - Non couvert : historique des processus lances par IIS (ni audit 4688 ni Sysmon), code execute en memoire sans fichier.')
[void]$report.AppendLine('')
[void]$report.AppendLine('-------------------- LECTURE --------------------')
[void]$report.AppendLine(' - Le code HTTP des requetes ne permet pas de savoir si une tentative a reussi : seul le niveau de correctif fait foi pour la protection.')
[void]$report.AppendLine(' - En cas de constat CRITIQUE ou ELEVE hors correctif : isoler le serveur AVANT de le redemarrer, conserver ce dossier de rapport et les journaux IIS, prevenir Jesto Informatique.')
[void]$report.AppendLine(' - Apres compromission confirmee : reinitialiser les mots de passe du pool et des comptes de service, regenerer les cles machineKey ASP.NET, reconstruire si plus que de la reconnaissance a ete execute.')
[void]$report.AppendLine('')
[void]$report.AppendLine("Rapport enregistre dans : $reportFolder (merci de renvoyer ce dossier compresse).")

$reportText = $report.ToString()
$reportText | Out-File -FilePath (Join-Path -Path $reportFolder -ChildPath 'rapport.txt') -Encoding UTF8
$sortedFindings | Export-Csv -Path (Join-Path -Path $reportFolder -ChildPath 'constats.csv') -NoTypeInformation -Delimiter ';' -Encoding UTF8

Write-Host ''
Write-Output $reportText
