<#
.SYNOPSIS
    Contrôle du durcissement d'un poste Windows : protocoles anciens, pare-feu, journaux, identifiants,
    chiffrement, exposition, correctifs. Lecture seule, rapport HTML et CSV.

.DESCRIPTION
    Ne modifie aucun réglage du poste. Seuls les deux fichiers du rapport sont écrits.

    Droits administrateur non obligatoires. Sans eux, les contrôles que Windows réserve aux
    administrateurs (stratégie d'audit, journal Sécurité, exclusions de l'antivirus) sont notés « Non vérifié » et comptés
    en tête du rapport. Pour un contrôle complet, relancer en administrateur.

    Statuts :
      OK           conforme à la valeur attendue ;
      À corriger   réglage absent ou moins strict que la valeur attendue ;
      Info         constat à examiner, sans valeur attendue unique ;
      Non vérifié  lecture impossible (le plus souvent : droits administrateur requis).

    Note sur 100 : conformes / (conformes + à corriger). Un réglage affaibli compte double. Les « Info » et
    les « Non vérifié » ne comptent pas. La note est plafonnée à 50 en cas de défaut grave : pare-feu coupé,
    antivirus inactif, Windows sans correctifs, mot de passe en clair dans le registre.

    Chaque réglage est aussi comparé au réglage d'origine de Windows :
      Durci        conforme, et plus strict que le réglage d'origine ;
      Affaibli     à corriger, et moins strict que le réglage d'origine (souvent un dépannage oublié) ;
      Défaut       identique ou équivalent au réglage d'origine ;
      Indéterminé  réglage d'origine variable selon la version ou le matériel, ou sans objet.

    Références : CIS Microsoft Windows 11 Enterprise Benchmark, numérotation de la version 5.0.1
    (la 5.1.0 de septembre 2026 n'annonce que trois recommandations mises à jour). Les contrôles
    ajoutés par Jesto sont notés « Hors CIS ». Ce script n'est pas un audit CIS complet : le
    référentiel compte plusieurs centaines de recommandations.

    Avant de corriger un réglage sur un parc, le tester sur un poste : signature SMB, NTLM ou NetBIOS
    peuvent couper l'accès à un copieur ou à un NAS ancien.

    Code de sortie : 0 rien à corriger, 1 au moins un point à corriger, 3 erreur.

.PARAMETER DossierRapport
    Dossier du rapport. Par défaut : Documents\Jesto\DurcissementPoste.

.PARAMETER SansOuverture
    N'ouvre pas le rapport à la fin.

.EXAMPLE
    .\Get-DurcissementPoste.ps1
.EXAMPLE
    .\Get-DurcissementPoste.ps1 -DossierRapport 'C:\Temp' -SansOuverture

.NOTES
    Version   : 1.6 – 2026-12-22 (note sur 100)
    Auteur    : Jesto Informatique – www.jesto.fr
    Prérequis : Windows 10/11 ou Windows Server 2016 et plus, Windows PowerShell 5.1 ou PowerShell 7.
                Aucun module à installer, aucune connexion Internet nécessaire.
    Fichier enregistré en UTF-8 avec BOM : à conserver ainsi pour Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$DossierRapport = '',
    [switch]$SansOuverture
)

$ErrorActionPreference = 'Stop'
$VersionScript = '1.6'
$UrlCis = 'https://www.cisecurity.org/benchmark/microsoft_windows_desktop'
$JoursCorrectifMax = 35
$JoursSignatureMax = 3
$MessageAdmin = 'Droits administrateur requis'

#region Lecture
function Test-Administrateur {
    $identite = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identite)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Registre {
    # Valeur du registre (HKLM, vue 64 bits). $null si la clé ou la valeur est absente.
    # Un accès refusé lève une exception : ne pas le confondre avec une valeur absente.
    param([string]$Cle, [string]$Nom, [string]$Ruche = 'LocalMachine')
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$Ruche, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $sousCle = $base.OpenSubKey($Cle, $false)
        if ($null -eq $sousCle) { return $null }
        try { return $sousCle.GetValue($Nom, $null) } finally { $sousCle.Dispose() }
    } finally { $base.Dispose() }
}

function Get-RegistrePremier {
    # Première valeur trouvée dans une liste de clés (stratégie d'abord, réglage local ensuite)
    param([string[]]$Cles, [string]$Nom)
    foreach ($cle in $Cles) {
        $valeur = Get-Registre -Cle $cle -Nom $Nom
        if ($null -ne $valeur) { return $valeur }
    }
    return $null
}

function Get-EtatComposant {
    # Fonctionnalité facultative de Windows : 1 activée, 2 désactivée, 3 absente, $null inconnue
    param([string]$Nom)
    if ($null -eq $script:Composants) {
        $script:Composants = @{}
        foreach ($composant in @(Get-CimInstance -ClassName Win32_OptionalFeature)) { $script:Composants[$composant.Name] = [int]$composant.InstallState }
    }
    if ($script:Composants.Count -eq 0) { return $null }
    if ($script:Composants.ContainsKey($Nom)) { return $script:Composants[$Nom] }
    return 3
}

function Get-ProfilsParefeu {
    # État effectif du pare-feu, stratégies comprises
    $parefeu = New-Object -ComObject HNetCfg.FwPolicy2
    foreach ($profil in @(@(1, 'Domaine'), @(2, 'Privé'), @(4, 'Public'))) {
        [pscustomobject]@{
            Nom         = $profil[1]
            Actif       = [bool]$parefeu.FirewallEnabled($profil[0])
            BloqueEntree = ([int]$parefeu.DefaultInboundAction($profil[0]) -eq 0)
        }
    }
}

function Get-ModeDemarrage {
    # 1 = démarrage hérité (BIOS), 2 = UEFI, $null = inconnu. Aucun droit administrateur nécessaire.
    # Secure Boot n'existe qu'en UEFI ; la valeur PEFirmwareType manque sur certaines versions de Windows.
    if ((Get-Registre -Cle 'SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Nom 'UEFISecureBootEnabled') -eq 1) { return 2 }
    $valeur = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Control' -Nom 'PEFirmwareType'
    if ($valeur -in @(1, 2)) { return [int]$valeur }
    if ($env:firmware_type -eq 'UEFI') { return 2 }
    if ($env:firmware_type -in @('Legacy', 'BIOS')) { return 1 }
    $api = Add-Type -Namespace Jesto -Name Firmware -PassThru -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool GetFirmwareType(out uint type);'
    $type = [uint32]0
    if ($api::GetFirmwareType([ref]$type) -and $type -in @(1, 2)) { return [int]$type }
    return $null
}

function Get-StrategieAudit {
    # Stratégie d'audit effective : GUID de sous-catégorie -> 0 aucun, 1 succès, 2 échec, 3 les deux.
    # La sauvegarde donne une valeur numérique, indépendante de la langue de Windows.
    $fichier = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("audit_{0}.csv" -f [guid]::NewGuid().ToString('N'))
    try {
        $sortie = & "$env:SystemRoot\System32\auditpol.exe" /backup "/file:$fichier" 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $fichier)) { throw "auditpol : $sortie" }
        $table = @{}
        foreach ($ligne in (Get-Content -LiteralPath $fichier)) {
            if ($ligne -match '\{([0-9A-Fa-f-]{36})\}.*,(\d+)\s*$') { $table[$Matches[1].ToUpperInvariant()] = [int]$Matches[2] }
        }
        if ($table.Count -eq 0) { throw "Stratégie d'audit illisible." }
        return $table
    } finally {
        if (Test-Path -LiteralPath $fichier) { Remove-Item -LiteralPath $fichier -Force -ErrorAction SilentlyContinue }
    }
}

function Get-BitLockerExplorateur {
    # État vu par l'Explorateur, lisible sans droits administrateur
    $coquille = New-Object -ComObject Shell.Application
    return $coquille.NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')
}

function Get-SessionAdministrateur {
    # Le compte courant est-il membre du groupe Administrateurs, même sans élévation ?
    return [bool]((& "$env:SystemRoot\System32\whoami.exe" /groups /fo csv /nh) -match 'S-1-5-32-544')
}

function Get-ReglesParefeu {
    # Règles locales actives du pare-feu, dans les deux sens. Celles d'une stratégie de groupe ou d'Intune
    # ne sont pas listées par cette interface.
    $parefeu = New-Object -ComObject HNetCfg.FwPolicy2
    foreach ($regle in $parefeu.Rules) {
        if (-not $regle.Enabled) { continue }
        $entrante = ([int]$regle.Direction -eq 1)
        [pscustomobject]@{
            Nom       = [string]$regle.Name
            Entrante  = $entrante
            Bloque    = ([int]$regle.Action -eq 0)
            Profils   = [int]$regle.Profiles
            Protocole = [int]$regle.Protocol
            Ports     = $(if ($entrante) { [string]$regle.LocalPorts } else { [string]$regle.RemotePorts })
            Adresses  = [string]$regle.RemoteAddresses
            Groupe    = [string]$regle.Grouping
            Programme = "$($regle.ApplicationName)$($regle.ServiceName)"
            Fichier   = ([string]$regle.ApplicationName -split '\\')[-1]
            Service   = [string]$regle.ServiceName
        }
    }
}

function Test-ReglePort {
    # La règle vise-t-elle ce port ? Une règle sans port ne compte que si elle vise tous les programmes.
    param($Regle, [int]$Port, [int]$Protocole = 6)
    if ($Regle.Protocole -notin @($Protocole, 256)) { return $false }
    if ($Regle.Ports -in @('', '*')) { return [string]::IsNullOrEmpty($Regle.Programme) }
    foreach ($morceau in ($Regle.Ports -split ',')) {
        if ($morceau -match '^\s*(\d+)\s*-\s*(\d+)\s*$') { if ($Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true } }
        elseif ($morceau.Trim() -eq "$Port") { return $true }
    }
    return $false
}

function Get-ProfilsBloques {
    # Profils (1 domaine, 2 privé, 4 public) où une règle bloque ce port entrant pour tous.
    # Dans Windows, un blocage l'emporte sur une autorisation.
    param([int]$Port, [int]$Protocole = 6)
    $masque = 0
    foreach ($blocage in $script:Blocages) {
        if ($blocage.Adresses -in @('', '*') -and [string]::IsNullOrEmpty($blocage.Programme) -and (Test-ReglePort -Regle $blocage -Port $Port -Protocole $Protocole)) {
            $masque = $masque -bor ($blocage.Profils -band 7)
        }
    }
    return $masque
}

function Get-ProfilsJoignables {
    # Profils où un port TCP en écoute est joignable : pare-feu coupé ou permissif, ou règle qui l'autorise
    # sans blocage. En cas de doute, le port est donné comme joignable.
    param([int]$Port, [string]$Processus, [string[]]$Services = @())
    $masque = 0
    $bits = @{ 'Domaine' = 1; 'Privé' = 2; 'Public' = 4 }
    foreach ($profil in $profils) { if (-not $profil.Actif) { $masque = $masque -bor $bits[$profil.Nom] } }
    $sansFiltre = $masque
    foreach ($profil in $profils) { if ($profil.Actif -and -not $profil.BloqueEntree) { $masque = $masque -bor $bits[$profil.Nom] } }
    foreach ($regle in $regles) {
        if ($regle.Protocole -notin @(6, 256)) { continue }
        if ($regle.Fichier -and $regle.Fichier -ne $Processus -and $regle.Fichier -ne "$Processus.exe") { continue }
        if ($regle.Service -and $regle.Service -ne '*' -and $Services.Count -gt 0 -and $regle.Service -notin $Services) { continue }
        $tousPorts = $regle.Ports -in @('', '*')
        $portRpc = ($Port -eq 135 -and $regle.Ports -match 'RPC-?EPMap')
        if ($tousPorts -or $portRpc -or (Test-ReglePort -Regle $regle -Port $Port)) { $masque = $masque -bor ($regle.Profils -band 7) }
    }
    # Un blocage l'emporte, sauf là où le pare-feu est coupé
    return (($masque -band (-bnot (Get-ProfilsBloques -Port $Port))) -bor $sansFiltre)
}

function Test-RegleNeutralisee {
    # Règle d'autorisation sans effet sur les réseaux publics, car ses ports y sont bloqués.
    # Pour une règle ouverte à tous les ports, quelques ports courants servent d'échantillon.
    param($Regle)
    $ports = if ($Regle.Ports -in @('', '*')) { @(1024, 8080, 30000, 50000) } else {
        @(foreach ($morceau in ($Regle.Ports -split ',')) { if ($morceau -match '^\s*(\d+)') { [int]$Matches[1] } else { return $false } })
    }
    $protocoles = if ($Regle.Protocole -eq 256) { @(6, 17) } else { @($Regle.Protocole) }
    foreach ($protocole in $protocoles) {
        foreach ($port in $ports) { if (-not ((Get-ProfilsBloques -Port $port -Protocole $protocole) -band 4)) { return $false } }
    }
    return $true
}

function ConvertTo-Entier {
    param([string]$Adresse)
    $octets = ([System.Net.IPAddress]::Parse($Adresse.Trim())).GetAddressBytes()
    if ($octets.Count -ne 4) { throw 'IPv6' }
    return ([long]$octets[0] * 16777216) + ([long]$octets[1] * 65536) + ([long]$octets[2] * 256) + [long]$octets[3]
}

function Test-AdresseVisee {
    # L'adresse IPv4 est-elle dans la liste d'une règle (*, Internet, a.b.c.d, a.b.c.d/masque, début-fin) ?
    param([string]$Liste, [string]$Adresse)
    $cible = ConvertTo-Entier $Adresse
    foreach ($element in ($Liste -split ',')) {
        $texte = $element.Trim()
        if ($texte -in @('', '*', 'Internet')) { return $true }
        try {
            if ($texte -match '^([\d.]+)-([\d.]+)$') {
                if ($cible -ge (ConvertTo-Entier $Matches[1]) -and $cible -le (ConvertTo-Entier $Matches[2])) { return $true }
            } elseif ($texte -match '^([\d.]+)/([\d.]+)$') {
                $reseau = ConvertTo-Entier $Matches[1]
                $masque = if ($Matches[2] -like '*.*') { ConvertTo-Entier $Matches[2] } else { 4294967296 - [long][math]::Pow(2, 32 - [int]$Matches[2]) }
                if (($cible -band $masque) -eq ($reseau -band $masque)) { return $true }
            } elseif ($texte -match '^[\d.]+$') { if ($cible -eq (ConvertTo-Entier $texte)) { return $true } }
        } catch { continue }
    }
    return $false
}

function Get-CommandeOuverture {
    # Programme qui ouvre un type de fichier par double-clic : choix de l'utilisateur, puis réglage du poste
    param([string]$Extension)
    $type = Get-Registre -Ruche CurrentUser -Cle "Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$Extension\UserChoice" -Nom 'ProgId'
    if (-not $type) { $type = Get-Registre -Ruche CurrentUser -Cle "Software\Classes\$Extension" -Nom '' }
    if (-not $type) { $type = Get-Registre -Cle "SOFTWARE\Classes\$Extension" -Nom '' }
    if (-not $type) { return '' }
    $commande = Get-Registre -Ruche CurrentUser -Cle "Software\Classes\$type\shell\open\command" -Nom ''
    if (-not $commande) { $commande = Get-Registre -Cle "SOFTWARE\Classes\$type\shell\open\command" -Nom '' }
    return [string]$commande
}

function Get-NomsProfils {
    param([int]$Profils)
    return (@(@(1, 'domaine'), @(2, 'privé'), @(4, 'public')) | Where-Object { $Profils -band $_[0] } | ForEach-Object { $_[1] }) -join ', '
}

function Get-LogicielsInstalles {
    foreach ($source in @(@('LocalMachine', 'Registry64'), @('LocalMachine', 'Registry32'), @('CurrentUser', 'Registry64'))) {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$source[0], [Microsoft.Win32.RegistryView]$source[1])
        try {
            $cle = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', $false)
            if ($null -eq $cle) { continue }
            foreach ($nomCle in $cle.GetSubKeyNames()) {
                try {
                    $produit = $cle.OpenSubKey($nomCle, $false)
                    if ($null -ne $produit) { [string]$produit.GetValue('DisplayName', '') ; $produit.Dispose() }
                } catch { continue }
            }
            $cle.Dispose()
        } finally { $base.Dispose() }
    }
}

function Get-FinSupport {
    # Dates : learn.microsoft.com, « Windows 11 release information » et « Supported versions of Windows client »,
    # relevées le 22/12/2026. $null si la version n'est pas connue du script.
    param([int]$Build, [string]$Edition)
    $ltsc = $Edition -match '^(IoT)?EnterpriseS'
    $longue = $Edition -match '^(Enterprise|Education|IoTEnterprise)'
    $date = $null
    if ($ltsc) {
        $iot = $Edition -like 'IoT*'
        switch ($Build) {
            26100 { $date = $(if ($iot) { '2034-10-10' } else { '2029-10-09' }) }
            19044 { $date = $(if ($iot) { '2032-01-13' } else { '2027-01-12' }) }
            17763 { $date = '2029-01-09' }
            14393 { $date = '2026-10-13' }
            10240 { $date = '2025-10-14' }
        }
    } else {
        switch ($Build) {
            28000 { $date = $(if ($longue) { '2029-03-13' } else { '2028-03-14' }) }
            26300 { $date = $(if ($longue) { '2029-10-09' } else { '2028-10-10' }) }
            26200 { $date = $(if ($longue) { '2028-10-10' } else { '2027-10-12' }) }
            26100 { $date = $(if ($longue) { '2027-10-12' } else { '2026-10-13' }) }
            22631 { $date = $(if ($longue) { '2026-11-10' } else { '2025-11-11' }) }
            22621 { $date = $(if ($longue) { '2025-10-14' } else { '2024-10-08' }) }
            22000 { $date = $(if ($longue) { '2024-10-08' } else { '2023-10-10' }) }
            19045 { $date = '2025-10-14' }
        }
    }
    if ($null -eq $date) { return $null }
    return [datetime]::ParseExact($date, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
}

function Get-MembresAdministrateurs {
    $groupe = ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    $objet = [ADSI]"WinNT://$env:COMPUTERNAME/$groupe,group"
    foreach ($membre in @($objet.psbase.Invoke('Members'))) {
        $chemin = [string]$membre.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $membre, $null)
        $nom = ($chemin -replace '^WinNT://', '') -replace '/', '\'
        # Compte local : le groupe de travail ou le domaine placé devant le nom du poste n'apporte rien
        $nom = $nom -replace "^[^\\]+\\(?=$([regex]::Escape($env:COMPUTERNAME))\\)", ''
        # S-1-12-1 : utilisateur, groupe ou rôle Entra ID, que Windows ne sait pas nommer hors ligne
        if ($nom -match '^S-1-12-1-') { $nom = "compte ou rôle Entra ID ($nom)" }
        $nom
    }
}
#endregion

#region Enregistrement des contrôles
$script:Resultats = [System.Collections.Generic.List[object]]::new()
$script:Composants = $null

function Add-Resultat {
    param([string]$Famille, [string]$Controle, [string]$Statut, [string]$Constat, [string]$Attendu, [string]$Reference, [string]$Correction, [string]$Niveau = 'Indéterminé')
    $script:Resultats.Add([pscustomobject][ordered]@{
        'Famille'         = $Famille
        'Contrôle'        = $Controle
        'Statut'          = $Statut
        'Face à Windows'  = $Niveau
        'Constat'         = $Constat
        'Attendu'         = $Attendu
        'Référence'       = $Reference
        'Correction'      = $(if ($Statut -in @('À corriger', 'Info')) { $Correction } else { '' })
        'Lien'            = $(if ($Reference -like 'CIS*') { $UrlCis } else { '' })
    })
}

function Invoke-Controle {
    # Le bloc renvoie @(statut, constat) ou @(statut, constat, niveau). Une erreur donne « Non vérifié », jamais « OK ».
    param([string]$Famille, [string]$Controle, [string]$Attendu, [string]$Reference, [string]$Correction, [scriptblock]$Test)
    try {
        $retour = @(& $Test)
        if ($retour.Count -notin @(2, 3)) { throw "Résultat inattendu ($($retour.Count) éléments)." }
        # Un réglage n'est compté « Durci » que s'il est conforme, « Affaibli » que s'il est à corriger
        $niveau = if ($retour.Count -eq 3) { [string]$retour[2] } else { 'Indéterminé' }
        if ($retour[0] -notin @('OK', 'À corriger')) { $niveau = 'Indéterminé' }
        if (($niveau -eq 'Durci' -and $retour[0] -ne 'OK') -or ($niveau -eq 'Affaibli' -and $retour[0] -ne 'À corriger')) { $niveau = 'Défaut' }
        Add-Resultat -Famille $Famille -Controle $Controle -Statut $retour[0] -Constat $retour[1] -Attendu $Attendu -Reference $Reference -Correction $Correction -Niveau $niveau
    } catch {
        $exception = $_.Exception
        while ($exception.InnerException) { $exception = $exception.InnerException }
        $refus = ($exception -is [System.Security.SecurityException]) -or ($exception -is [System.UnauthorizedAccessException]) -or
            ($exception.Message -match 'refus|denied|unauthorized|non autoris|privil') -or ($exception.HResult -eq -2147024891)
        $constat = if ($refus -and -not $script:EstAdmin) { $MessageAdmin } else { "Lecture impossible : $($exception.Message)" }
        Add-Resultat -Famille $Famille -Controle $Controle -Statut 'Non vérifié' -Constat $constat -Attendu $Attendu -Reference $Reference -Correction ''
    }
}
function Get-Verdict { param([bool]$Conforme) if ($Conforme) { return 'OK' } else { return 'À corriger' } }
function Get-Niveau {
    # Comparaison au réglage d'origine de Windows
    param([bool]$Durci, [bool]$Affaibli)
    if ($Affaibli) { return 'Affaibli' }
    if ($Durci) { return 'Durci' }
    return 'Défaut'
}
function Get-Texte { param($Valeur) if ($null -eq $Valeur) { return 'non défini' } else { return [string]$Valeur } }
#endregion

#region Contexte
if ($env:OS -ne 'Windows_NT') { Write-Output '[ERREUR] Ce script se lance sous Windows.'; exit 3 }
$script:EstAdmin = Test-Administrateur
$cleVersion = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$systeme = Get-CimInstance -ClassName Win32_OperatingSystem
$ordinateur = Get-CimInstance -ClassName Win32_ComputerSystem
$build = [int]$systeme.BuildNumber
$revision = Get-Registre -Cle $cleVersion -Nom 'UBR'
$edition = [string](Get-Registre -Cle $cleVersion -Nom 'EditionID')
$versionWindows = [string](Get-Registre -Cle $cleVersion -Nom 'DisplayVersion')
$estServeur = ([int]$systeme.ProductType -ne 1)
$estControleur = ([int]$systeme.ProductType -eq 2)
$estDomaine = [bool]$ordinateur.PartOfDomain
$estEntreprise = $edition -match '^(Enterprise|Education|IoTEnterprise)'
$estFamille = $edition -match '^Core'
$PolSys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$Lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
$PolWin = 'SOFTWARE\Policies\Microsoft\Windows'

Write-Output "Contrôle du durcissement de $env:COMPUTERNAME en cours (lecture seule)..."
#endregion

#region 1. Protocoles anciens
$f = 'Protocoles anciens'
Invoke-Controle $f 'SMBv1, côté serveur' 'Désactivé' 'CIS 18.4.3' 'Supprimer la fonctionnalité facultative « Support de partage de fichiers SMB 1.0/CIFS ».' {
    $etat = Get-EtatComposant -Nom 'SMB1Protocol-Server'
    if ($null -eq $etat) { $etat = Get-EtatComposant -Nom 'SMB1Protocol' }
    $cle = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Nom 'SMB1'
    if ($cle -eq 0) { return @('OK', 'Désactivé par le registre (SMB1 = 0)', 'Durci') }
    if ($null -eq $etat) { throw 'État de la fonctionnalité SMBv1 inconnu.' }
    if ($etat -ne 1) { return @('OK', 'Composant SMBv1 serveur désactivé ou absent', 'Défaut') }
    @('À corriger', 'Composant SMBv1 serveur installé et actif', $(if ($build -ge 17763) { 'Affaibli' } else { 'Indéterminé' }))
}
Invoke-Controle $f 'SMBv1, côté client' 'Désactivé' 'CIS 18.4.2' 'Supprimer la fonctionnalité facultative « Client SMB 1.0/CIFS » ; remplacer ou reconfigurer l''appareil qui en dépend.' {
    $demarrage = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Services\mrxsmb10' -Nom 'Start'
    if ($null -eq $demarrage) { return @('OK', 'Pilote client SMBv1 absent', 'Défaut') }
    @((Get-Verdict ($demarrage -eq 4)), "Pilote client SMBv1 présent (démarrage = $demarrage, 4 = désactivé)", $(if ($demarrage -eq 4) { 'Durci' } elseif ($build -ge 17763) { 'Affaibli' } else { 'Indéterminé' }))
}
Invoke-Controle $f 'Niveau d''authentification NTLM' 'LmCompatibilityLevel = 5 (NTLMv2 seul)' 'CIS 2.3.11.6' 'Stratégie « Niveau d''authentification LAN Manager » : envoyer uniquement une réponse NTLMv2, refuser LM et NTLM.' {
    $niveau = Get-Registre -Cle $Lsa -Nom 'LmCompatibilityLevel'
    if ($null -eq $niveau) { return @('À corriger', 'Non défini : réglage par défaut de Windows (niveau 3)', 'Défaut') }
    @((Get-Verdict ($niveau -ge 5)), "LmCompatibilityLevel = $niveau", (Get-Niveau -Durci ($niveau -gt 3) -Affaibli ($niveau -lt 3)))
}
Invoke-Controle $f 'LLMNR (résolution de noms multidiffusion)' 'Désactivé (EnableMulticast = 0)' 'CIS 18.6.4.4' 'Stratégie « Désactiver la résolution de noms multidiffusion » : activée.' {
    $v = Get-Registre -Cle 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Nom 'EnableMulticast'
    @((Get-Verdict ($v -eq 0 -and $null -ne $v)), "EnableMulticast : $(Get-Texte $v)$(if ($null -eq $v) { ', LLMNR actif par défaut' })", (Get-Niveau -Durci ($null -ne $v -and $v -eq 0) -Affaibli ($false)))
}
Invoke-Controle $f 'NetBIOS sur TCP/IP' 'Désactivé sur chaque carte, ou stratégie NetBIOS définie' 'CIS 18.6.4.2' 'Désactiver NetBIOS sur les cartes (option WINS ou DHCP), ou stratégie « Configurer les paramètres NetBIOS ».' {
    $strategie = Get-Registre -Cle 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Nom 'EnableNetbios'
    if ($strategie -eq 0 -and $null -ne $strategie) { return @('OK', 'Résolution NetBIOS désactivée par stratégie', 'Durci') }
    $cartes = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True')
    $actives = @($cartes | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
    if ($cartes.Count -eq 0) { return @('Info', 'Aucune carte réseau active') }
    if ($actives.Count -eq 0) { return @('OK', "Désactivé sur $($cartes.Count) carte(s) active(s)", 'Durci') }
    if ($strategie -eq 2) { return @('OK', 'Désactivé par stratégie sur les réseaux publics (actif ailleurs)', 'Durci') }
    @('À corriger', "Non désactivé sur : $(($actives | ForEach-Object { $_.Description }) -join ', ')", 'Défaut')
}
Invoke-Controle $f 'mDNS (découverte de noms sur le réseau local)' 'Désactivé (EnableMDNS = 0)' 'CIS 18.6.4.1' 'Stratégie « Configurer le protocole mDNS » : désactivé. À tester : la découverte automatique d''imprimantes ou d''écrans sans fil peut en dépendre.' {
    $v = Get-RegistrePremier -Cles @('SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'SYSTEM\CurrentControlSet\Services\Dnscache\Parameters') -Nom 'EnableMDNS'
    $coupe = ($null -ne $v -and $v -eq 0)
    @((Get-Verdict $coupe), "EnableMDNS : $(Get-Texte $v)$(if ($null -eq $v) { ', mDNS actif par défaut' })", (Get-Niveau -Durci $coupe -Affaibli $false))
}
Invoke-Controle $f 'WPAD (recherche automatique d''un proxy)' 'Désactivé (DisableWpad = 1)' 'Hors CIS' 'Mettre DisableWpad à 1. À éviter si votre réseau distribue son proxy par ce moyen.' {
    $v = Get-Registre -Cle 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' -Nom 'DisableWpad'
    @((Get-Verdict ($v -eq 1)), "DisableWpad : $(Get-Texte $v)$(if ($null -eq $v) { ', WPAD actif par défaut' })", (Get-Niveau -Durci ($v -eq 1) -Affaibli $false))
}
Invoke-Controle $f 'Accès invité SMB non sécurisé' 'Refusé' 'CIS 18.6.8.4' 'Stratégie « Activer les ouvertures de session invité non sécurisées » : désactivée.' {
    $v = Get-RegistrePremier -Cles @("$PolWin\LanmanWorkstation", 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters') -Nom 'AllowInsecureGuestAuth'
    $refuse = $estEntreprise -or $estServeur -or ($build -ge 26100 -and -not $estFamille)
    if ($null -ne $v) { return @((Get-Verdict ($v -eq 0)), "AllowInsecureGuestAuth = $v", (Get-Niveau -Durci ($v -eq 0 -and -not $refuse) -Affaibli ($v -ne 0 -and $refuse))) }
    @((Get-Verdict $refuse), "Non défini : $(if ($refuse) { 'refusé' } else { 'accepté' }) par défaut sur cette édition de Windows", 'Défaut')
}
Invoke-Controle $f 'Énumération anonyme des comptes et des partages' 'Interdite' 'CIS 2.3.10.2 et 2.3.10.3' 'Stratégies « Ne pas autoriser l''énumération anonyme des comptes SAM » et « ... et partages SAM » : activées.' {
    $sam = Get-Registre -Cle $Lsa -Nom 'RestrictAnonymousSAM'
    $partages = Get-Registre -Cle $Lsa -Nom 'RestrictAnonymous'
    @((Get-Verdict (($null -eq $sam -or $sam -eq 1) -and $partages -ge 1)), "Comptes : $(if ($null -eq $sam -or $sam -eq 1) { 'interdite' } else { 'autorisée' }) ; comptes et partages : $(if ($partages -ge 1) { 'interdite' } else { 'autorisée' })", (Get-Niveau -Durci ($partages -ge 1) -Affaibli ($null -ne $sam -and $sam -ne 1)))
}
#endregion

#region 2. Pare-feu
$f = 'Pare-feu Windows'
$profils = $null
$erreurParefeu = $null
try { $profils = @(Get-ProfilsParefeu) } catch { $erreurParefeu = $_ }
$parefeuTiers = @()
if (-not $estServeur) { try { $parefeuTiers = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName FirewallProduct | ForEach-Object { $_.displayName }) } catch { $parefeuTiers = @() } }
$toutesRegles = @()
$erreurRegles = $null
try { $toutesRegles = @(Get-ReglesParefeu) } catch { $erreurRegles = $_ }
$regles = @($toutesRegles | Where-Object { $_.Entrante -and -not $_.Bloque })
$script:Blocages = @($toutesRegles | Where-Object { $_.Entrante -and $_.Bloque })
$i = 0
foreach ($nom in @('Domaine', 'Privé', 'Public')) {
    $i++
    Invoke-Controle $f "Profil $($nom.ToLower())" 'Actif, connexions entrantes bloquées par défaut' "CIS 9.$i.1 et 9.$i.2" 'Activer le pare-feu sur ce profil et bloquer les connexions entrantes par défaut.' {
        if ($erreurParefeu) { throw $erreurParefeu }
        $p = $profils | Where-Object { $_.Nom -eq $nom }
        @((Get-Verdict ($p.Actif -and $p.BloqueEntree)), "$(if ($p.Actif) { 'Actif' } else { 'Inactif' }), entrées $(if ($p.BloqueEntree) { 'bloquées' } else { 'autorisées' }) par défaut$(if ($parefeuTiers.Count -gt 0) { ". Pare-feu tiers déclaré : $($parefeuTiers -join ', ')" })", $(if ($parefeuTiers.Count -gt 0) { 'Indéterminé' } else { (Get-Niveau -Durci ($false) -Affaibli (-not ($p.Actif -and $p.BloqueEntree))) }))
    }
}
Invoke-Controle $f 'Ouvertures sur les réseaux publics' 'Aucun port d''administration ouvert à toutes les adresses' 'Hors CIS' 'Désactiver les règles inutiles, ou les limiter au profil domaine ou privé et à des adresses précises.' {
    if ($erreurRegles) { throw $erreurRegles }
    $ouvertes = @($regles | Where-Object { ($_.Profils -band 4) -and $_.Adresses -in @('', '*') })
    $sensibles = @(foreach ($regle in $ouvertes) {
        $ports = @(21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986 | Where-Object { (Test-ReglePort -Regle $regle -Port $_) -and -not ((Get-ProfilsBloques -Port $_) -band 4) })
        if ($ports.Count -gt 0) { "$($regle.Nom) ($(if ($ports.Count -gt 5) { 'tous les ports' } else { $ports -join ', ' }))" }
    }) | Select-Object -Unique
    if (@($sensibles).Count -gt 0) { return @('À corriger', "Ports sensibles ouverts à toutes les adresses : $(@($sensibles) -join ' ; ')", 'Affaibli') }
    # Les règles livrées avec Windows ou avec une application du Store ont un groupe qui commence par @
    $ajoutees = @($ouvertes | Where-Object { $_.Groupe -notlike '@*' -and $_.Protocole -in @(6, 17, 256) } | ForEach-Object { $_.Nom } | Select-Object -Unique)
    if ($ajoutees.Count -eq 0) { return @('OK', 'Aucune règle ajoutée ouverte à toutes les adresses', 'Défaut') }
    $actives = @($ouvertes | Where-Object { $_.Groupe -notlike '@*' -and $_.Protocole -in @(6, 17, 256) -and -not (Test-RegleNeutralisee -Regle $_) } | ForEach-Object { $_.Nom } | Select-Object -Unique)
    if ($actives.Count -eq 0) { return @('OK', "$($ajoutees.Count) règle(s) ajoutée(s), toutes neutralisées par une règle de blocage", 'Durci') }
    $ajoutees = $actives
    @('Info', "$($ajoutees.Count) règle(s) ajoutée(s) par des logiciels : $(($ajoutees | Select-Object -First 8) -join ', ')$(if ($ajoutees.Count -gt 8) { '...' })")
}
Invoke-Controle $f 'Partage de fichiers (SMB) vers Internet' 'Sortie bloquée sur le port 445' 'Hors CIS' 'Créer une règle sortante qui bloque le port 445 vers les adresses publiques : elle évite l''envoi d''empreintes de mots de passe à un serveur pirate.' {
    if ($erreurRegles) { throw $erreurRegles }
    $masque = 0
    foreach ($regle in @($toutesRegles | Where-Object { -not $_.Entrante -and $_.Bloque -and [string]::IsNullOrEmpty($_.Programme) })) {
        if (-not (Test-ReglePort -Regle $regle -Port 445)) { continue }
        # Trois adresses publiques servent d'échantillon
        if (@('8.8.8.8', '52.10.20.30', '185.10.20.30' | Where-Object { -not (Test-AdresseVisee -Liste $regle.Adresses -Adresse $_) }).Count -eq 0) { $masque = $masque -bor ($regle.Profils -band 7) }
    }
    if ($masque -eq 7) { return @('OK', 'Bloqué par une règle locale du pare-feu', 'Durci') }
    if ($masque) { return @('À corriger', "Bloqué seulement sur le profil $(Get-NomsProfils $masque)", 'Défaut') }
    @('À corriger', 'Aucune règle locale ne le bloque', 'Défaut')
}
Invoke-Controle $f 'Journal du pare-feu' 'Paquets rejetés journalisés, 16 384 Ko ou plus, sur les trois profils' 'CIS 9.x.5 et 9.x.6' 'Activer la journalisation des paquets ignorés et porter la taille du journal à 16 384 Ko.' {
    $manques = @()
    foreach ($p in @(@('Domaine', 'DomainProfile', 'DomainProfile'), @('Privé', 'PrivateProfile', 'StandardProfile'), @('Public', 'PublicProfile', 'PublicProfile'))) {
        $cles = @("SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p[1])\Logging", "SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($p[2])\Logging")
        $rejets = Get-RegistrePremier -Cles $cles -Nom 'LogDroppedPackets'
        $taille = Get-RegistrePremier -Cles $cles -Nom 'LogFileSize'
        if ($rejets -ne 1 -or $taille -lt 16384) { $manques += "$($p[0]) (rejets : $(if ($rejets -eq 1) { 'oui' } else { 'non' }), taille : $(if ($taille) { "$taille Ko" } else { 'par défaut' }))" }
    }
    if ($manques.Count -eq 0) { return @('OK', 'Journalisation conforme sur les trois profils', 'Durci') }
    @('À corriger', ($manques -join ' ; '), 'Défaut')
}
#endregion

#region 3. Journaux et supervision
$f = 'Journaux et supervision'
foreach ($j in @(@('Security', 'Sécurité', 196608, 'CIS 18.10.26.2.2', 20480), @('System', 'Système', 32768, 'CIS 18.10.26.4.2', 20480), @('Application', 'Application', 32768, 'CIS 18.10.26.1.2', 20480), @('Microsoft-Windows-PowerShell/Operational', 'PowerShell', 32768, 'Hors CIS', 15360))) {
    Invoke-Controle $f "Taille du journal $($j[1])" ("{0:N0} Ko ou plus" -f $j[2]) $j[3] "Augmenter la taille maximale du journal : plus il est grand, plus on remonte loin après un incident." {
        $taille = $null
        $strategie = Get-Registre -Cle "$PolWin\EventLog\$($j[0])" -Nom 'MaxSize'
        if ($strategie) { $taille = [long]$strategie } else {
            $taille = [long]((Get-WinEvent -ListLog $j[0]).MaximumSizeInBytes / 1KB)
        }
        $anciennete = ''
        try {
            $premier = Get-WinEvent -LogName $j[0] -Oldest -MaxEvents 1
            $anciennete = ", remonte à $([math]::Floor(((Get-Date) - $premier.TimeCreated).TotalDays)) jour(s)"
        } catch { $anciennete = '' }
        @((Get-Verdict ($taille -ge $j[2])), ("{0:N0} Ko{1}" -f $taille, $anciennete), (Get-Niveau -Durci ($taille -ge $j[2]) -Affaibli ($taille -lt $j[4])))
    }
}
Invoke-Controle $f 'Journal des requêtes DNS' 'Activé' 'Hors CIS' 'Activer le journal Microsoft-Windows-DNS-Client/Operational et porter sa taille à 100 Mo : il montre quels sites un programme a contactés.' {
    $journal = Get-WinEvent -ListLog 'Microsoft-Windows-DNS-Client/Operational'
    $actif = [bool]$journal.IsEnabled
    @((Get-Verdict $actif), $(if ($actif) { "Activé, {0:N0} Ko" -f ($journal.MaximumSizeInBytes / 1KB) } else { 'Désactivé (réglage d''origine)' }), (Get-Niveau -Durci $actif -Affaibli $false))
}
Invoke-Controle $f 'Journalisation des blocs de script PowerShell' 'Activée' 'CIS 18.10.88.1' 'Stratégie « Activer la journalisation de blocs de scripts PowerShell » : activée.' {
    $v = Get-Registre -Cle "$PolWin\PowerShell\ScriptBlockLogging" -Nom 'EnableScriptBlockLogging'
    @((Get-Verdict ($v -eq 1)), "EnableScriptBlockLogging : $(Get-Texte $v)", (Get-Niveau -Durci ($v -eq 1) -Affaibli ($null -ne $v -and $v -eq 0)))
}
Invoke-Controle $f 'Ligne de commande dans les créations de processus' 'Enregistrée' 'CIS 18.9.3.1' 'Stratégie « Inclure une ligne de commande dans les événements de création de processus » : activée.' {
    $v = Get-Registre -Cle "$PolSys\Audit" -Nom 'ProcessCreationIncludeCmdLine_Enabled'
    @((Get-Verdict ($v -eq 1)), "ProcessCreationIncludeCmdLine_Enabled : $(Get-Texte $v)", (Get-Niveau -Durci ($v -eq 1) -Affaibli ($false)))
}
$audit = $null
$erreurAudit = $null
if ($script:EstAdmin) { try { $audit = Get-StrategieAudit } catch { $erreurAudit = $_ } }
$libelles = @('aucun', 'succès', 'échecs', 'succès et échecs')
foreach ($a in @(
        @('ouvertures de session', '0CCE9215-69AE-11D9-BED3-505054503030', 3, 'CIS 17.5.4', $(if ($estServeur) { 3 } else { 1 })),
        @('validation des identifiants', '0CCE923F-69AE-11D9-BED3-505054503030', 3, 'CIS 17.1.1', $(if ($estServeur) { 1 } else { 0 })),
        @('verrouillage de compte', '0CCE9217-69AE-11D9-BED3-505054503030', 2, 'CIS 17.5.1', 1),
        @('gestion des comptes d''utilisateurs', '0CCE9235-69AE-11D9-BED3-505054503030', 3, 'CIS 17.2.3', 1),
        @('gestion des groupes de sécurité', '0CCE9237-69AE-11D9-BED3-505054503030', 1, 'CIS 17.2.2', 1),
        @('création de processus', '0CCE922B-69AE-11D9-BED3-505054503030', 1, 'CIS 17.3.2', 0))) {
    Invoke-Controle $f "Audit : $($a[0])" $libelles[$a[2]] $a[3] 'Configuration avancée de la stratégie d''audit : activer cette sous-catégorie.' {
        if (-not $script:EstAdmin) { return @('Non vérifié', $MessageAdmin) }
        if ($erreurAudit) { throw $erreurAudit }
        $v = if ($audit.ContainsKey($a[1])) { $audit[$a[1]] -band 3 } else { 0 }
        @((Get-Verdict (($v -band $a[2]) -eq $a[2])), $libelles[$v], (Get-Niveau -Durci (($v -band $a[4]) -eq $a[4] -and $v -ne $a[4]) -Affaibli (($v -band $a[4]) -ne $a[4])))
    }
}
#endregion

#region 4. Identifiants
$f = 'Identifiants et comptes'
Invoke-Controle $f 'WDigest (mots de passe en clair en mémoire)' 'Désactivé' 'CIS 18.4.7' 'Supprimer la valeur UseLogonCredential ou la mettre à 0.' {
    $v = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Nom 'UseLogonCredential'
    @((Get-Verdict ($null -eq $v -or $v -eq 0)), $(if ($null -eq $v) { 'Non défini : désactivé par défaut' } else { "UseLogonCredential = $v" }), (Get-Niveau -Durci ($false) -Affaibli ($null -ne $v -and $v -ne 0)))
}
Invoke-Controle $f 'Protection LSA (LSASS en processus protégé)' 'Active' 'CIS 18.9.27.2' 'Stratégie « Configurer LSASS pour s''exécuter en tant que processus protégé » : activée avec verrou UEFI. À tester avec les lecteurs de cartes et agents tiers.' {
    $v = Get-Registre -Cle $Lsa -Nom 'RunAsPPL'
    if ($v -in @(1, 2)) { return @('OK', "RunAsPPL = $v", $(if ($build -lt 22621) { 'Durci' } else { 'Indéterminé' })) }
    $evenement = $null
    try { $evenement = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Wininit'; Id = 12; StartTime = $systeme.LastBootUpTime.AddMinutes(-5) } -MaxEvents 1 } catch { $evenement = $null }
    if ($evenement) { return @('OK', 'LSASS démarré en processus protégé (événement Wininit 12)', 'Défaut') }
    @('À corriger', "RunAsPPL : $(Get-Texte $v), aucun démarrage protégé trouvé dans le journal Système")
}
Invoke-Controle $f 'Credential Guard' 'Actif (éditions Entreprise et Éducation)' 'CIS 18.9.5.5' 'Sur une édition Entreprise ou Éducation : activer Credential Guard par stratégie (Device Guard).' {
    $garde = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
    if (@($garde.SecurityServicesRunning) -contains 1) { return @('OK', 'En cours d''exécution', $(if ($build -lt 22621) { 'Durci' } else { 'Indéterminé' })) }
    if (-not $estEntreprise -and -not $estServeur) { return @('Info', "Inactif : non inclus dans l'édition $edition") }
    @('À corriger', 'Inactif')
}
Invoke-Controle $f 'Stockage des empreintes LM' 'Interdit' 'Hors CIS' 'Stratégie « Ne pas stocker de valeurs de hachage de niveau LAN Manager » : activée.' {
    $v = Get-Registre -Cle $Lsa -Nom 'NoLMHash'
    @((Get-Verdict ($null -eq $v -or $v -eq 1)), $(if ($null -eq $v) { 'Non défini : interdit par défaut' } else { "NoLMHash = $v" }), (Get-Niveau -Durci ($false) -Affaibli ($null -ne $v -and $v -ne 1)))
}
Invoke-Controle $f 'Ouvertures de session mises en cache' '4 ou moins' 'CIS 2.3.7.6' 'Réduire le nombre d''ouvertures de session mises en cache, sans descendre à 0 sur un portable.' {
    $v = Get-Registre -Cle "$cleVersion\Winlogon" -Nom 'CachedLogonsCount'
    $n = if ($null -eq $v) { 10 } else { [int]$v }
    if (-not $estDomaine) { return @('Info', "$n (poste hors domaine Active Directory : peu d'effet)") }
    @((Get-Verdict ($n -le 4)), "$n", (Get-Niveau -Durci ($n -le 4) -Affaibli ($n -gt 10)))
}
Invoke-Controle $f 'Compte Administrateur intégré' 'Désactivé' 'Hors CIS' 'Désactiver le compte intégré et utiliser un compte d''administration nominatif ou géré par LAPS.' {
    $compte = Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount = True' | Where-Object { $_.SID -like 'S-1-5-21-*-500' }
    if (-not $compte) { return @('Info', 'Compte introuvable') }
    @((Get-Verdict ([bool]$compte.Disabled)), "$($compte.Name) : $(if ($compte.Disabled) { 'désactivé' } else { 'actif' })", (Get-Niveau -Durci ($estServeur -and $compte.Disabled) -Affaibli (-not $estServeur -and -not $compte.Disabled)))
}
Invoke-Controle $f 'Compte Invité' 'Désactivé' 'CIS 2.3.1.1' 'Désactiver le compte Invité.' {
    $compte = Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount = True' | Where-Object { $_.SID -like 'S-1-5-21-*-501' }
    if (-not $compte) { return @('Info', 'Compte introuvable') }
    @((Get-Verdict ([bool]$compte.Disabled)), "$($compte.Name) : $(if ($compte.Disabled) { 'désactivé' } else { 'actif' })", (Get-Niveau -Durci ($false) -Affaibli (-not $compte.Disabled)))
}
Invoke-Controle $f 'Ouverture de session automatique' 'Désactivée, sans mot de passe enregistré' 'CIS 18.5.1' 'Supprimer la valeur DefaultPassword et mettre AutoAdminLogon à 0, puis changer ce mot de passe : il était lisible par tous.' {
    $motDePasse = Get-Registre -Cle "$cleVersion\Winlogon" -Nom 'DefaultPassword'
    $auto = Get-Registre -Cle "$cleVersion\Winlogon" -Nom 'AutoAdminLogon'
    if (-not [string]::IsNullOrEmpty([string]$motDePasse)) { return @('À corriger', 'Un mot de passe est enregistré en clair dans le registre (valeur non affichée ici)', 'Affaibli') }
    if ("$auto" -eq '1') { return @('À corriger', 'Activée, sans mot de passe en clair dans le registre', 'Affaibli') }
    @('OK', 'Désactivée', 'Défaut')
}
Invoke-Controle $f 'Comptes locaux : jeton filtré à distance' 'Actif' 'CIS 18.4.1' 'Supprimer la valeur LocalAccountTokenFilterPolicy ou la mettre à 0 : à 1, un compte administrateur local a tous les droits à distance.' {
    $v = Get-Registre -Cle $PolSys -Nom 'LocalAccountTokenFilterPolicy'
    @((Get-Verdict ($null -eq $v -or $v -eq 0)), $(if ($null -eq $v) { 'Non défini : actif par défaut' } else { "LocalAccountTokenFilterPolicy = $v" }), (Get-Niveau -Durci ($false) -Affaibli ($null -ne $v -and $v -ne 0)))
}
Invoke-Controle $f 'Installation MSI avec droits élevés' 'Désactivée' 'CIS 18.10.82.2' 'Stratégie « Toujours installer avec des droits élevés » : désactivée, pour l''ordinateur et pour l''utilisateur.' {
    $machine = Get-Registre -Cle "$PolWin\Installer" -Nom 'AlwaysInstallElevated'
    $utilisateur = Get-Registre -Ruche CurrentUser -Cle 'Software\Policies\Microsoft\Windows\Installer' -Nom 'AlwaysInstallElevated'
    if ($machine -eq 1 -and $utilisateur -eq 1) { return @('À corriger', 'Activée : tout utilisateur peut devenir administrateur avec un fichier MSI', 'Affaibli') }
    if ($machine -eq 1 -or $utilisateur -eq 1) { return @('À corriger', "Activée pour $(if ($machine -eq 1) { 'l''ordinateur' } else { 'l''utilisateur' }) seulement : sans effet tant que l'autre réglage manque", 'Affaibli') }
    @('OK', 'Désactivée', 'Défaut')
}
Invoke-Controle $f 'Session courante' 'Compte sans droits d''administration' 'Hors CIS' 'Travailler au quotidien avec un compte standard et garder un compte séparé pour l''administration.' {
    if ($script:EstAdmin) { return @('Info', 'Script lancé en administrateur : contrôle à faire depuis la session de l''utilisateur') }
    $membre = Get-SessionAdministrateur
    @((Get-Verdict (-not $membre)), $(if ($membre) { 'Le compte est administrateur du poste' } else { 'Compte standard' }), (Get-Niveau -Durci (-not $membre) -Affaibli ($false)))
}
Invoke-Controle $f 'Membres du groupe Administrateurs local' 'Liste réduite et justifiée' 'Hors CIS' 'Retirer les comptes qui n''ont plus de raison d''y être.' {
    $membres = @(Get-MembresAdministrateurs)
    @('Info', "$($membres.Count) membre(s) : $($membres -join ', ')")
}
Invoke-Controle $f 'Windows LAPS (mot de passe administrateur local géré)' 'Configuré' 'CIS 18.9.26.1' 'Déployer Windows LAPS : un mot de passe administrateur différent par poste, renouvelé automatiquement.' {
    $v = Get-RegistrePremier -Cles @('SOFTWARE\Microsoft\Policies\LAPS', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config') -Nom 'BackupDirectory'
    if ($v -in @(1, 2)) { return @('OK', "Configuré, sauvegarde dans $(if ($v -eq 1) { 'Entra ID' } else { 'Active Directory' })", 'Durci') }
    $ancien = Get-Registre -Cle 'SOFTWARE\Policies\Microsoft Services\AdmPwd' -Nom 'AdmPwdEnabled'
    if ($ancien -eq 1) { return @('À corriger', 'Ancienne version de LAPS (dépréciée) : à migrer vers Windows LAPS') }
    @('À corriger', 'Non configuré', 'Défaut')
}
#endregion

#region 5. Démarrage et chiffrement
$f = 'Démarrage et chiffrement'
Invoke-Controle $f 'Mode de démarrage' 'UEFI' 'Hors CIS' 'Convertir le disque en GPT (mbr2gpt) puis passer le microprogramme en UEFI, après sauvegarde.' {
    $firmware = Get-ModeDemarrage
    if ($firmware -notin @(1, 2)) { throw 'Mode de démarrage inconnu.' }
    @((Get-Verdict ($firmware -eq 2)), $(if ($firmware -eq 2) { 'UEFI' } else { 'Démarrage hérité (BIOS)' }))
}
Invoke-Controle $f 'Démarrage sécurisé (Secure Boot)' 'Actif' 'Hors CIS' 'Activer Secure Boot dans le microprogramme, clé de récupération BitLocker sous la main.' {
    $v = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Nom 'UEFISecureBootEnabled'
    @((Get-Verdict ($v -eq 1)), $(if ($v -eq 1) { 'Actif' } elseif ($null -eq $v) { 'Non pris en charge ou non détecté' } else { 'Inactif' }), $(if ($v -eq 1) { 'Défaut' } else { 'Indéterminé' }))
}
Invoke-Controle $f 'Certificats Secure Boot 2023' 'Mise à jour terminée' 'Hors CIS' 'Installer les mises à jour de Windows et du microprogramme (BIOS), puis redémarrer. Garder la clé de récupération BitLocker sous la main.' {
    $cleSb = 'SYSTEM\CurrentControlSet\Control\SecureBoot'
    if ((Get-Registre -Cle "$cleSb\State" -Nom 'UEFISecureBootEnabled') -ne 1) { return @('Info', 'Sans objet : Secure Boot inactif') }
    $etat = [string](Get-Registre -Cle "$cleSb\Servicing" -Nom 'UEFICA2023Status')
    $erreur = Get-Registre -Cle "$cleSb\Servicing" -Nom 'UEFICA2023Error'
    $suffixe = if ($erreur) { " (erreur 0x{0:X})" -f $erreur } else { '' }
    if ($etat -eq 'Updated') { return @('OK', 'Certificats et gestionnaire de démarrage à jour') }
    if ($etat -eq 'InProgress') { return @($(if ($erreur) { 'À corriger' } else { 'Info' }), "Mise à jour en cours$suffixe") }
    if (-not $etat) {
        # Valeur absente : l'événement le plus récent tranche (1808 = appliqués, 1801 = non appliqués)
        $evenement = $null
        try { $evenement = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-TPM-WMI'; Id = 1801, 1808 } -MaxEvents 1 } catch { $evenement = $null }
        if ($evenement -and $evenement.Id -eq 1808) { return @('OK', 'Certificats appliqués (événement 1808)') }
    }
    @('À corriger', "Mise à jour non faite (état : $(if ($etat) { $etat } else { 'absent' }))$suffixe")
}
Invoke-Controle $f 'Puce TPM' 'TPM 2.0 présent' 'Hors CIS' 'Activer le TPM (fTPM ou PTT) dans le microprogramme.' {
    $puces = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass = 'SecurityDevices'")
    if (@($puces | Where-Object { $_.PNPDeviceID -like 'ACPI\MSFT0101*' }).Count -gt 0) { return @('OK', 'TPM 2.0 détecté') }
    if ($puces.Count -gt 0) { return @('Info', "Détecté : $($puces[0].Name), version à vérifier") }
    @('À corriger', 'Aucun TPM détecté')
}
Invoke-Controle $f "Chiffrement BitLocker de $env:SystemDrive" 'Protection active' 'Hors CIS' 'Activer BitLocker et vérifier que la clé de récupération est sauvegardée (Entra ID ou Active Directory).' {
    $v = Get-BitLockerExplorateur
    if ($null -eq $v) { return @('Non vérifié', 'État non renvoyé par Windows') }
    $etat = switch ([int]$v) { 1 { 'Protection active' } 2 { 'Non chiffré' } 3 { 'Chiffrement en cours' } 4 { 'Déchiffrement en cours' } 5 { 'Protection suspendue' } 6 { 'Volume verrouillé' } 8 { 'Chiffré, protection non activée' } default { "État $v" } }
    @($(if ([int]$v -eq 3) { 'Info' } else { Get-Verdict ([int]$v -eq 1) }), $etat, $(if ([int]$v -in @(4, 5)) { 'Affaibli' } elseif ([int]$v -eq 1 -and $build -lt 26100 -and -not $estFamille) { 'Durci' } else { 'Indéterminé' }))
}
Invoke-Controle $f 'Intégrité de la mémoire (VBS)' 'Active' 'CIS 18.9.5.1 et 18.9.5.3' 'Sécurité Windows > Sécurité de l''appareil > Isolation du noyau : activer l''intégrité de la mémoire.' {
    $garde = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
    $vbs = ([int]$garde.VirtualizationBasedSecurityStatus -eq 2)
    $hvci = @($garde.SecurityServicesRunning) -contains 2
    @((Get-Verdict ($vbs -and $hvci)), "VBS : $(if ($vbs) { 'active' } else { 'inactive' }) ; intégrité de la mémoire : $(if ($hvci) { 'active' } else { 'inactive' })")
}
#endregion

#region 6. Exposition
$f = 'Exposition'
$tsPol = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$ts = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
Invoke-Controle $f 'Bureau à distance' 'Désactivé s''il n''est pas indispensable' 'CIS 18.10.57.3.2.1' 'Désactiver le Bureau à distance, ou limiter la règle de pare-feu aux adresses d''administration. Jamais exposé sur Internet.' {
    $v = Get-RegistrePremier -Cles @($tsPol, $ts) -Nom 'fDenyTSConnections'
    @((Get-Verdict ($null -eq $v -or $v -eq 1)), $(if ($null -eq $v -or $v -eq 1) { 'Désactivé' } else { 'Activé' }), (Get-Niveau -Durci ($false) -Affaibli ($v -eq 0 -and $null -ne $v)))
}
Invoke-Controle $f 'Bureau à distance : authentification réseau (NLA)' 'Exigée' 'CIS 18.10.57.3.9.4' 'Exiger l''authentification au niveau du réseau.' {
    $v = Get-RegistrePremier -Cles @($tsPol, "$ts\WinStations\RDP-Tcp") -Nom 'UserAuthentication'
    @((Get-Verdict ($v -eq 1)), $(if ($v -eq 1) { 'Exigée' } else { "Non exigée (UserAuthentication : $(Get-Texte $v))" }), (Get-Niveau -Durci ($false) -Affaibli ($null -ne $v -and $v -eq 0)))
}
foreach ($s in @(@('client', 'LanmanWorkstation', 'CIS 2.3.8.1'), @('serveur', 'LanmanServer', 'CIS 2.3.9.2'))) {
    Invoke-Controle $f "Signature SMB exigée, côté $($s[0])" 'Exigée' $s[2] 'Stratégie « Communications signées numériquement (toujours) » : activée. À tester avec les NAS et copieurs anciens.' {
        $v = Get-Registre -Cle "SYSTEM\CurrentControlSet\Services\$($s[1])\Parameters" -Nom 'RequireSecuritySignature'
        $defaut = ($build -ge 26100 -and -not $estServeur -and -not $estFamille)
        $niveau = if ($estControleur -or $defaut) { 'Indéterminé' } elseif ($v -eq 1) { 'Durci' } else { 'Défaut' }
        if ($null -ne $v) { return @((Get-Verdict ($v -eq 1)), "RequireSecuritySignature = $v", $niveau) }
        @((Get-Verdict $defaut), "Non défini : $(if ($defaut) { 'exigée' } else { 'non exigée' }) par défaut sur cette version de Windows", 'Défaut')
    }
}
Invoke-Controle $f 'TLS 1.0 et 1.1' 'Désactivés côté client et serveur' 'Hors CIS' 'Désactiver TLS 1.0 et 1.1 dans SCHANNEL, après vérification des logiciels anciens.' {
    $restants = @()
    $explicites = @()
    foreach ($version in @('TLS 1.0', 'TLS 1.1')) {
        foreach ($role in @('Client', 'Server')) {
            $v = Get-Registre -Cle "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$version\$role" -Nom 'Enabled'
            $nom = "$version $(if ($role -eq 'Client') { 'client' } else { 'serveur' })"
            if ($null -eq $v) { $restants += $nom } elseif ($v -ne 0) { $explicites += $nom }
        }
    }
    if ($explicites.Count -gt 0) { return @('À corriger', "Activés explicitement : $($explicites -join ', ')", $(if ($build -ge 26100) { 'Affaibli' } else { 'Défaut' })) }
    if ($restants.Count -eq 0) { return @('OK', 'Désactivés explicitement', 'Durci') }
    # Microsoft les désactive par défaut dans les versions récentes, sans seuil de version clairement documenté
    if ($build -ge 26100) { return @('Info', "Non réglés dans le registre : $($restants -join ', '). Souvent déjà désactivés par défaut sur les versions récentes de Windows") }
    @('À corriger', "Non désactivés explicitement : $($restants -join ', ')", 'Défaut')
}
Invoke-Controle $f 'PowerShell 2.0' 'Désinstallé' 'Hors CIS' 'Retirer la fonctionnalité facultative « Windows PowerShell 2.0 » : elle contourne la journalisation.' {
    $etat = Get-EtatComposant -Nom 'MicrosoftWindowsPowerShellV2'
    if ($null -eq $etat) { throw 'État de la fonctionnalité PowerShell 2.0 inconnu.' }
    if ($etat -ne 1 -and $estServeur) { $etat = Get-EtatComposant -Nom 'PowerShell-V2' }
    @((Get-Verdict ($etat -ne 1)), $(if ($etat -eq 1) { 'Installé' } else { 'Désactivé ou absent' }), $(if ($build -ge 26100) { if ($etat -eq 1) { 'Indéterminé' } else { 'Défaut' } } elseif ($etat -eq 1) { 'Défaut' } else { 'Durci' }))
}
Invoke-Controle $f 'Exécution automatique (AutoRun, AutoPlay)' 'Désactivée sur tous les lecteurs' 'CIS 18.10.8.2 et 18.10.8.3' 'Stratégies « Désactiver l''exécution automatique » (tous les lecteurs) et « Ne pas exécuter de commande autorun ».' {
    $cle = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $lecteurs = Get-Registre -Cle $cle -Nom 'NoDriveTypeAutoRun'
    $commandes = Get-Registre -Cle $cle -Nom 'NoAutorun'
    @((Get-Verdict ($lecteurs -eq 255 -and $commandes -eq 1)), "NoDriveTypeAutoRun : $(Get-Texte $lecteurs) (attendu 255) ; NoAutorun : $(Get-Texte $commandes) (attendu 1)", 'Durci')
}
Invoke-Controle $f 'Service Registre à distance' 'Désactivé' 'CIS 5.24' 'Passer le service RemoteRegistry à « Désactivé ».' {
    $v = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Services\RemoteRegistry' -Nom 'Start'
    @((Get-Verdict ($null -eq $v -or $v -eq 4)), $(if ($null -eq $v) { 'Service absent' } elseif ($v -eq 4) { 'Désactivé' } else { "Non désactivé (démarrage = $v)" }), (Get-Niveau -Durci ($estServeur -and $v -eq 4) -Affaibli (-not $estServeur -and $null -ne $v -and $v -ne 4)))
}
Invoke-Controle $f 'Gestion à distance (WinRM)' 'Désactivé, ou non joignable' 'CIS 5.39' 'Désactiver WinRM, ou limiter ses accès aux postes d''administration.' {
    $service = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    if (-not $service) { return @('OK', 'Service absent') }
    if ([string]$service.Status -eq 'Running') {
        # Le service seul n'expose rien : c'est le pare-feu qui décide si le poste est joignable
        if ($erreurRegles) { return @('Info', 'En cours d''exécution ; règles de pare-feu illisibles, exposition à vérifier') }
        if (@($profils | Where-Object { -not $_.Actif }).Count -gt 0) { return @('À corriger', 'En cours d''exécution, avec le pare-feu inactif sur au moins un profil', $(if ($estServeur) { 'Défaut' } else { 'Affaibli' })) }
        $detail = @(foreach ($regle in $regles) {
            $ouverts = 0
            foreach ($port in @(5985, 5986)) {
                if (Test-ReglePort -Regle $regle -Port $port) { $ouverts = $ouverts -bor (($regle.Profils -band 7) -band (-bnot (Get-ProfilsBloques -Port $port))) }
            }
            if ($ouverts) { "$($regle.Nom), profil $(Get-NomsProfils $ouverts), adresses : $(if ($regle.Adresses -in @('', '*')) { 'toutes' } else { $regle.Adresses })" }
        }) -join ' ; '
        if (-not $detail) { return @('Info', 'En cours d''exécution, mais non joignable : le pare-feu n''ouvre pas les ports 5985 et 5986, ou les bloque') }
        return @('À corriger', "En cours d'exécution et joignable : $detail", $(if ($estServeur) { 'Défaut' } else { 'Affaibli' }))
    }
    $v = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Services\WinRM' -Nom 'Start'
    if ($v -eq 4) { return @('OK', 'Désactivé', 'Durci') }
    @('Info', 'Arrêté, mais pas désactivé')
}
Invoke-Controle $f 'WinRM : authentification de base' 'Refusée, côté service et côté client' 'CIS 18.10.90.1.1 et 18.10.90.2.1' 'Stratégies WinRM « Autoriser l''authentification de base » : désactivées pour le client et pour le service.' {
    $etats = @(); $refus = 0; $autorise = $false
    foreach ($cote in @(@('Service', 'service'), @('Client', 'client'))) {
        $v = Get-Registre -Cle "$PolWin\WinRM\$($cote[0])" -Nom 'AllowBasic'
        if ($null -ne $v -and $v -eq 0) { $refus++; $etats += "$($cote[1]) : refusée" }
        elseif ($v -eq 1) { $autorise = $true; $etats += "$($cote[1]) : autorisée" }
        else { $etats += "$($cote[1]) : non imposée" }
    }
    @((Get-Verdict ($refus -eq 2)), ($etats -join ' ; '), (Get-Niveau -Durci ($refus -eq 2) -Affaibli $autorise))
}
Invoke-Controle $f 'Service WebClient (WebDAV)' 'Désactivé' 'Hors CIS' 'Passer le service WebClient à « Désactivé », sauf si vous ouvrez des bibliothèques SharePoint dans l''Explorateur.' {
    $v = Get-Registre -Cle 'SYSTEM\CurrentControlSet\Services\WebClient' -Nom 'Start'
    if ($null -eq $v) { return @('OK', 'Service absent', 'Défaut') }
    if ($v -eq 4) { return @('OK', 'Désactivé', 'Durci') }
    $service = Get-Service -Name WebClient -ErrorAction SilentlyContinue
    @('À corriger', $(if ($service -and [string]$service.Status -eq 'Running') { 'En cours d''exécution' } else { 'Arrêté, mais un programme peut le démarrer' }), 'Défaut')
}
Invoke-Controle $f 'Outils de prise en main à distance' 'Seulement ceux que votre prestataire utilise' 'Hors CIS' 'Désinstaller les outils que personne ne reconnaît : ils servent souvent de porte d''entrée discrète.' {
    $motif = 'AnyDesk|TeamViewer|RustDesk|ScreenConnect|ConnectWise Control|Splashtop|LogMeIn|GoToAssist|GoToMyPC|UltraVNC|TightVNC|RealVNC|TigerVNC|VNC Server|Supremo|Atera|NinjaRMM|Chrome Remote Desktop|DWAgent|DWService|Ammyy|RemotePC|Zoho Assist|BeyondTrust|Bomgar|DameWare|Radmin|MeshAgent|Mesh Agent|HopToDesk|ISL Light|ISL AlwaysOn|Parsec'
    $trouves = @(Get-LogicielsInstalles | Where-Object { $_ -match $motif } | Sort-Object -Unique)
    if ($trouves.Count -eq 0) { return @('OK', 'Aucun outil connu installé (les versions portables ne sont pas détectées)') }
    @('Info', "$($trouves.Count) trouvé(s) : $($trouves -join ', ')")
}
Invoke-Controle $f 'Services au chemin sans guillemets' 'Aucun' 'Hors CIS' 'Ajouter les guillemets autour du chemin (valeur ImagePath du service), ou mettre le logiciel à jour.' {
    $fautifs = @(Get-CimInstance -ClassName Win32_Service | Where-Object {
        $_.PathName -and $_.PathName -notmatch '^\s*"' -and $_.PathName -match '^(.+?\.exe)(\s|$)' -and $Matches[1] -match '\s' -and $Matches[1] -notlike "$env:SystemRoot\*"
    } | ForEach-Object { $_.Name })
    if ($fautifs.Count -eq 0) { return @('OK', 'Aucun') }
    @('À corriger', "$($fautifs.Count) service(s) : $($fautifs -join ', '). Risque d'élévation de privilèges si un dossier du chemin est modifiable")
}
Invoke-Controle $f 'Dossiers partagés' 'Aucun sur un poste de travail' 'Hors CIS' 'Supprimer les partages inutiles et vérifier les droits des autres.' {
    $partages = @(Get-CimInstance -ClassName Win32_Share | Where-Object { [long]$_.Type -eq 0 -and $_.Name -notmatch '\$$' })
    if ($partages.Count -eq 0) { return @('OK', 'Aucun partage') }
    @('Info', (($partages | ForEach-Object { "$($_.Name) ($($_.Path))" }) -join ', '))
}
Invoke-Controle $f 'Ports TCP en écoute sur toutes les interfaces' 'Aucun port inconnu joignable depuis le réseau' 'Hors CIS' 'Identifier le programme, puis le désinstaller ou fermer sa règle de pare-feu s''il n''a pas à être joint depuis le réseau.' {
    # Ports ouverts par Windows lui-même, à condition que le programme soit bien svchost ou le noyau
    $connus = @{
        135 = 'RPC'; 139 = 'NetBIOS'; 445 = 'partage de fichiers'; 2869 = 'découverte UPnP'; 3389 = 'Bureau à distance'
        5040 = 'appareils connectés'; 5357 = 'découverte d''appareils'; 5985 = 'WinRM'; 5986 = 'WinRM'
        7680 = 'partage des mises à jour'; 47001 = 'WinRM, écouteur local'
    }
    $servicesParPid = @{}
    try { foreach ($service in @(Get-CimInstance -ClassName Win32_Service | Where-Object { $_.ProcessId })) { $servicesParPid[[int]$service.ProcessId] = @($servicesParPid[[int]$service.ProcessId]) + $service.Name } } catch { $servicesParPid = @{} }
    $ecoutes = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in @('0.0.0.0', '::') -and $_.LocalPort -lt 49152 })
    $lignes = @(foreach ($groupe in ($ecoutes | Group-Object -Property LocalPort | Sort-Object -Property { [int]$_.Name })) {
        $port = [int]$groupe.Name
        $numero = [int]$groupe.Group[0].OwningProcess
        $processus = Get-Process -Id $numero -ErrorAction SilentlyContinue
        $nom = if ($processus) { [string]$processus.ProcessName } else { '' }
        $connu = $connus.ContainsKey($port) -and $nom -in @('svchost', 'System')
        [pscustomobject]@{
            Texte     = "$port ($(if ($connu) { $connus[$port] } elseif ($nom) { $nom } else { 'programme inconnu' }))"
            Connu     = $connu
            Joignable = $(if ($erreurRegles -or $erreurParefeu) { -1 } else { Get-ProfilsJoignables -Port $port -Processus $nom -Services @($servicesParPid[$numero] | Where-Object { $_ }) })
        }
    })
    if ($lignes.Count -eq 0) { return @('OK', 'Aucun, hors ports dynamiques') }
    if ($erreurRegles -or $erreurParefeu) { return @('Info', "Pare-feu illisible, à vérifier : $(($lignes | ForEach-Object { $_.Texte }) -join ', ')") }
    $joignables = @($lignes | Where-Object { $_.Joignable })
    $fermes = @($lignes | Where-Object { -not $_.Joignable })
    $inconnus = @($joignables | Where-Object { -not $_.Connu })
    $morceaux = @()
    if ($inconnus.Count -gt 0) { $morceaux += "Joignables, à identifier : $(($inconnus | ForEach-Object { "$($_.Texte), profil $(Get-NomsProfils $_.Joignable)" }) -join ' ; ')" }
    $windows = @($joignables | Where-Object { $_.Connu })
    if ($windows.Count -gt 0) { $morceaux += "Joignables, ouverts par Windows : $(($windows | ForEach-Object { "$($_.Texte), profil $(Get-NomsProfils $_.Joignable)" }) -join ' ; ')" }
    if ($fermes.Count -gt 0) { $morceaux += "Non joignables : $(($fermes | ForEach-Object { $_.Texte }) -join ', ')" }
    @($(if ($inconnus.Count -gt 0) { 'Info' } else { 'OK' }), ($morceaux -join '. '))
}
#endregion

#region 7. Correctifs et antivirus
$f = 'Correctifs et antivirus'
Invoke-Controle $f 'Version de Windows supportée' 'Version qui reçoit encore des correctifs de sécurité' 'Hors CIS' 'Passer à une version supportée de Windows.' {
    if ($estServeur) { return @('Info', "$($systeme.Caption) : date de fin de support à vérifier chez Microsoft") }
    $fin = Get-FinSupport -Build $build -Edition $edition
    if ($null -eq $fin) {
        if ($build -lt 19045) { return @('À corriger', "Build $build : version qui ne reçoit plus de correctifs") }
        return @('Info', "Build $build inconnu de cette version du script : à vérifier chez Microsoft")
    }
    $jours = [math]::Floor(($fin - (Get-Date)).TotalDays)
    if ($jours -lt 0) { return @('À corriger', "Support terminé le $($fin.ToString('dd/MM/yyyy'))$(if ($build -eq 19045) { ', sauf inscription au programme payant de correctifs (ESU), que le script ne vérifie pas' })") }
    @($(if ($jours -lt 180) { 'Info' } else { 'OK' }), "Supportée jusqu'au $($fin.ToString('dd/MM/yyyy'))")
}
Invoke-Controle $f 'Dernière mise à jour de Windows installée' "Moins de $JoursCorrectifMax jours" 'Hors CIS' 'Lancer Windows Update et chercher pourquoi les correctifs ne passent plus.' {
    $dates = @(foreach ($kb in @(Get-CimInstance -ClassName Win32_QuickFixEngineering)) {
        $d = [datetime]::MinValue
        if ([datetime]::TryParse([string]$kb.InstalledOn, [cultureinfo]::GetCultureInfo('en-US'), [System.Globalization.DateTimeStyles]::None, [ref]$d)) { [pscustomobject]@{ Kb = $kb.HotFixID; Date = $d } }
    })
    if ($dates.Count -eq 0) { return @('Non vérifié', 'Aucune date de mise à jour lisible') }
    $derniere = $dates | Sort-Object -Property Date -Descending | Select-Object -First 1
    $jours = [math]::Floor(((Get-Date) - $derniere.Date).TotalDays)
    @((Get-Verdict ($jours -le $JoursCorrectifMax)), "$($derniere.Kb) le $($derniere.Date.ToString('dd/MM/yyyy')) ($jours jour(s)), version $build.$revision")
}
$defender = $null
$erreurDefender = $null
try { $defender = Get-MpComputerStatus } catch { $erreurDefender = $_ }
$autres = @()
if (-not $estServeur) {
    try { $autres = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct | Where-Object { $_.displayName -notmatch 'Defender' } | ForEach-Object { $_.displayName } | Select-Object -Unique) } catch { $autres = @() }
}
$defenderActif = $defender -and ([string]$defender.AMRunningMode -eq 'Normal')
$constatTiers = "Antivirus tiers : $($autres -join ', '). À contrôler dans sa console"
Invoke-Controle $f 'Antivirus en temps réel' 'Actif' 'CIS 18.10.42.10.3' 'Réactiver la protection en temps réel.' {
    if (-not $defenderActif -and $autres.Count -gt 0) { return @('Info', $constatTiers) }
    if ($erreurDefender) { throw $erreurDefender }
    @((Get-Verdict ($defenderActif -and [bool]$defender.RealTimeProtectionEnabled)), "Microsoft Defender : $(if ($defender.RealTimeProtectionEnabled) { 'actif' } else { 'inactif' }), mode $($defender.AMRunningMode)", (Get-Niveau -Durci ($false) -Affaibli (-not ($defenderActif -and [bool]$defender.RealTimeProtectionEnabled))))
}
Invoke-Controle $f 'Signatures de l''antivirus' "Moins de $JoursSignatureMax jours" 'Hors CIS' 'Lancer une mise à jour des signatures.' {
    if (-not $defenderActif -and $autres.Count -gt 0) { return @('Info', $constatTiers) }
    if ($erreurDefender) { throw $erreurDefender }
    $age = [long]$defender.AntivirusSignatureAge
    @((Get-Verdict ($age -lt $JoursSignatureMax)), $(if ($age -gt 10000) { 'Jamais mises à jour' } else { "$age jour(s)" }))
}
Invoke-Controle $f 'Protection contre les falsifications' 'Active' 'Hors CIS' 'Sécurité Windows > Protection contre les virus : activer la protection contre les falsifications.' {
    if (-not $defenderActif -and $autres.Count -gt 0) { return @('Info', $constatTiers) }
    if ($erreurDefender) { throw $erreurDefender }
    @((Get-Verdict ([bool]$defender.IsTamperProtected)), $(if ($defender.IsTamperProtected) { 'Active' } else { 'Inactive' }))
}
$preferences = $null
$erreurPreferences = $null
try { $preferences = Get-MpPreference } catch { $erreurPreferences = $_ }
Invoke-Controle $f 'Règles de réduction de la surface d''attaque (ASR)' 'Règles actives en mode blocage' 'CIS 18.10.42.6.1.1 et 18.10.42.6.1.2' 'Activer les règles ASR, d''abord en mode audit.' {
    if (-not $defenderActif -and $autres.Count -gt 0) { return @('Info', $constatTiers) }
    if ($erreurPreferences) { throw $erreurPreferences }
    $actions = @($preferences.AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ })
    if (@($actions | Where-Object { "$_" -match 'administrator' }).Count -gt 0) { return @('Non vérifié', $MessageAdmin) }
    $blocage = @($actions | Where-Object { [int]$_ -eq 1 }).Count
    $autresModes = @($actions | Where-Object { [int]$_ -in @(2, 6) }).Count
    if ($actions.Count -eq 0 -and -not $script:EstAdmin) { return @('Non vérifié', "Aucune règle visible sans droits administrateur") }
    @((Get-Verdict ($blocage -gt 0)), "$blocage en blocage, $autresModes en audit ou avertissement", (Get-Niveau -Durci ($blocage -gt 0) -Affaibli ($false)))
}
Invoke-Controle $f 'Applications potentiellement indésirables' 'Bloquées' 'CIS 18.10.42.16' 'Set-MpPreference -PUAProtection Enabled, ou stratégie équivalente.' {
    if (-not $defenderActif -and $autres.Count -gt 0) { return @('Info', $constatTiers) }
    if ($erreurPreferences) { throw $erreurPreferences }
    $v = $preferences.PUAProtection
    if ($null -eq $v) { return @('Non vérifié', 'Valeur non renvoyée par Windows') }
    @((Get-Verdict ([int]$v -eq 1)), $(switch ([int]$v) { 0 { 'Non bloquées' } 1 { 'Bloquées' } 2 { 'Audit seulement' } default { "Valeur $v" } }))
}
Invoke-Controle $f 'Exclusions de Microsoft Defender' 'Aucune, ou limitées et justifiées' 'Hors CIS' 'Retirer les exclusions inutiles, et ne jamais exclure un disque, un dossier d''utilisateurs ou un type de fichier exécutable.' {
    if (-not $defenderActif -and $autres.Count -gt 0) { return @('Info', $constatTiers) }
    if (-not $script:EstAdmin) { return @('Non vérifié', $MessageAdmin) }
    if ($erreurPreferences) { throw $erreurPreferences }
    $exclusions = @(@($preferences.ExclusionPath) + @($preferences.ExclusionExtension) + @($preferences.ExclusionProcess) + @($preferences.ExclusionIpAddress) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    if ($exclusions.Count -eq 0) { return @('OK', 'Aucune', 'Défaut') }
    $larges = @($exclusions | Where-Object {
        $_ -match '^[A-Za-z]:\\?\*?$' -or $_ -match '^[A-Za-z]:\\(Users|Windows|Windows\\Temp|Temp|ProgramData|Program Files|Program Files \(x86\))\\?\*?$' -or
        $_ -match '\\(Downloads|Téléchargements|AppData)\\?\*?$' -or $_ -match '^(\*?\.)?(exe|dll|ps1|bat|cmd|js|vbs|scr|msi|hta|lnk)$'
    })
    if ($larges.Count -gt 0) { return @('À corriger', "$($exclusions.Count) exclusion(s), dont trop large(s) : $($larges -join ', ')", 'Affaibli') }
    @('Info', "$($exclusions.Count) exclusion(s) : $(($exclusions | Select-Object -First 10) -join ', ')$(if ($exclusions.Count -gt 10) { '...' })")
}
#endregion

#region 8. Bureautique et navigation
$f = 'Bureautique et navigation'
Invoke-Controle $f 'Macros Office venant d''Internet' 'Bloquées par stratégie dans Word, Excel et PowerPoint' 'Hors CIS' 'Stratégie Office « Bloquer l''exécution des macros dans les fichiers Office provenant d''Internet » : activée.' {
    $applications = @('Word', 'Excel', 'PowerPoint')
    $installe = (Get-Registre -Cle 'SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -Nom 'VersionToReport') -or (Get-Registre -Cle 'SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot' -Nom 'Path')
    if (-not $installe) { return @('Info', 'Office 2016 ou plus récent non détecté') }
    $bloquees = @(); $permissives = @()
    foreach ($application in $applications) {
        foreach ($racine in @('Software\Policies\Microsoft\Cloud\Office\16.0', 'Software\Policies\Microsoft\Office\16.0')) {
            $v = Get-Registre -Ruche CurrentUser -Cle "$racine\$application\Security" -Nom 'blockcontentexecutionfrominternet'
            if ($null -ne $v) { if ($v -eq 1) { $bloquees += $application } else { $permissives += "$application (blocage désactivé)" }; break }
        }
        foreach ($racine in @('Software\Policies\Microsoft\Cloud\Office\16.0', 'Software\Policies\Microsoft\Office\16.0', 'Software\Microsoft\Office\16.0')) {
            $v = Get-Registre -Ruche CurrentUser -Cle "$racine\$application\Security" -Nom 'VBAWarnings'
            if ($null -ne $v) { if ($v -eq 1) { $permissives += "$application (toutes les macros autorisées)" }; break }
        }
    }
    if ($permissives.Count -gt 0) { return @('À corriger', "Réglage permissif : $($permissives -join ', ')", 'Affaibli') }
    if ($bloquees.Count -eq $applications.Count) { return @('OK', 'Bloquées par stratégie', 'Durci') }
    @('Info', 'Aucune stratégie complète pour ce compte. Un Office à jour les bloque par défaut, mais l''utilisateur peut les débloquer')
}
Invoke-Controle $f 'Scripts ouverts par double-clic' 'Ouverts dans un éditeur de texte, pas exécutés' 'Hors CIS' 'Associer ces types de fichiers au Bloc-notes : ils arrivent souvent en pièce jointe. À tester si un logiciel métier utilise des scripts .vbs ou .hta.' {
    $actifs = @('.js', '.jse', '.vbs', '.vbe', '.wsf', '.wsh', '.hta' | Where-Object { (Get-CommandeOuverture -Extension $_) -match 'wscript|cscript|mshta' })
    if ($actifs.Count -eq 0) { return @('OK', 'Aucun type de script exécuté par double-clic', 'Durci') }
    @('À corriger', "Exécutés par double-clic : $($actifs -join ', ')", 'Défaut')
}
Invoke-Controle $f 'JavaScript dans Adobe Reader et Acrobat' 'Désactivé par stratégie' 'Hors CIS' 'Mettre bDisableJavaScript à 1 dans la stratégie FeatureLockDown du produit. À tester avec les formulaires PDF interactifs.' {
    $produits = @(Get-LogicielsInstalles | Where-Object { $_ -match '^Adobe (Acrobat|Reader)' -and $_ -notmatch 'Update|Refresh|Manager' } | Sort-Object -Unique)
    if ($produits.Count -eq 0) { return @('Info', 'Adobe Reader et Acrobat non installés') }
    $ouverts = @(foreach ($produit in $produits) {
        $famille = if ($produit -match 'Reader') { 'Acrobat Reader' } else { 'Adobe Acrobat' }
        $edition = if ($produit -match '\b(2017|2020|2024)\b') { $Matches[1] } else { 'DC' }
        if ((Get-Registre -Cle "SOFTWARE\Policies\Adobe\$famille\$edition\FeatureLockDown" -Nom 'bDisableJavaScript') -ne 1) { $produit }
    })
    if ($ouverts.Count -eq 0) { return @('OK', "Désactivé : $($produits -join ', ')", 'Durci') }
    @('À corriger', "Non désactivé par stratégie : $($ouverts -join ', ')", 'Défaut')
}
Invoke-Controle $f 'SmartScreen de Windows' 'Avertir et empêcher le contournement' 'CIS 18.10.77.2.1' 'Stratégie « Configurer Windows Defender SmartScreen » : activée, option « Avertir et empêcher le contournement ».' {
    $strategie = Get-Registre -Cle "$PolWin\System" -Nom 'EnableSmartScreen'
    $option = [string](Get-Registre -Cle "$PolWin\System" -Nom 'ShellSmartScreenLevel')
    $reglage = [string](Get-Registre -Cle 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Nom 'SmartScreenEnabled')
    if ($null -ne $strategie) {
        if ($strategie -eq 0) { return @('À corriger', 'Désactivé par stratégie', 'Affaibli') }
        if ($option -eq 'Block') { return @('OK', 'Actif par stratégie, contournement impossible', 'Durci') }
        return @('À corriger', 'Actif par stratégie, mais l''utilisateur peut passer outre', 'Défaut')
    }
    if ($reglage -eq 'Off') { return @('À corriger', 'Désactivé', 'Affaibli') }
    @('À corriger', 'Réglage d''origine : l''utilisateur peut passer outre l''avertissement', 'Défaut')
}
#endregion

#region 9. Session et impression
$f = 'Session et impression'
Invoke-Controle $f 'Contrôle de compte d''utilisateur (UAC)' 'Actif' 'CIS 2.3.17.6' 'Réactiver l''UAC (EnableLUA = 1), puis redémarrer.' {
    $v = Get-Registre -Cle $PolSys -Nom 'EnableLUA'
    @((Get-Verdict ($null -eq $v -or $v -eq 1)), $(if ($null -eq $v -or $v -eq 1) { 'Actif' } else { 'Désactivé' }), (Get-Niveau -Durci ($false) -Affaibli ($null -ne $v -and $v -eq 0)))
}
Invoke-Controle $f 'UAC : demande aux administrateurs' 'Consentement sur le bureau sécurisé, pour toute élévation' 'CIS 2.3.17.2 et 2.3.17.7' 'Curseur UAC sur « Toujours m''avertir », ou stratégie équivalente.' {
    $mode = Get-Registre -Cle $PolSys -Nom 'ConsentPromptBehaviorAdmin'
    $bureau = Get-Registre -Cle $PolSys -Nom 'PromptOnSecureDesktop'
    if ($null -eq $mode) { $mode = 5 }
    if ($null -eq $bureau) { $bureau = 1 }
    @((Get-Verdict ($mode -in @(1, 2) -and $bureau -eq 1)), "ConsentPromptBehaviorAdmin = $mode$(if ($mode -eq 5) { ' (défaut : les programmes Windows s''élèvent sans demander)' } elseif ($mode -eq 0) { ' (élévation sans aucune demande)' }) ; bureau sécurisé : $(if ($bureau -eq 1) { 'oui' } else { 'non' })", (Get-Niveau -Durci ($mode -in @(1, 2) -and $bureau -eq 1) -Affaibli ($mode -eq 0 -or $bureau -ne 1)))
}
Invoke-Controle $f 'Verrouillage automatique de la session' '15 minutes d''inactivité au plus' 'CIS 2.3.7.3' 'Stratégie « Limite d''inactivité de l''ordinateur » : 900 secondes ou moins.' {
    $v = Get-Registre -Cle $PolSys -Nom 'InactivityTimeoutSecs'
    if ($v -gt 0) { return @((Get-Verdict ($v -le 900)), "$v secondes (réglage du poste)", 'Durci') }
    foreach ($cle in @('Software\Policies\Microsoft\Windows\Control Panel\Desktop', 'Control Panel\Desktop')) {
        $actif = Get-Registre -Ruche CurrentUser -Cle $cle -Nom 'ScreenSaveActive'
        $verrou = Get-Registre -Ruche CurrentUser -Cle $cle -Nom 'ScreenSaverIsSecure'
        $delai = [int](Get-Registre -Ruche CurrentUser -Cle $cle -Nom 'ScreenSaveTimeOut')
        if ("$actif" -eq '1' -and "$verrou" -eq '1' -and $delai -gt 0) { return @((Get-Verdict ($delai -le 900)), "$delai secondes (écran de veille de l'utilisateur)", 'Durci') }
    }
    @('À corriger', 'Aucun délai de verrouillage défini', 'Défaut')
}
Invoke-Controle $f 'Installation de pilotes d''imprimante' 'Réservée aux administrateurs' 'CIS 18.7.10' 'Supprimer la valeur RestrictDriverInstallationToAdministrators ou la mettre à 1 (protection contre les failles de type PrintNightmare).' {
    $v = Get-Registre -Cle 'SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Nom 'RestrictDriverInstallationToAdministrators'
    @((Get-Verdict ($null -eq $v -or $v -eq 1)), $(if ($null -eq $v) { 'Non défini : réservée aux administrateurs par défaut' } elseif ($v -eq 1) { 'Réservée aux administrateurs' } else { 'Ouverte à tous les utilisateurs' }), (Get-Niveau -Durci ($false) -Affaibli ($null -ne $v -and $v -ne 1)))
}
Invoke-Controle $f 'Spouleur d''impression' 'Désactivé sur un poste sans imprimante' 'CIS 5.17' 'Désactiver le service Spouleur si le poste n''imprime jamais.' {
    $service = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    if (-not $service -or [string]$service.Status -ne 'Running') { return @('OK', 'Service arrêté ou absent', 'Durci') }
    $imprimantes = @(Get-CimInstance -ClassName Win32_Printer | Where-Object { $_.Name -notmatch 'PDF|XPS|OneNote|Fax' })
    @('Info', $(if ($imprimantes.Count -gt 0) { "Actif, $($imprimantes.Count) imprimante(s) installée(s)" } else { 'Actif alors qu''aucune imprimante n''est installée pour cet utilisateur' }))
}
#endregion

#region Rapport
function Get-Html { param($Texte) return [System.Net.WebUtility]::HtmlEncode(([string]$Texte -replace '« ', "«$([char]0xA0)" -replace ' »', "$([char]0xA0)»")) }

$comptes = [ordered]@{}
foreach ($statut in @('À corriger', 'Info', 'Non vérifié', 'OK')) { $comptes[$statut] = @($script:Resultats | Where-Object { $_.Statut -eq $statut }).Count }
$besoinAdmin = @($script:Resultats | Where-Object { $_.Constat -match 'droits administrateur' -and $_.Statut -eq 'Non vérifié' }).Count
$affaiblis = @($script:Resultats | Where-Object { $_.'Face à Windows' -eq 'Affaibli' })
$durcis = @($script:Resultats | Where-Object { $_.'Face à Windows' -eq 'Durci' })

# Note sur 100, sur les seuls contrôles qui ont une valeur attendue et qui ont pu être faits
$graves = @($script:Resultats | Where-Object {
    $_.Statut -eq 'À corriger' -and (
        ($_.'Contrôle' -like 'Profil *' -and $_.'Face à Windows' -eq 'Affaibli' -and $_.Constat -like 'Inactif*') -or
        $_.'Contrôle' -in @('Antivirus en temps réel', 'Version de Windows supportée') -or
        ($_.'Contrôle' -eq 'Ouverture de session automatique' -and $_.Constat -like '*en clair dans le registre (*'))
})
$note = $null
$notePlafonnee = $false
$totalNote = $comptes['OK'] + $comptes['À corriger'] + $affaiblis.Count
if ($totalNote -gt 0) {
    $note = [int][math]::Round(100 * $comptes['OK'] / $totalNote, [System.MidpointRounding]::AwayFromZero)
    if ($comptes['À corriger'] -gt 0 -and $note -gt 99) { $note = 99 }
    if ($graves.Count -gt 0 -and $note -gt 50) { $note = 50; $notePlafonnee = $true }
}
$texteNote = if ($null -eq $note) { 'non calculée' } else { "$note / 100" }
$dateRapport = Get-Date
$nomSysteme = "$($systeme.Caption -replace '^Microsoft ', '') $versionWindows (version $build.$revision)"
$classes = @{ 'À corriger' = 'ko'; 'Info' = 'inf'; 'Non vérifié' = 'nv'; 'OK' = 'okc' }

$css = @'
:root {
  color-scheme: light;
  --jesto-bleu: #0C374B; --jesto-or: #A0642F;
  --bg: #FFFFFF; --surface: #F5F5F5; --text: #333333; --text-muted: #6B6B6B;
  --heading: #0C374B; --accent: #A0642F; --border: #D9DEE1;
  --band-bg: #0C374B; --band-text: #FFFFFF; --th-bg: #0C374B; --th-text: #FFFFFF;
  --alerte: #B3261E; --ok: #2E7D32;
  --font: Arial, "Liberation Sans", Helvetica, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    color-scheme: dark;
    --bg: #0B1C24; --surface: #12293A; --text: #E4E9EC; --text-muted: #A3B1B9;
    --heading: #E4E9EC; --accent: #D08E55; --border: #24404F; --alerte: #F2938C; --ok: #81C995;
  }
}
*, *::before, *::after { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--font); font-size: 1rem; line-height: 1.55; }
.jesto-header { background: var(--band-bg); color: var(--band-text); }
.jesto-header .in, .jesto-footer .in, main { max-width: 1100px; margin: 0 auto; padding: 0 1.25rem; }
.jesto-header .in { display: flex; align-items: center; gap: .75rem; min-height: 64px; }
.jesto-logo { width: 40px; height: 40px; border-radius: 50%; background: #FFFFFF; padding: 3px; flex: none; }
.jesto-brand { font-weight: bold; font-size: 1.05rem; white-space: nowrap; }
.jesto-doc-title { margin-left: auto; font-size: .9rem; opacity: .85; text-align: right; }
.jesto-header::after { content: ""; display: block; height: 3px; background: var(--jesto-or); }
main { padding-top: 1.75rem; padding-bottom: 2.5rem; }
h1, h2, h3 { font-weight: bold; line-height: 1.25; }
h1 { color: var(--heading); font-size: 1.9rem; margin: 0 0 .25rem; }
h2 { color: var(--accent); font-size: 1.35rem; margin: 2.2rem 0 .6rem; }
.jesto-version { color: var(--text-muted); font-size: .85rem; margin: 0 0 1.5rem; padding-bottom: .75rem; border-bottom: 1px solid var(--border); }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 1rem; margin: 1rem 0; }
.kpi { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--jesto-bleu); border-radius: 6px; padding: .9rem 1rem; }
.kpi.or { border-left-color: var(--jesto-or); }
.kpi .val { font-size: 1.6rem; font-weight: bold; color: var(--heading); }
.kpi .lib { font-size: .85rem; color: var(--text-muted); }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 1rem 1.2rem; margin: 1rem 0; }
.alerte { border-left: 4px solid var(--alerte); }
.table-wrap { overflow-x: auto; margin: 1rem 0; }
table { border-collapse: collapse; width: 100%; font-size: .92rem; }
th { background: var(--th-bg); color: var(--th-text); text-align: left; padding: .55rem .7rem; white-space: nowrap; }
td { padding: .5rem .7rem; border-bottom: 1px solid var(--border); vertical-align: top; }
tbody tr:nth-child(even) td { background: var(--surface); }
td.num, th.num { text-align: right; white-space: nowrap; }
.muted { color: var(--text-muted); font-size: .85rem; }
.ko { color: var(--alerte); font-weight: bold; }
.okc { color: var(--ok); font-weight: bold; }
ul li::marker { color: var(--accent); }
.jesto-footer { border-top: 3px solid var(--jesto-bleu); background: var(--surface); color: var(--text-muted); font-size: .8rem; }
.jesto-footer .in { display: flex; align-items: center; gap: .5rem; min-height: 48px; flex-wrap: wrap; }
.jesto-footer img { width: 18px; height: 18px; border-radius: 50%; background: #FFFFFF; padding: 1px; }
.jesto-footer .brand { color: var(--heading); font-weight: bold; }
.jesto-footer .right { margin-left: auto; }
@media (max-width: 560px) { .jesto-doc-title { display: none; } h1 { font-size: 1.5rem; } }
/* Adaptation à la largeur de l'écran : pas de défilement horizontal, les textes longs passent à la ligne */
.jesto-header .in, .jesto-footer .in, main { max-width: 1600px; }
th { white-space: normal; }
td { overflow-wrap: anywhere; }
@media (max-width: 700px) {
  main { padding-left: .75rem; padding-right: .75rem; }
  table { font-size: .82rem; }
  td, th { padding: .4rem .45rem; }
}

@media print {
  :root { color-scheme: light; --bg: #FFFFFF; --surface: #F5F5F5; --text: #333333; --heading: #0C374B; --accent: #A0642F; --border: #D9DEE1; }
  .jesto-header, th { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
.inf { color: var(--accent); font-weight: bold; }
.note { display: flex; align-items: center; gap: 1.2rem; border-left: 4px solid var(--jesto-or); }
.nval { font-size: 2.6rem; font-weight: bold; color: var(--heading); white-space: nowrap; line-height: 1.1; }
@media (max-width: 560px) { .note { flex-direction: column; align-items: flex-start; gap: .4rem; } }
@media (min-width: 1200px) { .kpis { grid-template-columns: repeat(6, 1fr); } }
.niv { font-size: .85em; font-weight: normal; }
.nv { color: var(--text-muted); font-weight: bold; }
.kpi.k-ko { border-left-color: var(--alerte); }
.kpi.k-ok { border-left-color: var(--ok); }
a { color: var(--accent); }
td.st { white-space: nowrap; }
col.c1 { width: 20%; } col.c2 { width: 8%; } col.c3 { width: 26%; } col.c4 { width: 16%; } col.c5 { width: 11%; } col.c6 { width: 19%; }
table.ctl { table-layout: fixed; }
@media (max-width: 800px) {
  table.ctl, table.ctl tbody, table.ctl tr, table.ctl td { display: block; width: 100%; }
  table.ctl thead, table.ctl colgroup { display: none; }
  table.ctl tr { border: 1px solid var(--border); border-radius: 6px; margin: 0 0 .75rem; padding: .4rem .2rem; background: var(--surface); }
  table.ctl td { border: 0; padding: .2rem .6rem; background: none; }
  table.ctl td:first-child { font-weight: bold; }
  table.ctl td:empty { display: none; }
  table.ctl td[data-l]::before { content: attr(data-l) " : "; color: var(--text-muted); }
}
'@
$logo = 'data:image/png;base64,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'

$h = [System.Text.StringBuilder]::new()
[void]$h.AppendLine('<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">')
[void]$h.AppendLine("<title>Durcissement de $(Get-Html $env:COMPUTERNAME)</title><style>$css</style></head><body>")
[void]$h.AppendLine("<header class=`"jesto-header`"><div class=`"in`"><img class=`"jesto-logo`" src=`"$logo`" alt=`"`"><span class=`"jesto-brand`">Jesto Informatique</span><span class=`"jesto-doc-title`">Durcissement d'un poste Windows</span></div></header><main>")
[void]$h.AppendLine("<h1>Durcissement de $(Get-Html $env:COMPUTERNAME)</h1><p class=`"jesto-version`">Contrôle du $($dateRapport.ToString('dd/MM/yyyy HH:mm')) – $(Get-Html $nomSysteme) – script version $VersionScript</p>")
[void]$h.AppendLine("<div class=`"card note`"><div class=`"nval`">$texteNote</div><div><strong>Note du poste</strong><br>Sur les $($comptes['OK'] + $comptes['À corriger']) réglages notés par ce script$(if ($comptes['Non vérifié'] -gt 0) { ", $($comptes['Non vérifié']) contrôle(s) n'ayant pas pu être faits" }). Elle ne mesure pas toute la sécurité du poste.$(if ($notePlafonnee) { "<br><span class='ko'>Note plafonnée à 50 : $(Get-Html (($graves | ForEach-Object { if ($_.'Contrôle' -like 'Profil *') { "pare-feu coupé ($($_.'Contrôle'.ToLower()))" } elseif ($_.'Contrôle' -like 'Antivirus*') { 'antivirus inactif' } elseif ($_.'Contrôle' -like 'Version*') { 'Windows ne reçoit plus de correctifs' } else { 'mot de passe en clair dans le registre' } }) -join ', ')).</span>" })</div></div>")
[void]$h.AppendLine('<div class="kpis">')
[void]$h.AppendLine("<div class=`"kpi k-ok`"><div class=`"val`">$($comptes['OK'])</div><div class=`"lib`">conformes, sur $($script:Resultats.Count) contrôles</div></div>")
[void]$h.AppendLine("<div class=`"kpi k-ok`"><div class=`"val`">$($durcis.Count)</div><div class=`"lib`">durcissements : conformes et plus stricts que Windows d'origine</div></div>")
[void]$h.AppendLine("<div class=`"kpi k-ko`"><div class=`"val`">$($affaiblis.Count)</div><div class=`"lib`">affaiblissements : moins stricts que Windows d'origine</div></div>")
[void]$h.AppendLine("<div class=`"kpi k-ko`"><div class=`"val`">$($comptes['À corriger'])</div><div class=`"lib`">à corriger, affaiblissements compris</div></div>")
[void]$h.AppendLine("<div class=`"kpi or`"><div class=`"val`">$($comptes['Info'])</div><div class=`"lib`">à examiner (info)</div></div>")
[void]$h.AppendLine("<div class=`"kpi`"><div class=`"val`">$($comptes['Non vérifié'])</div><div class=`"lib`">non vérifiés, dont $besoinAdmin faute de droits administrateur</div></div></div>")
if ($besoinAdmin -gt 0) { [void]$h.AppendLine("<div class=`"card alerte`"><strong>Contrôle partiel.</strong> Le script a été lancé sans droits administrateur : $besoinAdmin contrôle(s) n'ont pas pu être faits. Relancez-le en administrateur pour un rapport complet.</div>") }
if ($affaiblis.Count -gt 0) {
    $liste = ($affaiblis | ForEach-Object { "<li>$(Get-Html $_.'Contrôle') : $(Get-Html $_.Constat)</li>" }) -join ''
    [void]$h.AppendLine("<div class=`"card alerte`"><strong>À traiter en premier : les réglages affaiblis.</strong> Ils sont moins sûrs que ceux d'un Windows neuf, souvent à la suite d'un dépannage jamais annulé.<ul>$liste</ul></div>")
}
if ($estServeur) { [void]$h.AppendLine('<div class="card">Ce système est un serveur. Les numéros CIS cités sont ceux du référentiel Windows 11 et peuvent différer de ceux de Windows Server ; certains réglages (Bureau à distance, WinRM, partages) y sont souvent justifiés.</div>') }
foreach ($famille in ($script:Resultats | Group-Object -Property Famille | Sort-Object -Property { [array]::IndexOf([string[]]($script:Resultats.Famille), $_.Name) })) {
    $aCorriger = @($famille.Group | Where-Object { $_.Statut -eq 'À corriger' }).Count
    [void]$h.AppendLine("<h2>$(Get-Html $famille.Name)</h2><p class=`"muted`">$($famille.Count) contrôle(s), $aCorriger à corriger</p>")
    [void]$h.AppendLine('<table class="ctl"><colgroup><col class="c1"><col class="c2"><col class="c3"><col class="c4"><col class="c5"><col class="c6"></colgroup><thead><tr><th>Contrôle</th><th>Statut</th><th>Constat</th><th>Attendu</th><th>Référence</th><th>Correction</th></tr></thead><tbody>')
    foreach ($r in $famille.Group) {
        $reference = Get-Html $r.'Référence'
        if ($r.Lien) { $reference = "<a href=`"$($r.Lien)`" target=`"_blank`" rel=`"noopener`">$reference</a>" }
        [void]$h.AppendLine("<tr><td>$(Get-Html $r.'Contrôle')</td><td class=`"st $($classes[$r.Statut])`">$($r.Statut)$(if ($r.'Face à Windows' -in @('Durci', 'Affaibli')) { "<br><span class='niv'>$($r.'Face à Windows')</span>" })</td><td data-l=`"Constat`">$(Get-Html $r.Constat)</td><td data-l=`"Attendu`">$(Get-Html $r.Attendu)</td><td data-l=`"Référence`">$reference</td><td>$(Get-Html $r.Correction)</td></tr>")
    }
    [void]$h.AppendLine('</tbody></table>')
}
[void]$h.AppendLine("<h2>Lire ce rapport</h2><div class=`"card`"><ul><li>Les numéros renvoient au <a href=`"$UrlCis`" target=`"_blank`" rel=`"noopener`">CIS Microsoft Windows 11 Enterprise Benchmark</a>, version 5.0.1. Le CIS ne publie pas de page par recommandation : le lien mène au téléchargement du document.</li><li>Note : conformes ÷ (conformes + à corriger), un réglage affaibli comptant double. Les « Info » et les « Non vérifié » ne comptent pas. Un défaut grave (pare-feu coupé, antivirus inactif, Windows sans correctifs, mot de passe en clair) la plafonne à 50. Elle peut donc changer selon que le script est lancé ou non en administrateur.</li><li>« Durci » et « Affaibli » comparent le réglage à celui d'un Windows neuf. Quand ce réglage d'origine dépend de la version, de l'édition ou du matériel, le script ne se prononce pas : les deux nombres sont donc des minimums.</li><li>Les règles de pare-feu lues sont celles du poste. Celles posées par une stratégie de groupe ou par Intune ne sont pas examinées.</li><li>« Hors CIS » : contrôle ajouté par Jesto, ou sans recommandation équivalente dans cette version.</li><li>Ce rapport couvre une sélection de réglages, pas l'ensemble du référentiel. Un poste sans point à corriger n'est pas pour autant à l'abri.</li><li>Testez chaque correction sur un poste avant de la généraliser : signature SMB, NTLM ou NetBIOS peuvent couper l'accès à un copieur ou à un NAS ancien.</li><li>Ce fichier décrit les faiblesses du poste : ne le diffusez pas.</li></ul></div>")
[void]$h.AppendLine("</main><footer class=`"jesto-footer`"><div class=`"in`"><img src=`"$logo`" alt=`"`"><span class=`"brand`">Jesto Informatique</span><span class=`"right`">www.jesto.fr</span></div></footer></body></html>")

$codeSortie = if ($comptes['À corriger'] -gt 0) { 1 } else { 0 }
$cheminHtml = $null
$message = ''
try {
    if (-not $DossierRapport) {
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if (-not $documents) { $documents = [System.IO.Path]::GetTempPath() }
        $DossierRapport = Join-Path -Path $documents -ChildPath 'Jesto\DurcissementPoste'
    }
    if (-not (Test-Path -LiteralPath $DossierRapport)) { New-Item -Path $DossierRapport -ItemType Directory -Force | Out-Null }
    $DossierRapport = (Resolve-Path -LiteralPath $DossierRapport).ProviderPath
    $base = Join-Path -Path $DossierRapport -ChildPath ("Durcissement_{0}_{1}" -f $env:COMPUTERNAME, $dateRapport.ToString('yyyyMMdd-HHmmss'))
    $utf8 = [System.Text.UTF8Encoding]::new($true)
    [System.IO.File]::WriteAllText("$base.html", $h.ToString(), $utf8)
    [System.IO.File]::WriteAllLines("$base.csv", [string[]]@($script:Resultats | ConvertTo-Csv -Delimiter ';' -NoTypeInformation), $utf8)
    $cheminHtml = "$base.html"
    $message = "Rapport : $base.html`r`nExport  : $base.csv"
} catch {
    $message = "[ERREUR] Rapport non écrit dans $DossierRapport : $($_.Exception.Message)"
    $codeSortie = 3
}

$sortie = [System.Text.StringBuilder]::new()
[void]$sortie.AppendLine('')
[void]$sortie.AppendLine("================ Durcissement de $env:COMPUTERNAME ================")
[void]$sortie.AppendLine($nomSysteme)
[void]$sortie.AppendLine("Note : $texteNote$(if ($notePlafonnee) { ' (plafonnée, défaut grave)' })")
[void]$sortie.AppendLine("À corriger : $($comptes['À corriger'])   Info : $($comptes['Info'])   Non vérifié : $($comptes['Non vérifié'])   OK : $($comptes['OK'])")
[void]$sortie.AppendLine("Durcissements : $($durcis.Count)   Affaiblissements : $($affaiblis.Count)")
if ($besoinAdmin -gt 0) { [void]$sortie.AppendLine("Contrôle partiel : $besoinAdmin contrôle(s) demandent les droits administrateur.") }
[void]$sortie.AppendLine('')
foreach ($r in ($script:Resultats | Where-Object { $_.Statut -eq 'À corriger' })) { [void]$sortie.AppendLine("[$(if ($r.'Face à Windows' -eq 'Affaibli') { 'Affaibli' } else { 'À corriger' })] $($r.'Contrôle') : $($r.Constat)") }
[void]$sortie.AppendLine('')
[void]$sortie.AppendLine($message)
[void]$sortie.AppendLine('Jesto Informatique, www.jesto.fr')
Write-Output $sortie.ToString()

# Ouverture par l'Explorateur : le navigateur ne démarre pas avec les droits du script
if ($cheminHtml -and -not $SansOuverture) { try { Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList "`"$cheminHtml`"" } catch { Write-Output "Ouvrez le rapport manuellement : $cheminHtml" } }
exit $codeSortie
#endregion
