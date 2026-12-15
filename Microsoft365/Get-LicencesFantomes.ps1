<#
.SYNOPSIS
    Licences Microsoft 365 payées pour des « fantômes » : comptes bloqués ou inactifs depuis 90 jours,
    licences non attribuées, et coût mensuel gaspillé, dans un rapport HTML.

.DESCRIPTION
    Interface graphique, sans paramètre (lancement par double-clic via Lanceur-Scripts-JESTO.cmd).
    Script en LECTURE SEULE : il ne modifie rien dans le tenant.

    1. Réglages : case « association » et dossier du rapport (Documents par défaut).
    2. Connexion Microsoft 365, puis analyse :
       - comptes licenciés bloqués, inactifs depuis plus de 90 jours, ou jamais connectés ;
       - licences achetées mais non attribuées ;
       - valorisation au prix public Microsoft France (HT, engagement annuel).
    3. Résultat : synthèse, ouverture du rapport HTML, export CSV (comptes et licences) pour Excel.

    Dernière activité : dernière connexion réussie (tenant avec Microsoft Entra ID P1, inclus dans
    Business Premium et Microsoft 365 E3/E5), sinon rapport d'activité Microsoft 365 sur 180 jours.
    Associations : Business Basic compté comme subvention gratuite (jusqu'à 300 utilisateurs),
    Business Standard et Premium au tarif associatif ; le rapport compte les licences gratuites
    occupées par des fantômes.

    Boîtes à convertir : un compte fantôme dont la boîte aux lettres est une boîte utilisateur de
    moins de 50 Go sans archive, et qui ressemble à une boîte de service (nom) ou ne s'est jamais
    connecté, est signalé « à convertir en boîte partagée » (licence inutile, sans perte de données).

.NOTES
    Version   : 1.10 – 2026-12-15
                1.10 : masquage des noms dans le rapport des boîtes aux lettres détecté et signalé ;
                       connexions échouées plus prises pour de l'activité (repli limité aux dates
                       antérieures au 01/12/2023) ; recommandation « à convertir en boîte partagée ».
    Auteur    : Jesto Informatique – www.jesto.fr
    Prérequis : Windows, PowerShell 7.2 ou plus. Aucun droit administrateur sur le PC.
                Module Microsoft.Graph.Authentication (installé automatiquement pour l'utilisateur courant ;
                la galerie PSGallery n'est passée en « Trusted » que le temps de l'installation).
                Compte Microsoft 365 avec le rôle Lecteur général (Global Reader) au minimum.
    Permissions Microsoft Graph demandées (déléguées, lecture seule) :
                User.Read.All, AuditLog.Read.All, Organization.Read.All, Reports.Read.All
    Prix      : tarifs publics Microsoft France, € HT par utilisateur et par mois, engagement annuel,
                relevés le 28/11/2026. Vos prix réels peuvent différer (revendeur, remise, engagement mensuel).
#>
#Requires -Version 7.2

# WinForms exige un thread STA : relance de PowerShell 7 lui-même en -STA si besoin (jamais 5.1)
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $child = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`"") -Wait -PassThru -NoNewWindow
    exit $child.ExitCode
}

$ErrorActionPreference = 'Stop'
$VersionScript = '1.10'
$DateReleveTarifs = '28/11/2026'
$CultureFr = [System.Globalization.CultureInfo]::GetCultureInfo('fr-FR')
$JoursInactivite = 90

# lastSuccessfulSignInDateTime n'est renseigné par Entra ID que depuis le 01/12/2023 (non rétroactif).
# Avant cette date, seule la dernière tentative (réussie ou non) est connue.
$DebutConnexionsReussies = [datetime]::new(2023, 12, 1, 0, 0, 0, [System.DateTimeKind]::Utc)

# Taille maximale d'une boîte partagée sans licence (hors archive en ligne)
$LimiteBoitePartageeGo = 50

# Mots qui signalent une boîte de service (comparés aux mots du nom affiché et de l'adresse)
$MotsBoiteService = @(
    'visio', 'visioconference', 'salle', 'salles', 'room', 'reunion', 'meeting', 'contact', 'info', 'infos',
    'accueil', 'reception', 'planning', 'postmaster', 'noreply', 'archive', 'archives',
    'compta', 'comptabilite', 'facturation', 'factures', 'support', 'helpdesk', 'scan', 'scanner',
    'imprimante', 'domotique', 'chantier', 'chantiers', 'projet', 'projets', 'interne', 'commun',
    'partage', 'secretariat', 'standard', 'commande', 'commandes', 'devis', 'sav', 'rh', 'recrutement',
    'direction', 'agence', 'service', 'equipe', 'test', 'collab', 'notification', 'notifications', 'alertes'
)

# Prix personnalisés (facultatif, pour utilisateurs avertis) : € HT / utilisateur / mois, par code de licence.
# Exemple : $PrixLicences = @{ 'SPB' = 17.50 }
$PrixLicences = @{}

# ---------------------------------------------------------------------------------------------
# Prix publics Microsoft France, € HT / utilisateur / mois, engagement annuel (microsoft.com/fr-fr, 28/11/2026)
# Clé = SkuPartNumber tel que renvoyé par Microsoft Graph (/subscribedSkus)
# ---------------------------------------------------------------------------------------------
$PrixPublics = @{
    'O365_BUSINESS_ESSENTIALS'                       = 6.07   # Microsoft 365 Business Basic
    'SMB_BUSINESS_ESSENTIALS'                        = 6.07   # Microsoft 365 Business Basic
    'Microsoft_365_Business_Basic_EEA_(no_Teams)'    = 4.67   # Business Basic EEE (sans Teams)
    'O365_BUSINESS_PREMIUM'                          = 12.13  # Microsoft 365 Business Standard
    'SMB_BUSINESS_PREMIUM'                           = 12.13  # Microsoft 365 Business Standard
    'Microsoft_365_Business_Standard_EEA_(no_Teams)' = 9.34   # Business Standard EEE (sans Teams)
    'Office_365_w/o_Teams_Bundle_Business_Standard'  = 9.34   # Business Standard EEE (sans Teams)
    'SPB'                                            = 19.06  # Microsoft 365 Business Premium
    'Office_365_w/o_Teams_Bundle_Business_Premium'   = 16.28  # Business Premium EEE (sans Teams)
    'O365_BUSINESS'                                  = 11.00  # Microsoft 365 Apps for business
    'SMB_BUSINESS'                                   = 11.00  # Microsoft 365 Apps for business
    'EXCHANGESTANDARD'                               = 3.50   # Exchange Online (Plan 1)
    'EXCHANGEENTERPRISE'                             = 6.90   # Exchange Online (Plan 2)
    'EXCHANGEARCHIVE_ADDON'                          = 2.60   # Archivage Exchange Online
    'STANDARDPACK'                                   = 8.66   # Office 365 E1
    'ENTERPRISEPREMIUM'                              = 41.42  # Office 365 E5
    'M365_F1_COMM'                                   = 2.60   # Microsoft 365 F1
    'M365_F1'                                        = 2.60   # Microsoft 365 F1
    'SPE_F1'                                         = 8.66   # Microsoft 365 F3
    'MDE_SMB'                                        = 2.60   # Microsoft Defender for Business
    'MCOEV'                                          = 8.70   # Microsoft Teams Phone Standard
    'MCOEVSMB_1'                                     = 8.70   # Microsoft Teams Phone Standard (PME)
    'Teams_Ess'                                      = 3.50   # Microsoft Teams Essentials
    'VISIOONLINE_PLAN1'                              = 4.30   # Visio (Plan 1)
    'VISIOCLIENT'                                    = 13.00  # Visio (Plan 2)
    'ENTERPRISEPACK'                                 = 26.27  # Office 365 E3
    'PROJECTPROFESSIONAL'                            = 26.00  # Planificateur et Project (Plan 3)
    'Microsoft_Teams_Rooms_Pro'                      = 34.70  # Salles Microsoft Teams Pro (par salle)
    'INTUNE_A'                                       = 6.90   # Microsoft Intune Plan 1 - non affiché sur fr-fr : prix euro de microsoft.com/en-ie
    'DYN365_BUSCENTRAL_ESSENTIAL'                    = 69.30  # Dynamics 365 Business Central Essentials - non affiché sur fr-fr : prix euro de fr-be, de-de, es-es
    'Office_365_w/o_Teams_Bundle_E1'                 = 5.88   # Office 365 E1 EEE (sans Teams)
    'SPE_E3'                                         = 37.78  # Microsoft 365 E3
    'O365_w/o Teams Bundle_M3'                       = 30.36  # Microsoft 365 E3 EEE (sans Teams)
    'SPE_E5'                                         = 58.13  # Microsoft 365 E5
    'O365_w/o_Teams_Bundle_M5'                       = 50.71  # Microsoft 365 E5 EEE (sans Teams)
    'O365_w/o_Teams_Bundle_E3'                       = 18.85  # Office 365 E3 EEE (sans Teams)
    'Office_365_w/o_Teams_Bundle_E5'                 = 34.01  # Office 365 E5 EEE (sans Teams)
    'OFFICESUBSCRIPTION'                             = 15.40  # Microsoft 365 Apps for enterprise
    'Microsoft_Teams_EEA_New'                        = 7.41   # Microsoft Teams EEE
    'M365_TEAMS_PREMIUM'                             = 8.70   # Microsoft Teams Premium
    'M365_Copilot'                                   = 26.00  # Microsoft 365 Copilot
    'Microsoft_365_Copilot'                          = 26.00  # Microsoft 365 Copilot
    'EMS'                                            = 10.40  # Enterprise Mobility + Security E3
    'EMSPREMIUM'                                     = 15.60  # Enterprise Mobility + Security E5
    'AAD_PREMIUM'                                    = 6.10   # Microsoft Entra ID P1
    'AAD_PREMIUM_P2'                                 = 8.70   # Microsoft Entra ID P2 - source tierce (corma.io) citant microsoft.com/fr-fr
    'Workload_Identities_P2'                         = 2.60   # Microsoft Entra Workload ID
    'ATP_ENTERPRISE'                                 = 1.73   # Microsoft Defender for Office 365 (Plan 1)
    'THREAT_INTELLIGENCE'                            = 4.30   # Microsoft Defender for Office 365 (Plan 2) - prix euro de microsoft.com/en-ie
    'TVM_Premium_Add_on'                             = 1.73   # Microsoft Defender Vulnerability Management (module)
    'Microsoft_Intune_Suite'                         = 8.70   # Microsoft Intune Suite
    'Microsoft_Intune_Advanced_Analytics'            = 4.30   # Analyses avancées Microsoft Intune
    'SHAREPOINTSTANDARD'                             = 4.30   # SharePoint (Plan 1) - prix euro de microsoft.com/fr-be
    'PROJECT_P1'                                     = 8.70   # Planificateur (Plan 1)
    'Clipchamp_Standard'                             = 2.60   # Clipchamp Standard
    'AGENT_365'                                      = 13.00  # Agent 365
    'POWER_BI_PRO'                                   = 12.10  # Power BI Pro - sources tierces citant microsoft.com/fr-fr
    'PBI_PREMIUM_PER_USER'                           = 20.80  # Power BI Premium par utilisateur - sources tierces citant microsoft.com/fr-fr
    'POWERAUTOMATE_ATTENDED_RPA'                     = 13.00  # Power Automate Premium
    'Power_Automate_per_process'                     = 130.00 # Power Automate Process (par bot)
    'POWERAPPS_PER_USER'                             = 17.30  # Power Apps Premium - source tierce (power-platform.fr)
    'DYN365_BUSCENTRAL_PREMIUM'                      = 95.30  # Dynamics 365 Business Central Premium
    'DYN365_BUSCENTRAL_TEAM_MEMBER'                  = 6.90   # Dynamics 365 Business Central Team Members - prix euro de microsoft.com/fr-be
    'CPC_B_2C_4RAM_128GB'                            = 26.20  # Windows 365 Business 2 vCPU, 4 Go, 128 Go
    'CPC_B_2C_8RAM_128GB'                            = 33.70  # Windows 365 Business 2 vCPU, 8 Go, 128 Go
    'CPC_B_4C_16RAM_128GB'                           = 52.40  # Windows 365 Business 4 vCPU, 16 Go, 128 Go
    'CPC_E_2C_4GB_64GB'                              = 26.20  # Windows 365 Entreprise 2 vCPU, 4 Go, 64 Go
    'CPC_E_2C_4GB_128GB'                             = 29.00  # Windows 365 Entreprise 2 vCPU, 4 Go, 128 Go
    'CPC_E_2C_4GB_256GB'                             = 37.40  # Windows 365 Entreprise 2 vCPU, 4 Go, 256 Go
    'CPC_E_2C_8GB_128GB'                             = 38.40  # Windows 365 Entreprise 2 vCPU, 8 Go, 128 Go
    'CPC_E_2C_8GB_256GB'                             = 46.80  # Windows 365 Entreprise 2 vCPU, 8 Go, 256 Go
    'CPC_E_4C_16GB_128GB'                            = 61.80  # Windows 365 Entreprise 4 vCPU, 16 Go, 128 Go
    'CPC_E_4C_16GB_256GB'                            = 70.20  # Windows 365 Entreprise 4 vCPU, 16 Go, 256 Go
    'CPC_E_4C_16GB_512GB'                            = 94.50  # Windows 365 Entreprise 4 vCPU, 16 Go, 512 Go
    'CPC_E_8C_32GB_128GB'                            = 115.10 # Windows 365 Entreprise 8 vCPU, 32 Go, 128 Go
    'CPC_E_8C_32GB_256GB'                            = 123.50 # Windows 365 Entreprise 8 vCPU, 32 Go, 256 Go
    'CPC_E_8C_32GB_512GB'                            = 147.90 # Windows 365 Entreprise 8 vCPU, 32 Go, 512 Go
}

# Licences gratuites ou d'essai (coût nul, non associatives)
$SkusGratuits = @(
    'FLOW_FREE'                # Microsoft Power Automate Free
    'PHONESYSTEM_VIRTUALUSER'  # Microsoft Teams Phone Resource Account
    'NONPROFIT_PORTAL'         # Nonprofit Portal
    'POWER_BI_STANDARD'        # Microsoft Fabric (Free)
    'POWERAPPS_VIRAL'          # Microsoft Power Apps Plan 2 Trial
    'CCIBOTS_PRIVPREV_VIRAL'   # Microsoft Copilot Studio Viral Trial
    'Microsoft_Teams_Rooms_Basic'                              # Salles Microsoft Teams Basique
    'Microsoft_Teams_Rooms_Basic_without_Audio_Conferencing'   # Salles Microsoft Teams Basique sans audioconférence
)

# Tarifs associatifs Microsoft France (« tarification Personnel d'association »), mêmes conditions
$PrixAssociatifs = @{
    'O365_BUSINESS_ESSENTIALS' = 0      # Business Basic : subvention, gratuit jusqu'à 300 utilisateurs
    'SMB_BUSINESS_ESSENTIALS'  = 0
    'O365_BUSINESS_PREMIUM'    = 3.03   # Business Standard
    'SMB_BUSINESS_PREMIUM'     = 3.03
    'SPB'                      = 4.77   # Business Premium
}

# ---------------------------------------------------------------------------------------------
# Fonctions
# ---------------------------------------------------------------------------------------------
function Confirm-Module {
    param([Parameter(Mandatory = $true)][string]$Name)

    if (-not (Get-Module -ListAvailable -Name $Name)) {
        Write-Host "Installation du module $Name pour l'utilisateur courant..." -ForegroundColor Cyan
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        # PSGallery passée en « Trusted » seulement le temps de l'installation, puis remise comme avant
        $depot = Get-PSRepository -Name 'PSGallery' -ErrorAction SilentlyContinue
        $politiqueInitiale = if ($depot) { [string]$depot.InstallationPolicy } else { $null }
        $politiqueModifiee = $false
        try {
            if ($politiqueInitiale -and $politiqueInitiale -ne 'Trusted') {
                Write-Host 'PSGallery passée temporairement en « Trusted » pour l''installation.' -ForegroundColor DarkYellow
                Set-PSRepository -Name 'PSGallery' -InstallationPolicy Trusted -ErrorAction Stop
                $politiqueModifiee = $true
            }
            Install-Module -Name $Name -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
        } finally {
            if ($politiqueModifiee) {
                Set-PSRepository -Name 'PSGallery' -InstallationPolicy $politiqueInitiale -ErrorAction SilentlyContinue
                Write-Host "PSGallery remise en « $politiqueInitiale »." -ForegroundColor DarkYellow
            }
        }
    }
    Import-Module -Name $Name -ErrorAction Stop
}

function Invoke-GraphCollection {
    param([Parameter(Mandatory = $true)][string]$Uri)

    $resultats = [System.Collections.Generic.List[object]]::new()
    $suivant = $Uri
    while ($suivant) {
        $reponse = Invoke-MgGraphRequest -Method GET -Uri $suivant -OutputType Hashtable -ErrorAction Stop
        foreach ($element in @($reponse['value'])) {
            if ($null -ne $element) { $resultats.Add($element) }
        }
        $suivant = $reponse['@odata.nextLink']
    }
    return , $resultats
}

function Get-RapportGraph {
    param([Parameter(Mandatory = $true)][string]$Rapport)

    $fichier = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('licences_{0}.csv' -f [guid]::NewGuid().ToString('N'))
    try {
        Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/reports/$Rapport" -OutputFilePath $fichier -ErrorAction Stop
        return @(Import-Csv -LiteralPath $fichier -Encoding UTF8)
    } finally {
        if (Test-Path -LiteralPath $fichier) { Remove-Item -LiteralPath $fichier -Force -ErrorAction SilentlyContinue }
    }
}

function ConvertTo-DateUtc {
    param($Valeur)

    if ($null -eq $Valeur) { return $null }
    if ($Valeur -is [datetime]) { return $Valeur.ToUniversalTime() }
    if ([string]::IsNullOrWhiteSpace([string]$Valeur)) { return $null }
    $date = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse([string]$Valeur, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$date)) {
        return $date
    }
    return $null
}

function Get-DatePlusRecente {
    param([object[]]$Dates)

    $valides = @($Dates | Where-Object { $null -ne $_ })
    if ($valides.Count -eq 0) { return $null }
    return ($valides | Sort-Object -Descending | Select-Object -First 1)
}

function Get-TexteHtml {
    param($Texte)
    return [System.Net.WebUtility]::HtmlEncode([string]$Texte)
}

function Format-Euro {
    param([double]$Montant)
    return ($Montant.ToString('N2', $CultureFr) + ' €')
}

function Format-Date {
    param($Date)
    if ($null -eq $Date) { return '—' }
    return $Date.ToLocalTime().ToString('dd/MM/yyyy', $CultureFr)
}

# Vrai si le nom affiché ou l'adresse ressemble à une boîte de service (visio, planning, postmaster…)
function Test-NomBoiteService {
    param([string]$Nom, [string]$Upn)

    $partieLocale = ($Upn -split '@')[0]
    $texte = ("$Nom $partieLocale").ToLowerInvariant().Normalize([System.Text.NormalizationForm]::FormD)
    $texte = [regex]::Replace($texte, '\p{Mn}', '')                     # accents retirés
    $mots = @([regex]::Split($texte, '[^a-z]+') | Where-Object { $_ })
    foreach ($mot in $mots) {
        if ($mot -in $MotsBoiteService) { return $true }
    }
    $localeCollee = [regex]::Replace($partieLocale.ToLowerInvariant(), '[^a-z]', '')
    return ($localeCollee -in @('noreply', 'donotreply', 'nepasrepondre'))
}

# Action conseillée pour un compte fantôme (rapport HTML et export CSV)
function Get-ActionConseillee {
    param($Compte)

    if ($Compte.AConvertir) { return 'Convertir en boîte partagée' }
    if ($Compte.Statut -eq 'EchecsSeuls') { return 'Vérifier les tentatives de connexion échouées, puis retirer la licence' }
    if ($Compte.Boite -and ($Compte.Boite.TailleGo -ge $LimiteBoitePartageeGo -or $Compte.Boite.Archive)) {
        return 'Boîte de plus de 50 Go ou archivée : sauvegarder avant de retirer la licence'
    }
    if ($Compte.Statut -eq 'Bloque') { return 'Convertir ou sauvegarder la boîte, puis retirer la licence' }
    return "Vérifier l’usage, puis retirer la licence"
}

# ---------------------------------------------------------------------------------------------
# Analyse complète (appelée par le bouton de l'interface, une fois connecté)
# ---------------------------------------------------------------------------------------------
function Invoke-AnalyseLicences {
    param([bool]$Association, [string]$DossierRapport)


    # -----------------------------------------------------------------------------------------
    # Collecte
    # -----------------------------------------------------------------------------------------
    $organisation = (Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization' -OutputType Hashtable)['value'][0]
    $nomTenant = [string]$organisation['displayName']
    Write-Log "Tenant : $nomTenant" 'INFO'
    Set-StatutConnexion -Libelle $nomTenant

    Set-Progression 15 'Lecture du tenant'
    # Noms commerciaux des licences (table publique Microsoft) - facultatif
    $nomsProduits = @{}
    try {
        $urlTable = 'https://download.microsoft.com/download/e/3/e/e3e9faf2-f28b-490a-9ada-c6089a1fc5b0/Product%20names%20and%20service%20plan%20identifiers%20for%20licensing.csv'
        $contenu = (Invoke-WebRequest -Uri $urlTable -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop).Content
        if ($contenu -is [byte[]]) { $contenu = [System.Text.Encoding]::UTF8.GetString($contenu) }
        $tableProduits = $contenu.TrimStart([char]0xFEFF) | ConvertFrom-Csv
        foreach ($ligne in $tableProduits) {
            $code = ([string]$ligne.String_Id).Trim()
            if ($code -and -not $nomsProduits.ContainsKey($code)) { $nomsProduits[$code] = ([string]$ligne.Product_Display_Name).Trim() }
        }
    } catch {
        Write-Log 'Table des noms de licences indisponible : les codes techniques seront affichés.' 'WARN'
    }

    # Abonnements et prix applicables
    Set-Progression 25 'Lecture des abonnements'
    Write-Log 'Lecture des abonnements...' 'INFO'
    $skus = Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus'
    $skuParId = @{}
    foreach ($sku in $skus) {
        $code = [string]$sku['skuPartNumber']
        $estGratuite = $code -in $SkusGratuits
        $detecteAssociatif = (-not $estGratuite) -and ($code -match '(?i)nonprofit|non_profit|donation')
        $associatif = $detecteAssociatif -or ($Association -and $PrixAssociatifs.ContainsKey($code))
        $prix = $null
        $sourcePrix = ''
        if ($PrixLicences.ContainsKey($code)) {
            $prix = [double]$PrixLicences[$code]; $sourcePrix = 'Prix personnalisé'
        } elseif ($estGratuite) {
            $prix = 0; $sourcePrix = 'Gratuite'
        } elseif ($detecteAssociatif -and $code -match '(?i)donation') {
            $prix = 0; $sourcePrix = 'Don associatif'
        } elseif ($Association -and $PrixAssociatifs.ContainsKey($code)) {
            $prix = [double]$PrixAssociatifs[$code]; $sourcePrix = 'Tarif associatif'
        } elseif ($PrixPublics.ContainsKey($code)) {
            $prix = [double]$PrixPublics[$code]; $sourcePrix = 'Prix public'
        }
        $nom = if ($nomsProduits.ContainsKey($code)) { $nomsProduits[$code] } else { $code }
        $skuParId[[string]$sku['skuId']] = [pscustomobject]@{
            SkuId      = [string]$sku['skuId']
            Code       = $code
            Nom        = $nom
            Prix       = $prix
            SourcePrix = $sourcePrix
            Associatif = [bool]$associatif
            Gratuit    = [bool]($null -ne $prix -and $prix -eq 0)
            Statut     = [string]$sku['capabilityStatus']
            Total      = [int]$sku['prepaidUnits']['enabled']
            Attribuees = [int]$sku['consumedUnits']
            AppliqueA  = [string]$sku['appliesTo']
        }
    }

    # Comptes et activité
    Set-Progression 40 'Lecture des comptes'
    Write-Log 'Lecture des comptes...' 'INFO'
    $champs = 'id,displayName,userPrincipalName,accountEnabled,createdDateTime,userType,assignedLicenses,licenseAssignmentStates'
    $modeActivite = 'Connexions'
    try {
        $utilisateurs = Invoke-GraphCollection -Uri "https://graph.microsoft.com/v1.0/users?`$select=$champs,signInActivity&`$top=120"
    } catch {
        $detailErreur = [string]$_.Exception.Message + ' ' + [string]$_.ErrorDetails
        if ($detailErreur -match 'Premium|NonPremium') {
            Write-Log "Pas de licence Microsoft Entra ID P1 : repli sur le rapport d'activité Microsoft 365." 'WARN'
            $modeActivite = 'Rapports'
            $utilisateurs = Invoke-GraphCollection -Uri "https://graph.microsoft.com/v1.0/users?`$select=$champs&`$top=999"
        } else {
            throw
        }
    }
    $licencies = @($utilisateurs | Where-Object { @($_['assignedLicenses']).Count -gt 0 })

    # Repli : rapport d'activité Microsoft 365 (180 jours)
    $activiteRapport = @{}
    $rapportAnonymise = $false
    if ($modeActivite -eq 'Rapports') {
        Write-Log "Lecture du rapport d'activité Microsoft 365 (180 jours)..." 'INFO'
        $lignesActivite = Get-RapportGraph -Rapport "getOffice365ActiveUserDetail(period='D180')"
        foreach ($ligne in $lignesActivite) {
            $upnRapport = ([string]$ligne.'User Principal Name').ToLowerInvariant()
            if (-not $upnRapport) { continue }
            $dates = foreach ($propriete in $ligne.PSObject.Properties) {
                if ($propriete.Name -like '*Last Activity Date') { ConvertTo-DateUtc -Valeur $propriete.Value }
            }
            $activiteRapport[$upnRapport] = Get-DatePlusRecente -Dates @($dates)
        }
        $correspondances = @($licencies | Where-Object { $activiteRapport.ContainsKey(([string]$_['userPrincipalName']).ToLowerInvariant()) }).Count
        if ($lignesActivite.Count -gt 0 -and $correspondances -eq 0) { $rapportAnonymise = $true }
    }

    Set-Progression 60 'Lecture des boîtes aux lettres'
    Write-Log 'Lecture du rapport des boîtes aux lettres...' 'INFO'
    # Boîtes partagées et ressources licenciées (rapport d'utilisation des boîtes aux lettres)
    # Toutes les boîtes (utilisateur comprises) sont gardées dans $boitesParUpn : taille et archive servent
    # à repérer les boîtes à convertir en boîte partagée.
    $boitesPartagees = @{}
    $boitesParUpn = @{}
    $noteBoites = ''
    $boitesAnonymisees = $false
    try {
        $lignesBoites = Get-RapportGraph -Rapport "getMailboxUsageDetail(period='D7')"
        foreach ($ligne in $lignesBoites) {
            if ([string]$ligne.'Is Deleted' -eq 'True') { continue }
            $upnBoite = ([string]$ligne.'User Principal Name').ToLowerInvariant()
            if (-not $upnBoite) { continue }
            $type = [string]$ligne.'Recipient Type'
            $octets = 0.0
            [double]::TryParse([string]$ligne.'Storage Used (Byte)', [System.Globalization.NumberStyles]::Any, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$octets) | Out-Null
            $boite = [pscustomobject]@{
                Type     = $type
                TailleGo = [math]::Round($octets / 1GB, 1)
                Archive  = ([string]$ligne.'Has Archive' -eq 'True')
            }
            $boitesParUpn[$upnBoite] = $boite
            if ($type -in @('Shared', 'Room', 'Equipment')) { $boitesPartagees[$upnBoite] = $boite }
        }
        # Noms masqués (réglage « Afficher des noms masqués » des rapports) : aucune adresse ne correspond
        $correspondancesBoites = @($licencies | Where-Object { $boitesParUpn.ContainsKey(([string]$_['userPrincipalName']).ToLowerInvariant()) }).Count
        if ($lignesBoites.Count -gt 0 -and $correspondancesBoites -eq 0) {
            $boitesAnonymisees = $true
            $boitesPartagees = @{}
            $boitesParUpn = @{}
            Write-Log "Le rapport des boîtes aux lettres masque les noms : boîtes partagées et salles non reconnues." 'WARN'
        }
    } catch {
        $noteBoites = "Le rapport d'utilisation des boîtes aux lettres n'a pas pu être lu : les boîtes partagées licenciées ne sont pas distinguées et les boîtes à convertir ne sont pas repérées."
    }

    # -----------------------------------------------------------------------------------------
    # Analyse
    # -----------------------------------------------------------------------------------------
    Set-Progression 75 'Analyse des comptes'
    Write-Log 'Analyse des comptes et des licences...' 'INFO'
    $maintenant = (Get-Date).ToUniversalTime()
    $limite = $maintenant.AddDays(-$JoursInactivite)
    $libelleSansActivite = if ($modeActivite -eq 'Connexions') { 'Jamais connecté' } else { 'Aucune activité sur 180 jours' }
    $libelles = @{
        Bloque               = 'Compte bloqué'
        Inactif              = "Inactif depuis plus de $JoursInactivite jours"
        JamaisConnecte       = $libelleSansActivite
        RecentJamaisConnecte = "Créé il y a moins de $JoursInactivite jours, jamais connecté"
        EchecsSeuls          = 'Aucune connexion réussie depuis le 01/12/2023 (seulement des tentatives échouées)'
        Inconnu              = 'Activité inconnue'
        BoitePartagee        = 'Boîte partagée ou ressource'
        Actif                = 'Actif'
    }

    $comptes = foreach ($utilisateur in $licencies) {
        $upn = [string]$utilisateur['userPrincipalName']
        $cle = $upn.ToLowerInvariant()
        $creation = ConvertTo-DateUtc -Valeur $utilisateur['createdDateTime']

        $activiteConnue = $true
        $derniere = $null
        $echecsSeuls = $false
        if ($modeActivite -eq 'Connexions') {
            $connexions = $utilisateur['signInActivity']
            if ($connexions) {
                $derniere = ConvertTo-DateUtc -Valeur $connexions['lastSuccessfulSignInDateTime']
                if (-not $derniere) {
                    # Dernière tentative, réussie OU échouée. Retenue seulement si elle est antérieure au
                    # 01/12/2023 (avant que la dernière connexion réussie soit enregistrée). Après cette date,
                    # une tentative sans connexion réussie est un échec (mot de passe essayé par un tiers…) :
                    # ce n'est pas de l'activité.
                    $tentative = Get-DatePlusRecente -Dates @(
                        (ConvertTo-DateUtc -Valeur $connexions['lastSignInDateTime']),
                        (ConvertTo-DateUtc -Valeur $connexions['lastNonInteractiveSignInDateTime'])
                    )
                    if ($tentative -and $tentative -lt $DebutConnexionsReussies) {
                        $derniere = $tentative
                    } elseif ($tentative) {
                        $echecsSeuls = $true
                    }
                }
            }
        } else {
            $activiteConnue = (-not $rapportAnonymise) -and $activiteRapport.ContainsKey($cle)
            if ($activiteConnue) { $derniere = $activiteRapport[$cle] }
        }

        if ($boitesPartagees.ContainsKey($cle)) {
            $statut = 'BoitePartagee'
        } elseif (-not $utilisateur['accountEnabled']) {
            $statut = 'Bloque'
        } elseif (-not $activiteConnue) {
            $statut = 'Inconnu'
        } elseif ($derniere -and $derniere -ge $limite) {
            $statut = 'Actif'
        } elseif (-not $derniere -and $creation -and $creation -ge $limite) {
            $statut = 'RecentJamaisConnecte'
        } elseif ($echecsSeuls) {
            $statut = 'EchecsSeuls'
        } elseif (-not $derniere) {
            $statut = 'JamaisConnecte'
        } else {
            $statut = 'Inactif'
        }

        $parGroupe = @{}
        foreach ($etat in @($utilisateur['licenseAssignmentStates'])) {
            if ($etat -and $etat['assignedByGroup']) { $parGroupe[[string]$etat['skuId']] = $true }
        }

        $licences = foreach ($licence in @($utilisateur['assignedLicenses'])) {
            $idSku = [string]$licence['skuId']
            $infoSku = $skuParId[$idSku]
            [pscustomobject]@{
                SkuId      = $idSku
                Code       = if ($infoSku) { $infoSku.Code } else { $idSku }
                Nom        = if ($infoSku) { $infoSku.Nom } else { $idSku }
                Prix       = if ($infoSku) { $infoSku.Prix } else { $null }
                Associatif = if ($infoSku) { $infoSku.Associatif } else { $false }
                Gratuit    = if ($infoSku) { $infoSku.Gratuit } else { $false }
                ParGroupe  = $parGroupe.ContainsKey($idSku)
            }
        }
        $licences = @($licences)

        [pscustomobject]@{
            Nom           = [string]$utilisateur['displayName']
            Upn           = $upn
            Statut        = $statut
            Derniere      = $derniere
            Jours         = if ($derniere) { [int][math]::Floor(($maintenant - $derniere).TotalDays) } else { $null }
            Creation      = $creation
            Licences      = $licences
            Cout          = [double](($licences | Where-Object { $null -ne $_.Prix } | Measure-Object -Property Prix -Sum).Sum)
            PrixInconnu   = [bool](@($licences | Where-Object { $null -eq $_.Prix }).Count -gt 0)
            ParGroupe     = [bool](@($licences | Where-Object { $_.ParGroupe }).Count -gt 0)
            BoitePartagee = if ($boitesPartagees.ContainsKey($cle)) { $boitesPartagees[$cle] } else { $null }
            Boite         = if ($boitesParUpn.ContainsKey($cle)) { $boitesParUpn[$cle] } else { $null }
            AConvertir    = $false
        }
    }
    $comptes = @($comptes)

    # Comptes ne portant que des licences gratuites non associatives (comptes de ressources Teams,
    # Power Automate Free...) : aucune licence payée, ils sont écartés de l'analyse
    $seulementGratuites = @($comptes | Where-Object { @($_.Licences | Where-Object { -not ($_.Gratuit -and -not $_.Associatif) }).Count -eq 0 })
    $comptes = @($comptes | Where-Object { @($_.Licences | Where-Object { -not ($_.Gratuit -and -not $_.Associatif) }).Count -gt 0 })

    $statutsFantomes = @('Bloque', 'Inactif', 'JamaisConnecte', 'EchecsSeuls')
    $fantomes = @($comptes | Where-Object { $_.Statut -in $statutsFantomes } | Sort-Object -Property Cout -Descending)

    # Boîtes à convertir en boîte partagée : boîte utilisateur de moins de 50 Go sans archive, qui
    # ressemble à une boîte de service ou dont le compte ne s'est jamais connecté (boîte consultée par d'autres)
    foreach ($compte in $fantomes) {
        $boite = $compte.Boite
        if ($null -eq $boite -or $boite.Type -in @('Shared', 'Room', 'Equipment')) { continue }
        if ($boite.TailleGo -ge $LimiteBoitePartageeGo -or $boite.Archive) { continue }
        if ($compte.Statut -eq 'JamaisConnecte' -or (Test-NomBoiteService -Nom $compte.Nom -Upn $compte.Upn)) {
            $compte.AConvertir = $true
        }
    }
    $aConvertir = @($fantomes | Where-Object { $_.AConvertir })
    $coutAConvertir = [double](($aConvertir | Measure-Object -Property Cout -Sum).Sum)
    $aSurveiller = @($comptes | Where-Object { $_.Statut -in @('RecentJamaisConnecte', 'Inconnu') })
    $partagees = @($comptes | Where-Object { $_.Statut -eq 'BoitePartagee' })
    $coutFantomes = [double](($fantomes | Measure-Object -Property Cout -Sum).Sum)

    # Licences non attribuées (abonnements actifs et payants uniquement)
    $nonAttribuees = foreach ($infoSku in $skuParId.Values) {
        $libres = $infoSku.Total - $infoSku.Attribuees
        if ($infoSku.Statut -eq 'Enabled' -and $libres -gt 0 -and $null -ne $infoSku.Prix -and $infoSku.Prix -gt 0) {
            [pscustomobject]@{ Nom = $infoSku.Nom; Code = $infoSku.Code; Total = $infoSku.Total; Attribuees = $infoSku.Attribuees; Libres = $libres; Prix = $infoSku.Prix; Cout = $libres * $infoSku.Prix }
        }
    }
    $nonAttribuees = @($nonAttribuees | Sort-Object -Property Cout -Descending)
    $coutNonAttribuees = [double](($nonAttribuees | Measure-Object -Property Cout -Sum).Sum)
    $coutTotal = $coutFantomes + $coutNonAttribuees

    # Répartition par licence des comptes fantômes
    $parLicence = foreach ($groupe in ($fantomes | ForEach-Object { $_.Licences } | Group-Object -Property Code)) {
        $premiere = $groupe.Group[0]
        [pscustomobject]@{
            Nom    = $premiere.Nom
            Code   = $groupe.Name
            Nombre = $groupe.Count
            Prix   = $premiere.Prix
            Cout   = if ($null -ne $premiere.Prix) { $groupe.Count * $premiere.Prix } else { $null }
        }
    }
    $parLicence = @($parLicence | Sort-Object -Property @{ Expression = { if ($null -ne $_.Cout) { $_.Cout } else { -1 } } } -Descending)
    $licencesSansPrix = @($parLicence | Where-Object { $null -eq $_.Prix })

    # Licences associatives et gratuites
    $skusAssociatifs = @($skuParId.Values | Where-Object { $_.Associatif })
    $syntheseAssociative = foreach ($infoSku in $skusAssociatifs) {
        $nbFantomes = @($fantomes | Where-Object { @($_.Licences | Where-Object { $_.SkuId -eq $infoSku.SkuId }).Count -gt 0 }).Count
        [pscustomobject]@{
            Nom        = $infoSku.Nom
            Code       = $infoSku.Code
            Gratuit    = $infoSku.Gratuit
            Prix       = $infoSku.Prix
            Total      = $infoSku.Total
            Attribuees = $infoSku.Attribuees
            Fantomes   = $nbFantomes
            Libres     = [math]::Max(0, $infoSku.Total - $infoSku.Attribuees)
        }
    }
    $syntheseAssociative = @($syntheseAssociative)
    $gratuitesTotal = [int](($syntheseAssociative | Where-Object { $_.Gratuit } | Measure-Object -Property Total -Sum).Sum)
    $gratuitesAttribuees = [int](($syntheseAssociative | Where-Object { $_.Gratuit } | Measure-Object -Property Attribuees -Sum).Sum)
    $gratuitesFantomes = [int](($syntheseAssociative | Where-Object { $_.Gratuit } | Measure-Object -Property Fantomes -Sum).Sum)
    $titulairesAssociatifs = @($comptes | Where-Object { @($_.Licences | Where-Object { $_.Associatif }).Count -gt 0 })
    $actifsAssociatifs = @($titulairesAssociatifs | Where-Object { $_.Statut -eq 'Actif' }).Count
    $tauxUsage = if ($titulairesAssociatifs.Count -gt 0) { [math]::Round(100 * $actifsAssociatifs / $titulairesAssociatifs.Count, 0) } else { $null }

    # -----------------------------------------------------------------------------------------
    # Rapport HTML
    # -----------------------------------------------------------------------------------------
    Set-Progression 90 'Écriture du rapport'
    Write-Log 'Écriture du rapport HTML...' 'INFO'
    $logo = 'data:image/png;base64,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'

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
'@

    $html = [System.Text.StringBuilder]::new()
    $titre = 'Licences payées pour des fantômes'
    $dateRapport = (Get-Date).ToString('dd/MM/yyyy à HH:mm', $CultureFr)
    $sourceActivite = if ($modeActivite -eq 'Connexions') {
        'dernière connexion réussie enregistrée par Microsoft Entra ID'
    } else {
        "rapport d’activité Microsoft 365 sur 180 jours (Exchange, OneDrive, SharePoint, Teams…), faute de licence Microsoft Entra ID P1"
    }

    [void]$html.Append("<!DOCTYPE html>`n<html lang=`"fr`">`n<head>`n<meta charset=`"utf-8`">`n")
    [void]$html.Append("<meta name=`"viewport`" content=`"width=device-width, initial-scale=1`">`n")
    [void]$html.Append("<title>$(Get-TexteHtml $titre) – $(Get-TexteHtml $nomTenant)</title>`n<style>$css</style>`n</head>`n<body>`n")
    [void]$html.Append("<header class=`"jesto-header`"><div class=`"in`"><img class=`"jesto-logo`" src=`"$logo`" alt=`"Jesto Informatique`"><span class=`"jesto-brand`">Jesto Informatique</span><span class=`"jesto-doc-title`">$(Get-TexteHtml $nomTenant)</span></div></header>`n<main>`n")
    [void]$html.Append("<h1>$(Get-TexteHtml $titre)</h1>`n")
    [void]$html.Append("<p class=`"jesto-version`">$(Get-TexteHtml $nomTenant) – rapport du $dateRapport – seuil d’inactivité : $JoursInactivite jours – script version $VersionScript</p>`n")

    if ($rapportAnonymise) {
        [void]$html.Append("<div class=`"card alerte`"><strong>Activité non exploitable :</strong> le rapport d’activité Microsoft 365 masque les noms des utilisateurs. Seuls les comptes bloqués sont comptés. Pour obtenir l’analyse complète, désactivez le masquage dans le Centre d’administration Microsoft 365 (Paramètres &gt; Paramètres de l’organisation &gt; Rapports), puis relancez le script.</div>`n")
    }
    if ($boitesAnonymisees) {
        [void]$html.Append("<div class=`"card alerte`"><strong>Boîtes aux lettres non identifiées :</strong> le rapport des boîtes aux lettres masque les noms des utilisateurs. Les boîtes partagées et les salles ne sont pas reconnues : une boîte partagée sous licence (connexion bloquée par défaut) apparaît comme « Compte bloqué », et les boîtes à convertir en boîte partagée ne sont pas repérées. Désactivez le masquage dans le Centre d’administration Microsoft 365 (Paramètres &gt; Paramètres de l’organisation &gt; Rapports), puis relancez le script.</div>`n")
    }

    # Synthèse
    [void]$html.Append("<div class=`"kpis`">")
    [void]$html.Append("<div class=`"kpi`"><div class=`"val`">$(Format-Euro $coutTotal)</div><div class=`"lib`">gaspillés par mois, soit $(Format-Euro ($coutTotal * 12)) par an</div></div>")
    [void]$html.Append("<div class=`"kpi`"><div class=`"val`">$($fantomes.Count)</div><div class=`"lib`">comptes fantômes licenciés, pour $(Format-Euro $coutFantomes) par mois</div></div>")
    [void]$html.Append("<div class=`"kpi or`"><div class=`"val`">$(($nonAttribuees | Measure-Object -Property Libres -Sum).Sum + 0)</div><div class=`"lib`">licences payées non attribuées, pour $(Format-Euro $coutNonAttribuees) par mois</div></div>")
    if ($skusAssociatifs.Count -gt 0) {
        [void]$html.Append("<div class=`"kpi or`"><div class=`"val`">$gratuitesFantomes / $gratuitesAttribuees</div><div class=`"lib`">licences gratuites (subvention) attribuées à des fantômes, sur $gratuitesTotal obtenues</div></div>")
    }
    [void]$html.Append("</div>`n")
    [void]$html.Append("<p class=`"muted`">Activité mesurée par : $(Get-TexteHtml $sourceActivite). Montants calculés aux prix publics Microsoft France, HT, engagement annuel (relevé du $DateReleveTarifs), hors licences dont le prix n’est pas connu.</p>`n")
    if ($aConvertir.Count -gt 0) {
        [void]$html.Append("<div class=`"card`"><strong>$($aConvertir.Count) boîte(s) à convertir en boîte partagée</strong>, pour $(Format-Euro $coutAConvertir) par mois : boîtes de service ou jamais utilisées en direct, de moins de $LimiteBoitePartageeGo Go et sans archive. Une fois convertie, une boîte partagée garde son contenu et ses accès, sans licence. À vérifier avant : qu’aucun appareil ou logiciel ne s’authentifie avec ce compte pour envoyer des mails (scanner, application).</div>`n")
    }

    # Comptes fantômes
    [void]$html.Append("<h2>Comptes fantômes ($($fantomes.Count))</h2>`n")
    if ($fantomes.Count -eq 0) {
        [void]$html.Append("<p>Aucun compte bloqué ou inactif ne porte de licence.</p>`n")
    } else {
        [void]$html.Append("<div class=`"table-wrap`"><table><thead><tr><th>Nom</th><th>Compte</th><th>Situation</th><th>Dernière activité</th><th>Licences</th><th>Attribution</th><th>Action conseillée</th><th class=`"num`">Coût / mois</th></tr></thead><tbody>`n")
        foreach ($compte in $fantomes) {
            $listeLicences = ($compte.Licences | ForEach-Object {
                $texte = Get-TexteHtml $_.Nom
                if ($_.Gratuit) { $texte += ' <span class="muted">(gratuite)</span>' } elseif ($null -eq $_.Prix) { $texte += ' <span class="muted">(prix inconnu)</span>' }
                $texte
            }) -join '<br>'
            $derniereTexte = if ($compte.Derniere) { "$(Format-Date $compte.Derniere) <span class=`"muted`">($($compte.Jours) j)</span>" } else { '—' }
            $attribution = if ($compte.ParGroupe) { 'Par groupe <span class="muted">(retirer du groupe)</span>' } else { 'Directe' }
            $cout = (Format-Euro $compte.Cout) + $(if ($compte.PrixInconnu) { ' <span class="muted">+ ?</span>' } else { '' })
            $action = Get-TexteHtml (Get-ActionConseillee -Compte $compte)
            [void]$html.Append("<tr><td>$(Get-TexteHtml $compte.Nom)</td><td>$(Get-TexteHtml $compte.Upn)</td><td>$(Get-TexteHtml $libelles[$compte.Statut])</td><td>$derniereTexte</td><td>$listeLicences</td><td>$attribution</td><td>$action</td><td class=`"num`">$cout</td></tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
    }

    # Répartition par licence
    if ($parLicence.Count -gt 0) {
        [void]$html.Append("<h2>Répartition par licence</h2>`n<div class=`"table-wrap`"><table><thead><tr><th>Licence</th><th>Code</th><th class=`"num`">Comptes fantômes</th><th class=`"num`">Prix / mois</th><th class=`"num`">Coût / mois</th></tr></thead><tbody>`n")
        foreach ($ligne in $parLicence) {
            $prixTexte = if ($null -ne $ligne.Prix) { Format-Euro $ligne.Prix } else { 'inconnu' }
            $coutTexte = if ($null -ne $ligne.Cout) { Format-Euro $ligne.Cout } else { '—' }
            [void]$html.Append("<tr><td>$(Get-TexteHtml $ligne.Nom)</td><td class=`"muted`">$(Get-TexteHtml $ligne.Code)</td><td class=`"num`">$($ligne.Nombre)</td><td class=`"num`">$prixTexte</td><td class=`"num`">$coutTexte</td></tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
    }

    # Licences non attribuées
    [void]$html.Append("<h2>Licences payées non attribuées</h2>`n")
    if ($nonAttribuees.Count -eq 0) {
        [void]$html.Append("<p>Aucune licence payante en surplus.</p>`n")
    } else {
        [void]$html.Append("<div class=`"table-wrap`"><table><thead><tr><th>Licence</th><th class=`"num`">Achetées</th><th class=`"num`">Attribuées</th><th class=`"num`">Libres</th><th class=`"num`">Prix / mois</th><th class=`"num`">Coût / mois</th></tr></thead><tbody>`n")
        foreach ($ligne in $nonAttribuees) {
            [void]$html.Append("<tr><td>$(Get-TexteHtml $ligne.Nom)</td><td class=`"num`">$($ligne.Total)</td><td class=`"num`">$($ligne.Attribuees)</td><td class=`"num`">$($ligne.Libres)</td><td class=`"num`">$(Format-Euro $ligne.Prix)</td><td class=`"num`">$(Format-Euro $ligne.Cout)</td></tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n<p class=`"muted`">Les quantités achetées peuvent inclure des licences d’essai.</p>`n")
    }

    # Licences associatives
    if ($skusAssociatifs.Count -gt 0) {
        [void]$html.Append("<h2>Licences associatives</h2>`n<div class=`"table-wrap`"><table><thead><tr><th>Licence</th><th>Tarif</th><th class=`"num`">Obtenues</th><th class=`"num`">Attribuées</th><th class=`"num`">Dont fantômes</th><th class=`"num`">Libres</th></tr></thead><tbody>`n")
        foreach ($ligne in $syntheseAssociative) {
            $tarif = if ($ligne.Gratuit) { 'Gratuite (subvention)' } elseif ($null -ne $ligne.Prix) { Format-Euro $ligne.Prix } else { 'inconnu' }
            [void]$html.Append("<tr><td>$(Get-TexteHtml $ligne.Nom)</td><td>$tarif</td><td class=`"num`">$($ligne.Total)</td><td class=`"num`">$($ligne.Attribuees)</td><td class=`"num`">$($ligne.Fantomes)</td><td class=`"num`">$($ligne.Libres)</td></tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
        if ($null -ne $tauxUsage) {
            $classe = if ($tauxUsage -ge 85) { 'okc' } else { 'ko' }
            [void]$html.Append("<p>Comptes actifs parmi les titulaires d’une licence associative : <span class=`"$classe`">$tauxUsage %</span> ($actifsAssociatifs sur $($titulairesAssociatifs.Count)). Microsoft demande aux associations de maintenir au moins 85 % d’utilisation active des licences attribuées, sous peine de ne plus être éligibles aux prochaines subventions. Cet indicateur suit la même idée mais n’est pas le calcul officiel de Microsoft.</p>`n")
        }
    }

    # Boîtes partagées
    if ($partagees.Count -gt 0) {
        [void]$html.Append("<h2>Boîtes partagées et ressources licenciées ($($partagees.Count)) – à vérifier</h2>`n")
        [void]$html.Append("<p class=`"muted`">Une boîte partagée n’a pas besoin de licence, sauf au-delà de 50 Go ou avec une archive en ligne. Ces comptes ne sont pas comptés dans le gaspillage.</p>`n")
        [void]$html.Append("<div class=`"table-wrap`"><table><thead><tr><th>Nom</th><th>Compte</th><th>Type</th><th class=`"num`">Taille</th><th>Archive</th><th>Licences</th><th class=`"num`">Coût / mois</th></tr></thead><tbody>`n")
        foreach ($compte in $partagees) {
            $listeLicences = ($compte.Licences | ForEach-Object { Get-TexteHtml $_.Nom }) -join '<br>'
            $archive = if ($compte.BoitePartagee.Archive) { 'Oui' } else { 'Non' }
            [void]$html.Append("<tr><td>$(Get-TexteHtml $compte.Nom)</td><td>$(Get-TexteHtml $compte.Upn)</td><td>$(Get-TexteHtml $compte.BoitePartagee.Type)</td><td class=`"num`">$($compte.BoitePartagee.TailleGo.ToString('N1', $CultureFr)) Go</td><td>$archive</td><td>$listeLicences</td><td class=`"num`">$(Format-Euro $compte.Cout)</td></tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
    }

    # À surveiller
    if ($aSurveiller.Count -gt 0) {
        [void]$html.Append("<h2>À surveiller ($($aSurveiller.Count))</h2>`n<p class=`"muted`">Ces comptes ne sont pas comptés dans le gaspillage.</p>`n")
        [void]$html.Append("<div class=`"table-wrap`"><table><thead><tr><th>Nom</th><th>Compte</th><th>Situation</th><th>Créé le</th><th>Licences</th><th class=`"num`">Coût / mois</th></tr></thead><tbody>`n")
        foreach ($compte in $aSurveiller) {
            $listeLicences = ($compte.Licences | ForEach-Object { Get-TexteHtml $_.Nom }) -join '<br>'
            [void]$html.Append("<tr><td>$(Get-TexteHtml $compte.Nom)</td><td>$(Get-TexteHtml $compte.Upn)</td><td>$(Get-TexteHtml $libelles[$compte.Statut])</td><td>$(Format-Date $compte.Creation)</td><td>$listeLicences</td><td class=`"num`">$(Format-Euro $compte.Cout)</td></tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
    }

    # Notes
    [void]$html.Append("<h2>À savoir</h2>`n<ul>`n")
    [void]$html.Append("<li>Avant de retirer la licence d’un ancien salarié, convertissez sa boîte aux lettres en boîte partagée si son contenu doit être conservé : sans licence, la boîte est supprimée au bout de 30 jours.</li>`n")
    [void]$html.Append("<li>Une licence attribuée par un groupe se retire en sortant le compte du groupe, pas sur le compte lui-même.</li>`n")
    [void]$html.Append("<li>Les prix utilisés sont les tarifs publics Microsoft France (HT, engagement annuel, relevé du $DateReleveTarifs). Vos prix réels peuvent différer (revendeur, remise, engagement mensuel).</li>`n")
    if ($licencesSansPrix.Count -gt 0) {
        $codes = ($licencesSansPrix | ForEach-Object { Get-TexteHtml $_.Code }) -join ', '
        [void]$html.Append("<li>Licences portées par des fantômes sans prix connu, non comptées dans les montants : $codes.</li>`n")
    }
    if ($Association) {
        [void]$html.Append("<li>Tarifs associatifs appliqués à Business Basic (subvention gratuite jusqu’à 300 utilisateurs), Business Standard et Business Premium, à la demande (case « association » cochée) : Microsoft ne permet pas de lire le tarif d’un abonnement dans le tenant.</li>`n")
    }
    if ($seulementGratuites.Count -gt 0) {
        [void]$html.Append("<li>$($seulementGratuites.Count) compte(s) ne portant que des licences gratuites (comptes de ressources Teams, Power Automate Free…) ne sont pas listés : ils ne coûtent rien.</li>`n")
    }
    if ($noteBoites) { [void]$html.Append("<li>$(Get-TexteHtml $noteBoites)</li>`n") }
    [void]$html.Append("<li>Script en lecture seule : rien n’a été modifié dans le tenant.</li>`n</ul>`n")

    [void]$html.Append("</main>`n<footer class=`"jesto-footer`"><div class=`"in`"><img src=`"$logo`" alt=`"`"><span class=`"brand`">Jesto Informatique</span><span class=`"right`">www.jesto.fr – version $VersionScript</span></div></footer>`n</body>`n</html>`n")

    if (-not (Test-Path -LiteralPath $DossierRapport)) { New-Item -Path $DossierRapport -ItemType Directory -Force | Out-Null }
    $nomFichierTenant = ($nomTenant -replace '[^\w\-]', '_')
    $cheminRapport = Join-Path -Path $DossierRapport -ChildPath ('Licences-fantomes_{0}_{1}.html' -f $nomFichierTenant, (Get-Date).ToString('yyyyMMdd-HHmm'))
    Set-Content -LiteralPath $cheminRapport -Value $html.ToString() -Encoding utf8

    # Lignes de l'export CSV (même contenu que les tableaux du rapport)
    $lignesCsv = [System.Collections.Generic.List[object]]::new()
    $categories = @(
        @{ Titre = 'Compte fantôme'; Comptes = $fantomes },
        @{ Titre = 'Boîte partagée ou ressource (à vérifier)'; Comptes = $partagees },
        @{ Titre = 'À surveiller'; Comptes = $aSurveiller }
    )
    foreach ($categorie in $categories) {
        foreach ($compte in $categorie.Comptes) {
            $lignesCsv.Add([pscustomobject][ordered]@{
                'Catégorie'           = $categorie.Titre
                'Nom'                 = $compte.Nom
                'Compte'              = $compte.Upn
                'Situation'           = $libelles[$compte.Statut]
                'Dernière activité'   = $(if ($compte.Derniere) { Format-Date $compte.Derniere } else { '' })
                'Jours sans activité' = $compte.Jours
                'Licences'            = (($compte.Licences | ForEach-Object { $_.Nom }) -join ', ')
                'Attribution'         = $(if ($compte.ParGroupe) { 'Par groupe' } else { 'Directe' })
                'Action conseillée'   = $(if ($categorie.Titre -eq 'Compte fantôme') { Get-ActionConseillee -Compte $compte } else { '' })
                'Coût mensuel HT (€)' = $compte.Cout.ToString('N2', $CultureFr)
                'Prix inconnu'        = $(if ($compte.PrixInconnu) { 'Oui' } else { '' })
            })
        }
    }
    foreach ($ligne in $nonAttribuees) {
        $lignesCsv.Add([pscustomobject][ordered]@{
            'Catégorie'           = 'Licence non attribuée'
            'Nom'                 = $ligne.Nom
            'Compte'              = ''
            'Situation'           = "$($ligne.Libres) libre(s) sur $($ligne.Total) achetée(s)"
            'Dernière activité'   = ''
            'Jours sans activité' = ''
            'Licences'            = $ligne.Code
            'Attribution'         = ''
            'Action conseillée'   = 'Réduire le nombre de licences (au renouvellement si engagement annuel)'
            'Coût mensuel HT (€)' = ([double]$ligne.Cout).ToString('N2', $CultureFr)
            'Prix inconnu'        = ''
        })
    }

    return [pscustomobject]@{
        LignesCsv           = $lignesCsv.ToArray()
        Tenant              = $nomTenant
        Chemin              = $cheminRapport
        Mode                = $modeActivite
        Anonymise           = $rapportAnonymise
        BoitesAnonymisees   = $boitesAnonymisees
        NbAConvertir        = $aConvertir.Count
        CoutAConvertir      = $coutAConvertir
        NbFantomes          = $fantomes.Count
        CoutFantomes        = $coutFantomes
        NbLibres            = [int](($nonAttribuees | Measure-Object -Property Libres -Sum).Sum + 0)
        CoutLibres          = $coutNonAttribuees
        Total               = $coutTotal
        Associatif          = ($skusAssociatifs.Count -gt 0)
        GratuitesTotal      = $gratuitesTotal
        GratuitesAttribuees = $gratuitesAttribuees
        GratuitesFantomes   = $gratuitesFantomes
        NbGratuitsEcartes   = $seulementGratuites.Count
    }
}

# ---------------------------------------------------------------------------------------------
# Module Microsoft Graph (installé si absent, avant l'ouverture de la fenêtre)
# ---------------------------------------------------------------------------------------------
try {
    Confirm-Module -Name 'Microsoft.Graph.Authentication'
} catch {
    Write-Host "Impossible d'installer le module Microsoft.Graph.Authentication : $($_.Exception.Message)" -ForegroundColor Red
    Read-Host 'Appuyez sur Entrée pour fermer'
    exit 1
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
try { [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false) } catch { }

# ============================================================================
#  IDENTITE DE L'OUTIL (seule partie de l'en-tête à adapter)
# ============================================================================
$script:App = @{
    Name     = "JESTO"
    Subtitle = "Licences fantômes · Microsoft 365"
    Title    = "Licences payées pour des fantômes"
    Version  = "V1.10"
}

# ============================================================================
#  THEME (verbatim — ne pas modifier)
# ============================================================================
$C = @{
    Sidebar       = [System.Drawing.Color]::FromArgb(20, 29, 42)
    SidebarHover  = [System.Drawing.Color]::FromArgb(31, 44, 62)
    SidebarActive = [System.Drawing.Color]::FromArgb(38, 54, 76)
    SidebarLine   = [System.Drawing.Color]::FromArgb(38, 52, 70)
    NavText       = [System.Drawing.Color]::FromArgb(205, 216, 230)
    NavTextDim    = [System.Drawing.Color]::FromArgb(120, 136, 158)
    NavTextLock   = [System.Drawing.Color]::FromArgb(78, 91, 108)
    Accent        = [System.Drawing.Color]::FromArgb(56, 130, 246)
    AccentHover   = [System.Drawing.Color]::FromArgb(37, 110, 226)
    AccentSoft    = [System.Drawing.Color]::FromArgb(232, 240, 254)
    Canvas        = [System.Drawing.Color]::FromArgb(240, 243, 247)
    Card          = [System.Drawing.Color]::White
    CardBorder    = [System.Drawing.Color]::FromArgb(228, 233, 240)
    TextDark      = [System.Drawing.Color]::FromArgb(28, 39, 53)
    TextMuted     = [System.Drawing.Color]::FromArgb(112, 124, 142)
    InputBg       = [System.Drawing.Color]::FromArgb(247, 249, 252)
    InputBorder   = [System.Drawing.Color]::FromArgb(214, 222, 232)
    GhostHover    = [System.Drawing.Color]::FromArgb(243, 246, 250)
    Disabled      = [System.Drawing.Color]::FromArgb(228, 232, 238)
    DisabledBg    = [System.Drawing.Color]::FromArgb(241, 243, 247)
    DisabledBord  = [System.Drawing.Color]::FromArgb(226, 230, 236)
    DisabledText  = [System.Drawing.Color]::FromArgb(163, 172, 186)
    Success       = [System.Drawing.Color]::FromArgb(22, 163, 74)
    Warn          = [System.Drawing.Color]::FromArgb(217, 119, 6)
    Error         = [System.Drawing.Color]::FromArgb(220, 38, 38)
    LogBg         = [System.Drawing.Color]::FromArgb(16, 24, 36)
    LogText       = [System.Drawing.Color]::FromArgb(198, 209, 224)
    LogTime       = [System.Drawing.Color]::FromArgb(100, 116, 138)
    LogInfo       = [System.Drawing.Color]::FromArgb(96, 165, 250)
    Close         = [System.Drawing.Color]::FromArgb(232, 80, 80)
}

$F = @{
    Base      = [System.Drawing.Font]::new("Segoe UI", 9)
    Label     = [System.Drawing.Font]::new("Segoe UI", 8.5)
    Input     = [System.Drawing.Font]::new("Segoe UI", 9.5)
    CardTitle = [System.Drawing.Font]::new("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
    CardSub   = [System.Drawing.Font]::new("Segoe UI", 8.25)
    PageTitle = [System.Drawing.Font]::new("Segoe UI", 14, [System.Drawing.FontStyle]::Bold)
    Logo      = [System.Drawing.Font]::new("Segoe UI", 18, [System.Drawing.FontStyle]::Bold)
    Nav       = [System.Drawing.Font]::new("Segoe UI", 10)
    NavSub    = [System.Drawing.Font]::new("Segoe UI", 7.5)
    Section   = [System.Drawing.Font]::new("Segoe UI", 7.5, [System.Drawing.FontStyle]::Bold)
    Pill      = [System.Drawing.Font]::new("Segoe UI", 9.5, [System.Drawing.FontStyle]::Bold)
    PillSmall = [System.Drawing.Font]::new("Segoe UI", 9)
    Mono      = [System.Drawing.Font]::new("Consolas", 9)
}

$script:Colors        = $C
$script:Fonts         = $F
$script:IsConnected   = $false
$script:Unlocked      = $false
$script:CurrentPage   = 1
$script:Dragging      = $false
$script:DragOrigin    = $null
$script:DragFormPos   = $null

# ============================================================================
#  LOGO JESTO (PNG 160x160 en base64 : le script reste autonome)
#  Source : assets/jesto-logo-icon-base64.txt de la skill.
# ============================================================================
$script:LogoB64 = 'iVBORw0KGgoAAAANSUhEUgAAAKAAAACgCAIAAAAErfB6AAA5z0lEQVR4nO19d5xdVbX/d629z7ll+kwqqSSE0AOhitTQFKQYuiLoA0VUVAREEUUR5SE/9IkdFJ9PBaX5FKWDIF0FAoGQQgpppE2fue3svdbvj3PvZJJMkjszN5DkZX0uw53Jvefsc75n773Kd61Fqor/Y6KqRLThr33eit6f3BaF/g8C/H9K+L0ewA7ZsrID4O1ctnOAFdCet6prf27mS9jsh7YVse/1ALasqBeFQqHUGy8igEAgAESkpV9ifYqg8TvFNq5hYYeSFYsCIqKiCgUpg4iZiip0z/3peQK2JdmOZ7DmvX/x1dfXdHRksjmm4mZEIIJWpZKpVKq2qrqmprquKlVTVVWdTNC6+5UC3jsAREy0rdpL2+cMjk3bNd2Zwz583py3V7BhUQUIqgCIEBiyxoRBGBhTlU7U19U21FePGjF83OhRE8eO3nXcmJ1HjRo+pMH0OqR4UYCYeZtCevucwQohGEsIEul0TW2YSqpI78VWVAE40Ui1s6uwrH2FX+jFz4J3RJROhEPr68aNGrHP5AlT995r6l677zp+VNIG8Ze9cwplNsSkEFIubedbo2yfAENjJQqqquKcK0DXR6CoUDECNqE1ICIigARQj1WduWWvzXnqpTcI9zfWpCeMHXnQlD2mve+Ag/ebMqqpMT6C8xErwKREVFwgdGtbyrfPJVrEM5v2TPb9Z100f/nKIJlQKfOr8VJOJWEoxLtCPlvI56yh0cOHHLLfnicec/Rxhx40vK4OgBfnRQO2xITio7UVyfYNcOb9Z31y/rJVQTIs+yqVVLWobomACQYgJiICqUaFXD7bzdBxY4Yf+/6Dzz7x+CMO2C/+tPeembeyCbz9A3zR/GWr+wMwgB6TWQkKJYAIJKQCZSLDTEr5fJTLdlaHfMg+e370tA9NP+Go2qo0AB85NkxMUELx++8l5NsrwI7Ztmeyh5510YL+zeByhcDMRtTnurslKuw+aczHp3/ovJM/OLypEVDnPTEbovca3+3dVbnlRCFeIq+Sqq6qbmics2zNFTf+5NCzP/Gft/+2pTNjjSVyTiKh93j+7AB4UEKAiHhxqTCsaxz2Tmvua9/76RHnXHDbPf8rYi2HPopEylXwtoTsAHiAEk/M0upLXsn5gglN9ZCmee90XvyNm4+74DOPv/DvIAiZ2Tn/Xm2FOwAeoNAGvxJIFc5JMpGobWh85rXZp3z6sk9fd+M7zS3WGu+c915VVTV+Ot4dwHcAXClRAARikKj33qWraoNU7a13/vmocz95z0OP2SAwxjjvPYmQx4aely0jOwCuvJAqAC/qhWsbh73d3PWRy6+96Jrr17R3BNYiElWv71a4eQfAlZd4bhIEUO8KidCm6ob86p4HjjvvU0++9IoNAnWA7AD43ZItcKepSAkhAUFU4aLGpiFvLF1zyie/cPNvfm+DkEDOu9L5tyB/ZAfAvUSpcjsj9X4JU8H7VCqlQc2Xv/vjC7/yrY58wRrrnINCtqTCtQPg4loav92imo+ICHP1kBG//tPDp170ufnLV1prnRMF6RZzd+0AGLHJw0TWkjW8RQMGRp33hZqhw/7x2rwPfPyzL8ycZQOjLs/wW2ga7wAYCibiQi7f1tzc0dqa6c5455mNMYaZKwy1EkPE5Wpraxetbj/5k5c/8PQL1iYip7plVo8dAMOwyXZnT//AUT+/9rILP3zCoXtNakwF2Y629paW7u5uUTGGDIOggEDjiOIAwRAiD1awd64qle7y9NFLv3Lng48F1jrntOgHqeRk3k4ZHf0RJnGF7NTdJlx87hkXAwXospXNM2fPffHlV56Z8eobcxY3N3dxYNLphLWBeFFVhsqAds0SL5eUSMQFIUVIXfzlbxXyhQtOO9G5yDKDWCu3SewAGAIiokI+57wXF4VhsPPwITsPH3LKkYcKMHvBosee+/df//7cv157o62lPZGuTiQTojIwQzbWppRiw0jhBUFS2V589fVdhfxnz/qwLxRMWEl+7g6AoUXmu7HGOFUlFlFRAdSS2WPC+D0mjP/8eae/Mmfe3Q889qeHn5izeLlJpNPpNFT7GylSAilIY4yJYOAFzLau6bJv3WTZXHzGKQXnQluxrXMHwGAVUo39iwQFwEwMA4iqiIeqEvN+k3fdb/Kul134sXsfevw3f/zTv2bPozCVTldDvIoIUSmyv6mZXXRYF60igoLhVQjGBDVNl3/rppp06iMnHhdFkbWWQIOnC+xQsrDubspUTGwBgZmMMcZay8wi4pwfWlvz6bNOe/wPt93+3av33nlkR8uaKPLGBgSQUsyP2QTCxUegBC/F6hqBvTcMpKsv/up1f37qmSAInHOAlGKMA1e6dgBclhDAzMYaVY1clLTm/FM/9I87f/WDqy8dUhu2tbcyG2JWxCSd/uIhSgLv2AZRovqiy6999pXXgyDwPuIixgOfxjsARnFxLe8eElFgDas6H6UTwRc/ds4/7rjtwtNOyHa35vMZYwJSMwB/pwKe4b2kTSrrzHlfumb2kuXGJrz4QerTOwBGTwR+s1K61QxmY4yqOlcYP2LYL6//2t0//O7EYbXtbathCf30jihYwVDDUCe5MJ1ctqbtwsu+2tLZRcTiB8X42QFwaQb3b1llUmKQtaGIdy469ajDH/n9Lz920rTO1tWqYoiLClUZK0P8IYYCqkSRuOra+ufemPe5a78LNirei4gqZCBB5B0AFxPS+r3NxXkPiCezjZwb1dTwPzdd98Orv8RRIZcvWBNovLmWMYTStl10hEQuqmsacuffHrnp1t+YIBAfQUWp7KWml+wAGESDCsjGmYyBNd5HPoo+f96Z9/30e6MbUu3d7RSEJGXf4d7BShJxrqppxLd+fOuDz/0zCBJevKcyH5d1ZAfAxWykASuqxRJMABtm5nyhcOzBUx/8759M3XVMV0uLNYnyB9LzlCkYCqNWbPqy625c2txm2MKDdyzRA5RBUypIiWCITBCEeRdNGjPqgdt+dML79mtrW2msIQDKpTNt5Ai9FuqiI8T7VCo9d/GKL99wMzGTUtHB2R/ZAfBav8bgjgIAYDAhtIH3blh93V0/vem0Yw7rWNNiTbwNbGoGKpEWTSJlqBIJi3euvn7IHx549I6/PWysicT1N1NiB8BllN3p/yGNsd5LrQ3+8F83fOTk41pbWk0Yu7nM5r/dS4QQqSTStV+/6advr1wdUOClf8r0DoBLM7hyGBcns2EPDdndesPXTp52VMfq1iAA4Pt1KAW8+kQivXBV2zd/9FNi1rIznWPZAXBpBleST0EACMrMopxmuuPma6cdum97a3tg+hfdYcCAELma+po77n/soef/VYxJb6SyZp9H2A6lJ15O0DjdNw7S9f0iVaKeCEAlhwEYNl5RnQx/94PvTJ20c1dn1rJRhYK57KnoWRiqSHz7hz/vLkQ9pNxylp3tE2Dd4G1sZPb5okG68zcqJY3JcORlRF3db394w8jGZK5QCCgwIq4/FrIXraqqfuGVWXf85UE2RrwjKmvU2yfAvRDuU0UmKPe8dL1vbAGxhp2Ldh836tYbroHLRxAiV/6+T0oAOZWgqua/bv9dS3e3YYKWtZ1vnwCXlui1WXxxIbO4kg5RTHuKqRyyhZPA4hPC2MBF+Q+87+BvX/bp7vZVZAPuB3WPFBD1qVTVrIVLfn3f34iM9/+HAF4nLK6x115FVOLN1wuc1yjyhUJUKPhCwRUKkfNOxKsWS6z0TiEpPReVm9XxnmmCyEWXX3D2uSdMa29rRxD2Hvzmrk8JquITqerb7vzTms4uZitlWHjbC2VHVQkCsEDECyEwJkimbZRJRp2NqWTSFmrTiQQzKZTIQ7pzha4Cuj1lIquFbmUGyDlPpERG48pXWiF+I8XxIlJWFbnh61f+841ZS1pyiTD0iKCGVYlko/kNJeqOV59Mp+cuWHz3Xx+55NzpzjsydtPj27YBVggAUgZU1ZMDrDHWGkRdrYsWvDnj6OGZxNBwSHWQUE1YtRTFFB1Vk/Ocg+3KS3NEs5dSQ34VNJ9IJAB4KZAyyFZ2ayYiS0FUiMY1Ndxw9eUfvfRqJAPyTErlRxFUJEglbr/3/gtOPzkVmM0aeNt4lR3VYlq9JzaBAQq55rdee3bBP59aNfe1TOfKmmRo1cOrJ0VxRYunpFBcTZbJIHTWZmDqho2buO9huxw0rXHEZADiIyIm7p/vaZODjSeieO/Yhhdcde3v//pIXe3wSMST53IL8igZzrR33HXL9dOnHeGct3ZTI9yGAVZV0mKaAYNznctff+aB2f94qH3ZPKsuEQbGUASBglF8zOPkMkIcWCUFCxhwBA9in0fknKlrGLfv0VOOO33EzvsARrxnrgwTXVUJKkTqvSGev3L10Wdf0JohDQKo5/KVamO621tPnXboPbfcCO+IzSZGty0CrEX2uHonsMZCsjOeuv+Vh36bWbYwHZhEwEJQgcSPQGzuqon9HRLbHFqyIrUnCFssXSi+kM0VfGrIpPcd/76TLqgZNqHgfUCiZAlK4MF4RDSexUriIhMEN/3691++8da6phrvRWEIZS7UCtUE9Mk//nKv8aNElJnXqwrTI9sewAqFKik8vOFg9ZLX/37nj1bOfL4qEBuGKgpRDLQ6lQJEZIgiRUcul24cfchpF+191JkKFilwrCaRGTxf2YuQakc+Ovyci+cuXRYmkypULsCq1gZta1Z/9/KLv/qpC5wrGBvSRgDexswkBVQI6jw5w8Hr/7jr3hsubp/5dH0VW5tU76F+wOiiOKfVCxjSWBVS15pnfnXdw7d+Nd/dbDj0njwxVSJjm4m8SH06edknzijkCmDLcGV+V4m9eptK/u3vT+W8N8aoeEXfOvg2BjBUoAVVa1Sfuuv7T/zyO2HUmahKqgdpvrjPDu4EIAGEhDSigClVlZ7/1P333Xhp+4rZ1gTeF8v+D/5SjDEi0ZknHrff5J3z3d3g8rFQFQ1TqZlzFr4yZx6RURXayJC2LYBVRYmIkH309ute/fMv6lOBJaveCZHEDkhw6UFem4a5bmUGKrGw4l8AcK+ljaGWAGX1zFAP72prUl1vv3L3TV9YvWRGaIxGvtxQzsaFiJjZi9YkkheddYrPdhMFZX435l8aE3Rk8o899QKAUrXzPga1TQAc301VcaIK+Idvv/HNp+5tqk6LOFVPIKgojLAH5al4qUSx84IMOAkOlBkAqahXJUvMZIw3rOxBHtBYGSsWwFFiVZASeeddKpXW5mX/+/2r1ix+nYNEHK+DCiAYxHptOVDVMz543MRRIwr5AhEhXv836cRUkIJV1IbJp154yYlYZgH3uUZvGwATFCBRWMtP3HHL3Kf+0FBVVVCm0nNLAMEbFYUVMoAhEBkCUVTId3V1dmazWWdytiaXrCska7s17MxLd1eXy3SLeBgD5l70Vax1VSoRIN6lEiltXXb/z77a1bKE2Yp4X0wtGri+Raxe3LD62pOPPyrX3c5M6y4nG78jUBUfJpOz5s1fsPwdMia2wTb85DbgyYrtWPFiTPDK479/86H/rqtNSySmmKJbWm8JKgGBCd4SOfFdmRwlqhsm7LnLLnsOG79r45DRQVU9WQu4KNvd1bKmZdnCZW/NWbPg9a7WZSmrQSLtFbRW2VlnJnkfJVOJ7NIFD//i+tOu+J7YalYFDXaGxCc4/aRjf3nnvep9j8G+6W8xAKgN7OqWln/PnLXr6FEqHn35ZLYBgAkQ8caY5fNeePYPP6pJWXVGSBhghUKF4jWLlYRJlVxL3oU1O+1x+DGTD/3A8Al7sElteNhh4zFhKg5AobX57QUvPTP76Qda3n6zKuTAGBFZz0YGAPLeu3R1sGLm08/fe/th53zRSwSyqjSIphzExqi6A/bYbcqeu7/w+pxUVbWI0KYXaeVYE1QYB3rxldc+8sHjNrZRbAMAqwoBLt/y5O9/nIw6kUywd3FurUIBiV0PCmEOfOQ7KDHx8A+/76TzG0dMQrxVSgQ1WGsqatwOLY4lNDRN2v/4SXsf9eGZT/7lXw/emW9+uzqVdPC8dn2IGatslLz46ppwxsO/G7f3vmP2PNpLgTjAwMt+E4G896HlDx516DP/nsnVXPLPbPyGUE/+qdow8fIbc52qMabPyMg2sAd774nNS4/+cc38GclkSHGzKgWXgmUEEjAbzue6XO3ID3762ydd+I3GEZPERyKOFMwBG2Y2HJPT2Ri2xli2AdiqihcJwvr9jz//3K/+pGnfY9syGQvjyWhJYYt3YyElJRAHVHjqrltdvo1ApIONKMfu7mMOO7g2nXbel7UFA7G+GIR20dIV76xZQ8R9si23doBVxBjbsWb+aw/fWZMkL73dVKqkQiRQazSbjarH7DP9qpsnHXiij9iJYzZEZtP9B2P/pGFW1ci52mETzvzCjXuecG5bNmeBHvpc0eNZHJJLh0Hr/Jkznvobc6AigyT8xPNur10mTt55dLaQBdOmMxh6TqbQIDBr2trmLVoMQPuqJ7GVA6yiSkQvP3pP1LrKGqPr829IiYxBJluoGrf3qVf8uHHkHpErUAAmU2b5uPhmMmlgWCRSstPO+8a+H7qgI1MgNjGwxZcW+ekqUhXi1cfuyXWuJLYyuMqiROS9Twf2oCl7+nyOqB8ZSESUj/yseYvWXsm6slUDrKLGmM7VC+c993BVIgUvrBBauwXFVRByLkLTuJM+e12yfrh3BWviMgyEXvTKTQgVibOsxExWwd7r4WddscvR0zuyWTZm7QfjUYFEKQjD/DuzZ7/wGFG59KiNXmbxP+w/ZU9TNMI3OeCeFQwgkCq/tWjpxj68dQJczJMUKIDZ/3wo37qaA/YghbIWG10oiJQg1E2pEz5xef3wXZ2L2ASAIfSrneTa5BUiMmyYSUSP+egXGibsm81FYmzcEK346dhcFh9aM/e5xyTqApOq03jI/RcC4pzxKbvtUl1VJT7aNCprcxABAdjS24uXYSNP89YJcKzpKhGLz731yvMpIx5+Q2NErMl25/c94szxex/josiyGbQPUePCWSoIEkOOOedSb9MkTtfP2leBJoJw1eJZy996g8mISBwMHNhZ44aX48aOGjlsiHOu/OCzqhpjVqxek3OOuY/Y4NYJcBzUESZatfjNtrfnJgOCrt+hhkBR5BMjxxx88kdViA2BwXGPskGdmgEhq84VRk4+dNKhH+zO5onsendOAQY437ZgxrM9Yx7Mqb1KQzo9bqcRUcFR+biomiBY3dbW2tm1oTqpqlsnwIg7zAFY+uZLkmtXY6HMyr1BZqZC3u1++IdT9WNUoyLClWCwE5jBzApg3xPOoOpGFV33plPM70uY8J25/xbXSRzzwgZ6RiIvQsDOo0dJ5MqPLKkqGW7r6mrr7ERfI9gaAdais58Bt2Lua8zwiEtQxa3a4weVnThTN3TPA49XAEQVqvXcQ0Q1TIEX1zRqj7F7HFzIZWndRZqEVDWwtn3l0vbm5UymVEV0gCDHj+74MSPRv0OQAReca21r7/Oft0aAASg8E+ezbS3vvB0YU8JcS0aSEplcPho+ae+6kWO9CJOpSIy2dxqEglQFMJOmHumYdB0FSolUQWw0n+lcvXQBUAp6DQjgnmLCo0cMBfXDsFYQEwpR1NbR2ee5t0aAe7JuMu1rsl1ttgQwihMkbtIrTnnMblNBAdRVlt9aGgbFjeFH7LJ3UDtUvOt932O0lQku2/LOYqDfuffrnSs+dlNjQxgE2h/DmogLke/qzgA9D9la2RoBRmmcHc2rfLZrvZbqxVshQonUTjvvBoBJN3CADH4AqqpERhXVQ0bXDBsXuXVrkpHGw7Qs3WtWoLhLDHwMcc2e+rqaRGBV+uH+jOuadmdyff7r1gowFEC2s1WifI9qGrsLSQlEqhKma2oamlD0UVDFJ3E8q1Qcm0Rt00gv6yjJHNMjASZ0tbUAlcmBqE6nQ2NVZdMe1nXGCQJRvlDo81+3UoDj6ejyuXii9PyJFfGz7b1PptLJdC2gFM/hyqZwF/eJ4qlrG5rWW/2ESEmhMMoul415IKQY2C1Vlfhc1cnQWqP9UNaouHH1FZkulvLaCoVUAGQzWfSdgkceREHCBEmstT4rvg3HicMEIEwm+9wWi9F5FcDHzK9BtjSz1sT5U4M5SG/ZOgEuPr/G8IYkc+qZz2uN+J5aVRUfSLGikZS8pxsOdN3xDXYMWgqA9udIm1q6tk6AY+IjksmkbjDCOLrPBBdlC/lYs9CSB6qiUnT7K4BMdwf3dcuLNhszsGGkqx9CpfMNfKAbcbJs/KZoaSPo84V1bXpd798GLwzAJqtAxeq8ReJdcUEkw5Tv7s52tZeiQVvEUAJi81e6Wtas12GntPVBFEGqCjCqsaI1EIzjaQug/864IjXFmL6h3PCvxd4uohCIhxf4+Gf8pvheS+9V4peKonK2SnybquqbTJBQVcSkmdjdG9ceZI4yne2rlgNQFVRYxyoOAqrE7PNdnauXWbtOJCNWbOLYbd2Q4b2+M+CTAUAhFzkvSuVfTzHqXVPVB+8M6wOsCo1rGxAzMbEhw2Tin/GbDd4zEzMb6iuUMXAhAlDbMITT1XGiPmtPViBIlZkoyi5bMAuAKmNAlVg3Jwp4hmlZvah71dLA2PUukKGk4pVqmoYDvZexgZ4NyOQLLm4AUa4QVK3hdCpZ/HVdWYd0pwqn0p7JKrCplMRenwdUQF41HdqqRAhQPyIhGz8wSAFK1w9LNY0ovL0yDBKx2alU3IS9IjRYPOufh558PptqFRpIpc7NDAJe1DIWz/qn6+7kqtD35sQoxUnGGlY17jQBsaanWr792luI4lo/6M5kCpGnICz/QVGRwJrammqgj5Ovy6okEfAnL//6jDnzk1WpPjk+paNSPKEIIGM62lrOO+2DN375Mu/dxjaD/ogSIKImqB0yasKi+S8nQor1S435jSBRSiQSrQvnrFo4a/ikg72I2RJKFgfiM2/9+5nABBuQNpRJIy9hzfAho3auwNlUAbS2d+QLUSqRhJTFEiFAVRJB0FBbW/rDOrIWYAVUNDSms1BYtKotVRMVqyL2NjLX+ovW3k02nO3omvP2MpT2zkELS7yzgsZO2nvBP/5C8B7EqqwMgKGqHszIt772j4eOm3QwwanaOJQbhyIGc3oFABEVy/btN15cPe/16iSkV2w13iMJVIhk6OjxVQ3DRDxBATOwbVhL3tmVrc0+ipjIl6dWEMQrahJhQ20NNjuD4yD2yGFDyJowDKWHaL9JYWKfrFrd3FpQDQ1XQt3RHhbLmN2mJGsaNL8aJqFFh2RxJ/SQVCq96PnH1hxz0pDx+3tfYA6LVz2IUxc55wpShuT+9cAfjeZYA8Hau0GAgIU5Ej96twNBSZWI+pEeuL70mPFL31lR+qWsqyAi56WxrqGuurrPD/QaU6kx4k5Dh6h3qrHKtXkRFWPMyjWtLe0da42WwQkBRBDVuuETh+2yVy7yxLEr38dXLwQoDDHlVz17z69UvcKoehS9HgNWdoiUoHCibHjms39d/vrzVckAsr7Pj6Eq3qbrJu77PgBMRRn4JRMDeHvZSqV+eLKIyDvXWF9bk06r9qGdFYddbHupADB6xDASv/ah2qyomsCubm1fsmIlNm5x91cIUPWgYJdDjslQCJJSbfYi64wV5J2tSS9+7fmXHvofa6ysrQ02mDGoF7XGtL7zxnN3/azKCnnRtRHbnvFRLp8ftvuBTaN3VfGDmb6xGGaBLli8jELbLzeWeDdyxFATZ1huIFwabakGHDB+9GgbhLJp932vYo8CJWO6c/l5CxejuHdicLeYYj8/E6nqxP2OqN9pXFRwhtCTzcelOh1wXJug5+/9+YIZj9kgIT5S7VdF5R7bRuJ9ULw3xuS61jxw63/ajncCa1SBtUWsim4XAhU42Pvwk0GhaGnMAxVVBVNLZ9fby1cGNkD5NYOJ1fudx4wGIH19a+1zR6U2ImN3GpFKJmWTIcliFddSzz8GecGrs+aiZzEYvFVKRGREJJEasu/Rp+fyymSK/qyS58oTQb2BpCn7yC++u2TW08YmnKCo/qsHZHMrivZUnRWod45tUMis+uvPvt624OVkIkG+hGzxU/DERDbKFoZOmjJxyvtVxTANEuC4v9n8RUuWN7clgqB8fBUA06RxY+IhbviBdRaWeAUfvdOI4Q11ruA2YdL1puYSSEVMELzyxmwP9GKKV0CYWER2P/zDjaMn5fMFXtcNH5d7FCBkSuXXPPjDr8x+/t7AkCF13qsCKoDfNMIETyrqRb231nasnnffzVeumflEbdp6ld6NFKDkYQjKhBwFB5zwUbYpkQokkcbdr16bPTfbnWE2QuU+Lio+FZpddx6H0i6+nqz9k8ZVk8U31lRPGDXcRYUyVQYFQSRMhLPeWrhkVTMT9zSyroAQqWqYqj/wtI9nhIm5lEMCFB8v8WScGAQcStcjv/jPx3//n/lsizVWiJ2HKtFG66yrqnovTpSNMQazXnjwjhu+2DHvn9WptPO03kIkxAQNSLsy3eOmHrnL1GO8OB707qtFiwHPvvwGiEtmwuZvIBG5yA1vqJ0weicA1FfHtXVnMIrkzd0nTRDnNhEt7uH5U6kutQ3DlS1tL782E4r+dtXduCggTOokmnTwB8cddHxbJl9aIRSAECuY1TOEVMBUm5Q3H7rzj9d/Ztaz98K1W2uZDZRVeouPf6iCyBgTWMMrFrxy/4+//PgvrrYdS4OqtJP1adgACMKEgofWj33/WZ9WWAEXW78P6irVGNOZzf5r5pthMomiSb15IaJCFI0fM2rEkEbdiBPN9v40RGJW0X57TSYIVElZKa5EsQ7YvUz+4v+NshN67Jnnph97FIgIBgN23K1zCQAZVlEE08695M6Fb+RblydCFnGqJg6UlYYCVlVE9WlTeGfWE7d+a8Yjd00++JjxU97fMHIcc3VfI/Gdbe8snzNj3gtPLHv9ecq11adCBXnv0eMYBYSgIKMwKkJhe5Q9/oKLGkbu5l1kiiX6B3iVsSNJxBtjX541Z8HSpclkrWhUvhHsC9E+u+7KgPfOWLNh9KiXJ0uViBgMYMoeu9VVp513VF6XEIV6lUQq9eQLL7V1dddVV3kV098mjRu5ilid9qJVTRM/8PEv3/9fVydcN3HCk1p1PSmEPbqQF7VBWEvIvD3zhfmv//v+/6nbaXTjTpMah49O1jYaa1V9PtPV0fxO87IFLUsX5ltWGSlUJUNNp5woY22zsl6rlBKgNmjv7N73A2fvcfh074WNHTQPKw4EC4AH//50Lh8l0lYlKv/7TLr/PnuhFBPe8MFYdwYjjsvopHFjJ43Z6dUFSxKJ6s1uBoQ40KNhIvHWkhVPvvDSacceIRKxSVTEb6kEUmaC82703kcfef4X//6r62uT3sYFCfsanaqSUBimbAriu7rmv9Y2d8ZbQiAmUpB69SC1zKFJVKesIvAiVKyy36evQA2HLV0dYw865shzrhJhZiEyvU4/oBgDoCpsbFchevSZfwaptIOUE62J7TLnooaa1P57TQbAxH3qeuv/iUDifTqwB+yze5TPl8p6bHZLYIAYGpG96+EnFOCKJsXEFRIskXPRHkeeddA5n2/OiZLyxu+FsCoids4oTDKRqqqqqU7XVCVqU2FNKlGXrq5PVVclUtaQ8Xnjc6Su6D/b8FBkYBLN2cxO+0w76aLvig0oLjWuMliOg0JFiPjJf814Y8HiVCKh6qCbj/mTsgG7bG7y+LGTxowS8RvLdlnnr6UOJQBw5CEHMsWKRl8zf/1xxkP16arqR597cc7SZWzitOiKuC0VsYeDjTHWO3fgiZ884rzLO/PWe4BtqWIKlUZS9JMoyBMpgb1AIq+RFykAXlXFe1ERCOAoFAQAl4rPck/OtwIgCzatXZmxUw4/5bM32HQDiQfbkmNy4OZvb0vjj395MC9gKpnlm78pYoiifPT+A6eG1novG2tyvZ4WDSIwGwDvP2C/nYY2RPlIiXRzwZkSoZCCwK5pbv39/95PRBBfEYBRansAxPm7VryfevwFx13y9VxQW8jlAiYQMzTmKhOKDPS4jkcx0FrsHKdcLMACFMOPPQ81kapRAURZhURJ2ViVqLsrs9cxZ51y6U02XadSYA6I4lvHJYAHiLFXR2zeXLzs0aeeraqqckUG2mabxCvgBRQEZtphBwJxTmXfH+2bTCtORjU1HjBlr1w+y2xIyr0G8T5d1fD7vzz4TnsHM1fOXuolrMQceT/54FOnX/XTqp336+jKiJJyEBdPFxJffk8iAJAeu08IQmBlC2OYcpls3tYe9vGvHPOJazSoUXHMtgLRsqIQiRDRf997/8q2rqBXhs5mvqZq1XYXChPHjThk7z0UfhO6Xt8Ld1y56JRjjybvS/tSWedW1SCZXLhk9X/f82diFl/5asUxEyow7L0ftvNeZ371R3ud9pksBdlsJygIELCWKtD1X0jJgJm5EKGjW4buedhpX7ttyrEfU+8YnjmoHLoQETZ28erVd/z5wVRNfZ+e5I0Nkwy7TNdRB+9fX1XlvIsj5H1+dANSahyKNAzo8YcdMnrkMFcoEGn5TQW8FNJV9b/83d1Lm1vMBjymwQuVTAJjyPvIhLVHnPmF6Vf9bOQBJ3Q7l+nOKJSNIeoXPTFmoVkmuEK2LdttRk084uJrT/vyLcPH7C7OgS3IDNLhvJ6oeCL+8W/vXrpyVZAIfLnPJCkCB0myfuiYowAQDLDR5Nl1mXI9tA3AibNsL/z6Dbf/6W91dfWRFy5zlQZCtm0tay6/8Oz/d+XnvfdsDBX7FVTs7sTi4wsQMcYAhcVvPj/z7/cvff35QldLyDZh2Zq4dR0Xkz/jeqMEgOICLiCQkqoUIl9wHjbduPMeux9x4m6HHB8mm1RUVZgNSqTdQUuxXL14Z9jOXrz08HMuzHprqD/9m8jmc5m9xg578q5f14TFGrUbW6XX42T1HgkB+OjJJ9zxl4dFmMv2xhHgxVXX19/+hz995JQTp07exXtvmCuOLgADBRGMEe9ANHb3I8fufmTzsjkLZzy96PXnm5fO6+xsI1cwzMxqmAzFXR4AJa9wosXGSama6tHjJk6eOmHf943ebT+2NR7wIoYIZEqM5UqIEhEUEhdGvv5HP2/u6KqtHyKu/Do9ykaifO6U44+uTYTOOWM31Vlno1zXOGDgVY49/3PPvP5WdVWiXwoTGZPpaD/24H3+fOstRpxhBpvKI9xrXqmKaiQwhuMLzrevXrJ60ZzVS+a0rFiWaWvOZ7qjfI7JqyqbIExXJ6vrG4ePrB81buTYvZpGTuJUTfHCJSp1uqgwkS8ervcFY8I/Pfn02ZdelappkmKdLSrHBU0EUZcAnvnjbbuPG+MFZpMOw02RmQuuENrw1/f+7aJrvlvTOMT78mrOKyEmAdigvWXlD665/IsfPSOKnA1MBWfChiKqILCqilclMK8b58m5bNa5KOansuEgTJJJ93RslnhTjMdHICqWX67scBWIc39XdWWmnXPR/BXNiTAtiLSY9rx5gI0xnW2t537giN/d/B3xfrPB2fUcHb3OoGqZRHX68UfvsfPoXC5v+pPhRVD1PlXb8J1bbp0xd34QWO+9SBzZrkDPg3VHrEU7F16JYAIyTKSiTkS8V/GimrCphmTNsET18GT18DA1FKZahMR7L86LkIqJo5GkBMbajrOVFAVEhJiv/f7PZi1cnk6mVZ2WHCvliChC5ovO+jCKMazN3MkNHB1rfyFi40XqatLnn3FyPtNOsIgDIJsvxEZKJJDA2pZc4TPXXN+RzcWxyFgpQkWYeWtHXPTQEGzsEiFiIsNkmdkYYsNEVOKdFV8EiuuSGraGmYhL/ZhtT528iowRJU8fVCIXWWvvfPCx2+7+39qGeidOCLF7Y5M0o2L5WWLOdnYecfCUww+cKt7ZMpp2bWqPiZc5FfnY6adMHDMiG0VExEWHZlkAiXe1NTXPz5x35Q3/ZYyBOojG9kbZPYIqJmt5Z2s9Y++GKEAQUvHeJWwwc8GiK667OZmuhfp4S97sPl8KOZES4KNLzjvHMItKMc6zSdnMwZkg4kbU1X72Y2dFXe1suJjXXra4SKqbht121/0/+O0fgyDhnGjRZHn3bvF7K/F1OlFi09LZ/R9XfWNFdyFpQ4fyS60oAGaT6+o48qB9Tjz8EPGObVll/TYDMEGZrYj8x+mn7bfL+Eymm5j7o1syQeFy6YbGr930k7sffyoMA3H53uv8NteZq9+iGpcc9sQXX/Ptl19fVFtTk9c8KaMU09jMkqgEMAOhRFdc/PHQsI/zPsqYaZuFiolZROrSqS9d8gmfy/WKORad+JuuPh9TRJhAiaqLv3L9Ey/PtEFSoqi0LemmN59tWlRFVUThPawxX7r++/c8/HRdY4NzUUygoqJ+uBkPmRCMoe72lhOmHX7c+w7y3hljWbmc0ollzUVjjPf+zBOnHff+Azs7u0uqeWz1lBPeIvXeBjYr9LHPf/nZ12cFQcK5iGICc5kesm1PFFAV8d7ZwH7rhz/96e/urW0aFvkodp+VfyAiOK+1yfDqz3zSKKDERFwe87IsgOO89YBw3eWfqQrNeiXByhyjiCQSiebuwlmXXP78zFlBEDgnpeYE29Uc7iGJiaqID4Lg+tt+c93P7qxuGipSGIDyYYzp6mi96LwzD5i8i5eYe1WulAVwTNdyLn/Qbrt+/vwzMu1rrB1INw/nfZiqbul0Z3/68n+8OssGQRTJ5qnp25oUlV5RUbJB4ts/+eXXf/DLZONQSMT9j58ycy6T23PCqCsuOi+2ofv39bJGTMSkZALxctUnLzhgr8ldnRnLXNrky8aH4cUn0lWrc276p7/4yHMvJoLAOdeLCVwZEsh7Jxprjd57IrLGXPW9W77xo9/U1jVZ6VaIlEdijIVKR0Q+/90rPz+splpFmWhdMshmpPzHgZiMQmtSqRuvuTLBXn3UaxjlnUzIqIovJMJEJtKzLv3y7/72UBCG3jkvvnRztm1RVe/zxthc5C/66rdu+tWdNU0NkAhqBWbT/XJ6C0EgMNZ2tjZfeOZJpxx1WCHybGK1rB9pjP0AOCZFOZc/esreX73k/PaOdgQhVDasdLQxKaWrkVcJwkRkU5+4+ls3/fK3QRAawDmvYNmGVS5VpYJTaxPLVjdPv/jy2+97uGboCDjf36WJFCSsNshkuqZMHH3tlz7rxVkDQr9s1PhQ/ZkzCkBFvXjiUz535UNP/7Ohtq4gA/HZqsbkL+1sW3nh6Sf/4Jora5LJQqEQBJbK0w+3HineQYlE1ZjwmVffuOQr189avLK6oda7AvcqA4XyLowAVvIEyrXf/6sfHbn/vs7nrEkU/cD9GVu/HoeY4s9gDQx+du1Xdhk2NJvLD6QmhzKBIBEgdY0jfnXPwx/4xKUz31oYhqGI30yy2FYoqj6KiANjwp/d9afTLvzivOXNVQ01zuWNkoIVDGXScoPiCnDAmbaV137+00fuv69zkTFhye3ev7vTrxlcfHoU6r23xj724iunf+pyn0oSkSpxsQpuOftDTBBVAEaJTdDR1TGiOnn9FZ/5xPQPAYics8bEVai20ulcvHEk4gAxJlzW3HrVjbfc+ddH09W1xlonri8HxibudkmpUjVB0N6y+iMnTfvtTder98y9q4r2bw4PsLiVQgtRlAjCH9/5py9868bqpmFOiMWVOhqVc4S1nyQAxrpCwXe1fOTk46678otjhg4RiSDKJuw5Y0Xq9Q5etMi6ifUpHwQBgPsee/Ir379l3uIVdbVDRQfCNYyLXquqsaa7o3Pqbrv87de3NKZDokElyAy4epmqeuc0CIIrvvfDm395Z+2wkc5FfRZ0LO94pMRstKu1eeKIYd/43EXnTf8QAZGLmNiw2RoA1uLKo6oiItYagOcuWfadW26788FHKZEMU2lyA2wZTUpCysZE2cyw2qqH/uenu48dFXM/BjPmwZSni7s6qpjggi9d/YcHnqwbOjSKogH0llGAlQASwFqTz2cLma7jDz3wa5/5j8Om7gMg8i4uqfeeQ6wC7z1bw0QtXV0/v+Oen/z2nuUtHTV1dSyQUqn2gQxTCYa9y6d94a7bbpk2dW/vIjYBFYOzAyQPDRxgBQjqvTChq+DOuOSKR158pbaxyTtXPv8zXtKlJyyqLCTKZMl2drRXWz37xOM+d/45UyZPBOC9h4KZ+vLmVIj0uP5RiwmwCqh4EW9tCKA9k73zLw/87Pf3vPbW4mRNbSII1TlHAMVPKvrBfCl90hCpiMt2/Pb7108/9igXORtAwYOsHFiBApPei2Gsau867dNXvPDGvPq6moITUgGpwvRX6ysNC2xYRTvbOxurk6d/4MhPnTt9/z12A6Dw3nliAzJUZOr0QDt4jHWtelCKdYkIE9hYACvb2v744KO/+sN9r819O0xXJZJVEA8ZkKWIEn8NYGJVynW1/eKGqz9x8gejyFlrYhbKIDemilQQFRdFNkgsb20/9T8+99K8RTX1TRpFgBcmGkSaIQGGTSSuu7OtPpk47v2HnDv9lGmHTK1LJgBA4bxjkmIP2T4rGPRbivFLEagKMZvSajFj9ty7H3j0rof//taSFYlEdSoVCtSJcK+lqL9XRyLCTMwQzXa2//AbX/rM2R8uRIXAhpXajCoCsALwPjImWLRizWmXXDZz3pLa+sbIFQa+dZREAKtk2DrRTFeHId19l3EfOurgU489aspuk8NSXEW8k2KV4WIeVtkFRkoGT6mwCIO4l2k/f8myx5578b7Hn3r+1dc7O/LJdHUykVJ1Xirgc1MQ2JD4fEfbD6694rNnnxZFEdvAkBtwVcT1pFI1gBXQgvehCZY3t5z1uSuffW1ufUOjc+UxbTcuArDEXXwlLnaXyeVcLlubCveYOO7wg/Y74uAD9ps8edSwpvW/2Le/pA9qqmFez3Rv7uqa9dbCF//96pP/fOmlWbNXtLSzSaZT1daSqFMRIYIaIi1V5xgoEszeO850/PCbV114+ilRFLE1BqLgSrXTqGSRZwHER9bYd9o7P3LZ1U8+93L9kKGRc6QkDFLlMlKN15Mia6TIA+O4ziix8V5zuYzPZVKWRzYN2X2X8XvtPnnKbhMmjh83auSIprqaZNnVnCKV1o6uFWuaF7y95PXZ82bMnj9r3oKlK9Z0ZgsUmmQqFdiARUVESGNGGmvR/1iWclfsvwNAlcSIBdSRtxwWCrmEK/zshqvP/eDxLorYWCIhgqJiSQIVreINAIhcFBjbmst/6spv3vPI03VDh3iJVJW0wtQNJiImUSpEhSiXE1cAczqVHFJbM2Jo07DG+p2GNg1vGlJbna6pThtr06l0MpnIZXPduWxnJtve0bWmpWXlqjWrmlvfWb1mTXtHR6YgToyhMJGwYYIsQ1RVKniHGOrApAiN6cp0NaWCX9307RMPO9BFeWMDIh68VrWeVB7gmP5rjC2oXvGdm390x33pxqZAjIdbv1ZPBc4FlPiw8X3xXrxzzjnvvIpABeJjWyO2pFXEx7xOYpABm8DCGjbWxDmJqlCVGNUK3enidZMylL0pWBtmmjsmjmn6zfe/c/Cek12hYIIQ65gDFZOKAxxvS8aJsgob873bf/fN799GYU2QYuddZa+hd3S1VLArxppjJ/9amzROJdSia7vE6IQCHgT1pKKAgGIm6MCsu42IomRNC3NA6GhedeRB+97+vW+PHzks8rnAhBs0oK6YVBjg0goTp2io9xoEwZ///tQl1363uTWqrq0r+KiCnI0YVNbYDC0VKEVpZ4zLwyuUIChyVEs/FfHFFyM0WmLiU+/OABXqWBunqMIwRZDu1o6LzjjpB1//UnUi4VzBcAiOn6ct0uKo8kt0STT2n7vIB6F5feHbl3z1umdenlXfNNSBIC6uHEvYPDe/okOKZUufUeJGuMUEZHgCWWs7urvSRr992SVf/OiZUBFVZlPxTXc92XIAF0UF3kU2DDqy+Wu+/+Nb77ibUvVhIi2uAPJbbmnaGiRWsg0bVmpvXz1l0oRbvnnVEfvt7V2BmYkHQlzsr2xZgEtOPxERYkOgux9+/Kr/vGXhqubaunqoeCUFuOeD25cQYNlmc/ko6v7U9JOuv/xzjbXVLipYaxRl0dYrMIZ3i+amoirO2yBYtGLV1d/7r3seeiJI1ITpqoJ41ji/fXsBWBkkhhleO9taJ48fce3lnz37+GmARM7bChRA7Ie8awADgCrERSYIAPzhgUevu+XWNxe9U1XfGBjy3sfFT2Plt/KZuVtQFKWiuwQlBROTsV0dXUly559x0tcvvWhEQ0MURWwsE/Uyh7ZMBGxdeVcBjlfiuBWeNXZVW9v/u/V3t931l7ZcoaY2zYD6mMEUh4a3LREWgA2Myea6XTZz5H77XnPphcccsj8A570xW6KCxebl3QW4JKIq3ltrAPrXm3O/94tf/+2JZwpi07X1IC8SDSYG9a5KKTefGMycz2Vy3Zk9dhl72SfO/vhpH7LGOufYmPeQqPDeABwHcASq3sUh9EeeffHmX//28X/N8BrUVNUwQ2TbyGlhZoLJ5nKFXMfkcSMvPmv6x884taGmWn3OK5MNK9nhoP/yri/RVIzQobT/ePEKtSYA8MA/nv35nfc9/uKMTKGQSleHQagq2quqae+J0Edg6F2Ukidcuru7xeX3nDj2og+fet70k4fU1QCInGM2RZbse8ozeo9m8Abive8J5T798qv/c99f/vrkCyua2zkZptMpC6Nxjdj4lhUXRgV07d0bUNQ9FiqRc3p6CZW0IBIUPaKsIIUyMTOBCrl8NtudDnHIlD0+Nv2UU489uqEqDcD5yLCpVLBv8LK1AByHBeNV2RoG8NaSZX965Ik/P/r3l+a8lcu7RDKdSCSZGCpe4w6FPZAWGcqDL1K9nq9LSAAiJQtDBh4SFQq5bIYV43cacfzhh5xz4rTDp+7LzAq4yBlmrkBvzkrKVgVwPJNEvBdQYC2AgpcXXn71/ieefOTFf81dtDyXiWwYhMmULQXXYhJy7FnmQVtXPQHeuFVdnD/pvS/k8oV8wbKOG9F08JQ9T5x2xDGHHjSisRGAqDhRS2AQaKvLZt9aAO4xCgUle1gh4smYmBWVyWRfnjXniRf+/Y9/vzJr/tsrWzvEg6xJhIG1gTGWACXtod/0/FxP1tu5i/weIC69FP+TiDgv+XxeCp5I6qoTu4wddeCUvaa978BDpk4Z3Vgff9d5T1A2tFaXfq9pvRvKVgewFt9LXIkSql58XHKrh0C6cPmKGbPnvDxz1oxZc99atGxlc1tXJh+JgokNszXGGGOY415uPUVQS3dftcRgF1UR8erFO+/Ex4VvtCoZNtXXjh2105TJOx+49x777jl5twnjE8UGK/DeKdSwQTxp1459a5StB+BNSbHVuKhCDXFv/mRzR8fiFavnL17y1sKlC5YsXbFq9Yo1zS0dXZlsLpsv5PKFmI0HRbHaIREzAWqIwyBMJRPpZFhbnRo+pGnEkKadx4yaMHbUxHGjx40aMaJpSO9ogPcesVG09U3TTci2AfB6EhOkVJWZzQbV3rLedXbn2js7u7u7u7PZrkwu8j4qFHKZrEITiWQqlTBMVel0KpWsqaquqq6urU5V2WA97UjFexUABOb3yA81eNkmAQYQ60MKihk2JTozxSzjfqckKhTq467qqkQgMqVNWft9tK1Jtl2AY9H1fokJjFqq+VEsxUXoqcZV1Kl0rVYUJ3n2quXbU6JtnU6Y2yjC2zrAO2QzsnVZ5Tuk4rID4O1cdgC8ncsOgLdz2QHwdi7/Hx7mC/j8j1zOAAAAAElFTkSuQmCC'
$script:LogoImage = $null
$script:LogoStream = $null
try {
    $logoBytes = [System.Convert]::FromBase64String($script:LogoB64)
    $script:LogoStream = [System.IO.MemoryStream]::new($logoBytes)   # doit rester ouvert tant que l'image vit
    $script:LogoImage = [System.Drawing.Image]::FromStream($script:LogoStream)
} catch {
    $script:LogoImage = $null                                        # repli : texte seul dans la sidebar
}

# ============================================================================
#  PRIMITIVES DE DESSIN
# ============================================================================
function Get-RoundedPath {
    param([int]$W, [int]$H, [int]$R)
    if ($W -lt 2) { $W = 2 }
    if ($H -lt 2) { $H = 2 }
    $max = [Math]::Floor([Math]::Min($W, $H) / 2)
    if ($R -gt $max) { $R = $max }
    if ($R -lt 1) { $R = 1 }
    $d = $R * 2
    $path = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $path.AddArc(0, 0, $d, $d, 180, 90)
    $path.AddArc(($W - $d), 0, $d, $d, 270, 90)
    $path.AddArc(($W - $d), ($H - $d), $d, $d, 0, 90)
    $path.AddArc(0, ($H - $d), $d, $d, 90, 90)
    $path.CloseAllFigures()
    return $path
}

function Invoke-RoundedFill {
    param($Graphics, [int]$X, [int]$Y, [int]$W, [int]$H, $Fill, $Border = $null, [int]$R = 12)
    $Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $path = Get-RoundedPath -W $W -H $H -R $R
    if ($X -ne 0 -or $Y -ne 0) {
        $m = [System.Drawing.Drawing2D.Matrix]::new()
        $m.Translate($X, $Y)
        $path.Transform($m)
        $m.Dispose()
    }
    if ($null -ne $Fill) {
        $b = [System.Drawing.SolidBrush]::new($Fill)
        $Graphics.FillPath($b, $path)
        $b.Dispose()
    }
    if ($null -ne $Border) {
        $p = [System.Drawing.Pen]::new($Border, 1)
        $Graphics.DrawPath($p, $path)
        $p.Dispose()
    }
    $path.Dispose()
}

function Invoke-DrawText {
    param($Graphics, [string]$Text, $Font, $Color, [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Align = 'Left')
    $Graphics.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $sf = [System.Drawing.StringFormat]::new()
    switch ($Align) {
        'Center' { $sf.Alignment = [System.Drawing.StringAlignment]::Center }
        'Right'  { $sf.Alignment = [System.Drawing.StringAlignment]::Far }
        default  { $sf.Alignment = [System.Drawing.StringAlignment]::Near }
    }
    $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
    $sf.Trimming = [System.Drawing.StringTrimming]::EllipsisCharacter
    $sf.FormatFlags = [System.Drawing.StringFormatFlags]::NoWrap
    $rect = [System.Drawing.RectangleF]::new($X, $Y, $W, $H)
    $brush = [System.Drawing.SolidBrush]::new($Color)
    $Graphics.DrawString($Text, $Font, $brush, $rect, $sf)
    $brush.Dispose()
    $sf.Dispose()
}

# ============================================================================
#  COMPOSANTS
# ============================================================================
$script:CardPaint = {
    param($s, $e)
    Invoke-RoundedFill -Graphics $e.Graphics -X 0 -Y 0 -W ($s.Width - 1) -H ($s.Height - 1) `
        -Fill $script:Colors.Card -Border $script:Colors.CardBorder -R 14
}

$script:InputPaint = {
    param($s, $e)
    $st = $s.Tag
    if ($st.Enabled) {
        $fill = $script:Colors.InputBg
        $border = if ($st.Focus) { $script:Colors.Accent } else { $script:Colors.InputBorder }
    } else {
        $fill = $script:Colors.DisabledBg
        $border = $script:Colors.DisabledBord
    }
    Invoke-RoundedFill -Graphics $e.Graphics -X 0 -Y 0 -W ($s.Width - 1) -H ($s.Height - 1) `
        -Fill $fill -Border $border -R 9
}

$script:PillPaint = {
    param($s, $e)
    $st = $s.Tag
    $r = [int]([Math]::Floor($s.Height / 2))

    if (-not $s.Enabled) {
        $fill = $script:Colors.Disabled
        $border = $null
        $fore = $script:Colors.DisabledText
    } elseif ($st.Kind -eq 'primary') {
        $fill = if ($st.Hover) { $script:Colors.AccentHover } else { $script:Colors.Accent }
        $border = $null
        $fore = [System.Drawing.Color]::White
    } else {
        $fill = if ($st.Hover) { $script:Colors.GhostHover } else { [System.Drawing.Color]::White }
        $border = $script:Colors.InputBorder
        $fore = $script:Colors.TextDark
    }

    Invoke-RoundedFill -Graphics $e.Graphics -X 0 -Y 0 -W ($s.Width - 1) -H ($s.Height - 1) `
        -Fill $fill -Border $border -R $r
    Invoke-DrawText -Graphics $e.Graphics -Text $s.Text -Font $st.Font -Color $fore `
        -X 0 -Y 0 -W $s.Width -H $s.Height -Align 'Center'
}

function New-Pill {
    param($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W, [int]$H = 38,
          [string]$Kind = 'primary', $BackColor = $null, $Font = $null)
    $p = [System.Windows.Forms.Panel]::new()
    $p.Location = [System.Drawing.Point]::new($X, $Y)
    $p.Size = [System.Drawing.Size]::new($W, $H)
    $p.Text = $Text
    $p.BackColor = if ($null -ne $BackColor) { $BackColor } else { [System.Drawing.Color]::White }
    $p.Cursor = [System.Windows.Forms.Cursors]::Hand
    $p.Tag = @{ Kind = $Kind; Hover = $false; Font = $(if ($null -ne $Font) { $Font } else { $script:Fonts.Pill }) }
    $p.Add_Paint($script:PillPaint)
    $p.Add_MouseEnter({ $this.Tag.Hover = $true; $this.Invalidate() })
    $p.Add_MouseLeave({ $this.Tag.Hover = $false; $this.Invalidate() })
    $p.Add_EnabledChanged({ $this.Tag.Hover = $false; $this.Invalidate() })
    $Parent.Controls.Add($p)
    return $p
}

function New-Card {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Title, [string]$Subtitle = '')
    $card = [System.Windows.Forms.Panel]::new()
    $card.Location = [System.Drawing.Point]::new($X, $Y)
    $card.Size = [System.Drawing.Size]::new($W, $H)
    $card.BackColor = $C.Canvas
    $card.Add_Paint($script:CardPaint)

    $lblT = [System.Windows.Forms.Label]::new()
    $lblT.Text = $Title
    $lblT.Font = $F.CardTitle
    $lblT.ForeColor = $C.TextDark
    $lblT.BackColor = $C.Card
    $lblT.Location = [System.Drawing.Point]::new(24, 18)
    $lblT.Size = [System.Drawing.Size]::new(($W - 48), 22)
    $card.Controls.Add($lblT)

    if ($Subtitle) {
        $lblS = [System.Windows.Forms.Label]::new()
        $lblS.Text = $Subtitle
        $lblS.Font = $F.CardSub
        $lblS.ForeColor = $C.TextMuted
        $lblS.BackColor = $C.Card
        $lblS.Location = [System.Drawing.Point]::new(24, 42)
        $lblS.Size = [System.Drawing.Size]::new(($W - 48), 18)
        $card.Controls.Add($lblS)
    }

    $Parent.Controls.Add($card)
    return $card
}

function New-FieldLabel {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Text)
    $lbl = [System.Windows.Forms.Label]::new()
    $lbl.Text = $Text
    $lbl.Font = $F.Label
    $lbl.ForeColor = $C.TextMuted
    $lbl.BackColor = $C.Card
    $lbl.Location = [System.Drawing.Point]::new($X, $Y)
    $lbl.Size = [System.Drawing.Size]::new($W, 16)
    $Parent.Controls.Add($lbl)
    return $lbl
}

function New-InputWrap {
    param($Parent, [int]$X, [int]$Y, [int]$W)
    $wrap = [System.Windows.Forms.Panel]::new()
    $wrap.Location = [System.Drawing.Point]::new($X, $Y)
    $wrap.Size = [System.Drawing.Size]::new($W, 34)
    $wrap.BackColor = $C.Card
    $wrap.Tag = @{ Focus = $false; Enabled = $true; Label = $null }
    $wrap.Add_Paint($script:InputPaint)
    $Parent.Controls.Add($wrap)
    return $wrap
}

# Un New-*Field renvoie le contrôle interne ; son .Parent est l'habillage arrondi dont le
# .Tag porte Focus / Enabled / Label (utilisé par Set-FieldEnabled et Set-SectionEnabled).
function New-TextField {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Label, [string]$Value = '', [switch]$Password)
    $lbl = New-FieldLabel -Parent $Parent -X $X -Y $Y -W $W -Text $Label
    $wrap = New-InputWrap -Parent $Parent -X $X -Y ($Y + 19) -W $W
    $wrap.Tag.Label = $lbl
    $tb = [System.Windows.Forms.TextBox]::new()
    $tb.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $tb.BackColor = $C.InputBg
    $tb.ForeColor = $C.TextDark
    $tb.Font = $F.Input
    $tb.Text = $Value
    if ($Password) { $tb.UseSystemPasswordChar = $true }
    $tb.Location = [System.Drawing.Point]::new(12, 9)
    $tb.Size = [System.Drawing.Size]::new(($W - 24), 18)
    $tb.Add_Enter({ $this.Parent.Tag.Focus = $true; $this.Parent.Invalidate() })
    $tb.Add_Leave({ $this.Parent.Tag.Focus = $false; $this.Parent.Invalidate() })
    $wrap.Controls.Add($tb)
    return $tb
}

function New-NumField {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Label, [int]$Min, [int]$Max, [int]$Value)
    $lbl = New-FieldLabel -Parent $Parent -X $X -Y $Y -W $W -Text $Label
    $wrap = New-InputWrap -Parent $Parent -X $X -Y ($Y + 19) -W $W
    $wrap.Tag.Label = $lbl
    $nud = [System.Windows.Forms.NumericUpDown]::new()
    $nud.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $nud.BackColor = $C.InputBg
    $nud.ForeColor = $C.TextDark
    $nud.Font = $F.Input
    $nud.Minimum = $Min
    $nud.Maximum = $Max
    $nud.Value = $Value
    $nud.Location = [System.Drawing.Point]::new(12, 8)
    $nud.Size = [System.Drawing.Size]::new(($W - 24), 20)
    $nud.Add_Enter({ $this.Parent.Tag.Focus = $true; $this.Parent.Invalidate() })
    $nud.Add_Leave({ $this.Parent.Tag.Focus = $false; $this.Parent.Invalidate() })
    $wrap.Controls.Add($nud)
    return $nud
}

function New-Check {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Text, [bool]$Checked = $false)
    $chk = [System.Windows.Forms.CheckBox]::new()
    $chk.Text = $Text
    $chk.Font = $F.Base
    $chk.ForeColor = $C.TextDark
    $chk.BackColor = $C.Card
    $chk.Location = [System.Drawing.Point]::new($X, $Y)
    $chk.Size = [System.Drawing.Size]::new($W, 22)
    $chk.Checked = $Checked
    $chk.Cursor = [System.Windows.Forms.Cursors]::Hand
    $Parent.Controls.Add($chk)
    return $chk
}

function New-Radio {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Text, [bool]$Checked = $false)
    $rb = [System.Windows.Forms.RadioButton]::new()
    $rb.Text = $Text
    $rb.Font = $F.Base
    $rb.ForeColor = $C.TextDark
    $rb.BackColor = $C.Card
    $rb.Location = [System.Drawing.Point]::new($X, $Y)
    $rb.Size = [System.Drawing.Size]::new($W, 22)
    $rb.Checked = $Checked
    $rb.Cursor = [System.Windows.Forms.Cursors]::Hand
    $Parent.Controls.Add($rb)
    return $rb
}

# --- Activation / grisage d'un champ ou d'une section entière ---
function Set-FieldEnabled {
    param($Field, [bool]$Enabled)
    $wrap = $Field.Parent
    $Field.Enabled = $Enabled
    $Field.BackColor = if ($Enabled) { $C.InputBg } else { $C.DisabledBg }
    $Field.ForeColor = if ($Enabled) { $C.TextDark } else { $C.DisabledText }
    if ($wrap -and $wrap.Tag -is [hashtable]) {
        $wrap.Tag.Enabled = $Enabled
        $wrap.Tag.Focus = $false
        if ($wrap.Tag.Label) {
            $wrap.Tag.Label.ForeColor = if ($Enabled) { $C.TextMuted } else { $C.DisabledText }
        }
        $wrap.Invalidate()
    }
}

function Set-SectionEnabled {
    param([object[]]$Controls, [bool]$Enabled)
    foreach ($ctl in $Controls) {
        if ($null -eq $ctl) { continue }
        if ($ctl -is [System.Windows.Forms.TextBox] -or $ctl -is [System.Windows.Forms.NumericUpDown]) {
            Set-FieldEnabled -Field $ctl -Enabled $Enabled
        } elseif ($ctl -is [System.Windows.Forms.CheckBox] -or $ctl -is [System.Windows.Forms.RadioButton]) {
            $ctl.Enabled = $Enabled
            $ctl.ForeColor = if ($Enabled) { $C.TextDark } else { $C.DisabledText }
        } elseif ($ctl -is [System.Windows.Forms.Label]) {
            $ctl.ForeColor = if ($Enabled) { $C.TextMuted } else { $C.DisabledText }
        } else {
            $ctl.Enabled = $Enabled
        }
    }
}

# ============================================================================
#  FENETRE (sans bordure, coins arrondis)
# ============================================================================
$form = [System.Windows.Forms.Form]::new()
$form.Text = "Jesto - $($script:App.Title) ($($script:App.Version))"
$form.ClientSize = [System.Drawing.Size]::new(1060, 790)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None
$form.BackColor = $C.Canvas
$form.Font = $F.Base
$form.KeyPreview = $true
$formPath = Get-RoundedPath -W $form.Width -H $form.Height -R 14
$form.Region = [System.Drawing.Region]::new($formPath)
$formPath.Dispose()

# ------------------------------------------------------------- SIDEBAR -----
$sidebar = [System.Windows.Forms.Panel]::new()
$sidebar.Location = [System.Drawing.Point]::new(0, 0)
$sidebar.Size = [System.Drawing.Size]::new(260, 790)
$sidebar.BackColor = $C.Sidebar
$form.Controls.Add($sidebar)

$sidebar.Add_Paint({
    param($s, $e)
    $pen = [System.Drawing.Pen]::new($script:Colors.SidebarLine, 1)
    $e.Graphics.DrawLine($pen, 26, 100, 234, 100)
    $e.Graphics.DrawLine($pen, 26, 636, 234, 636)
    $pen.Dispose()

    if ($script:LogoImage) {
        Invoke-RoundedFill -Graphics $e.Graphics -X 26 -Y 20 -W 44 -H 44 `
            -Fill ([System.Drawing.Color]::White) -R 12
        $e.Graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $e.Graphics.DrawImage($script:LogoImage, 31, 25, 34, 34)
        $logoTextX = 80
    } else {
        $logoTextX = 26
    }
    Invoke-DrawText -Graphics $e.Graphics -Text $script:App.Name -Font $script:Fonts.Logo `
        -Color ([System.Drawing.Color]::White) -X $logoTextX -Y 20 -W 160 -H 44
    Invoke-DrawText -Graphics $e.Graphics -Text $script:App.Subtitle -Font $script:Fonts.NavSub `
        -Color $script:Colors.NavTextDim -X 27 -Y 70 -W 215 -H 16
    Invoke-DrawText -Graphics $e.Graphics -Text "ÉTAPES" -Font $script:Fonts.Section `
        -Color ([System.Drawing.Color]::FromArgb(88, 104, 124)) -X 27 -Y 116 -W 200 -H 16
    Invoke-DrawText -Graphics $e.Graphics -Text "$($script:App.Version) · Jesto Informatique" -Font $script:Fonts.NavSub `
        -Color ([System.Drawing.Color]::FromArgb(74, 88, 106)) -X 27 -Y 752 -W 200 -H 16
})

# --- Déplacement de la fenêtre (barre de titre + haut de la sidebar) ---
$script:DragStart = {
    $script:Dragging = $true
    $script:DragOrigin = [System.Windows.Forms.Cursor]::Position
    $script:DragFormPos = $form.Location
}

$script:DragMove = {
    if (-not $script:Dragging) { return }
    if ([System.Windows.Forms.Control]::MouseButtons -ne [System.Windows.Forms.MouseButtons]::Left) {
        $script:Dragging = $false
        return
    }
    $cur = [System.Windows.Forms.Cursor]::Position
    $newX = $script:DragFormPos.X + $cur.X - $script:DragOrigin.X
    $newY = $script:DragFormPos.Y + $cur.Y - $script:DragOrigin.Y
    $form.Location = [System.Drawing.Point]::new($newX, $newY)
}

$script:DragStop = { $script:Dragging = $false }

$sidebar.Add_MouseDown({
    param($s, $e)
    if ($e.Y -lt 100) { & $script:DragStart }
})
$sidebar.Add_MouseMove($script:DragMove)
$sidebar.Add_MouseUp($script:DragStop)

# --- Entrées de navigation (une par étape) ---
$script:NavItems = @()

$script:NavPaint = {
    param($s, $e)
    $st = $s.Tag
    $active = ($script:CurrentPage -eq $st.Index)
    $locked = (Test-PageLocked $st.Index)

    if ($active) {
        Invoke-RoundedFill -Graphics $e.Graphics -X 12 -Y 4 -W 236 -H 48 -Fill $script:Colors.SidebarActive -R 12
        Invoke-RoundedFill -Graphics $e.Graphics -X 12 -Y 16 -W 3 -H 24 -Fill $script:Colors.Accent -R 2
    } elseif ($st.Hover -and -not $locked) {
        Invoke-RoundedFill -Graphics $e.Graphics -X 12 -Y 4 -W 236 -H 48 -Fill $script:Colors.SidebarHover -R 12
    }

    if ($locked) {
        $colTitle = $script:Colors.NavTextLock
        $colSub = $script:Colors.NavTextLock
        $sub = "Verrouillé — connexion requise"
    } else {
        $colTitle = if ($active) { [System.Drawing.Color]::White } else { $script:Colors.NavText }
        $colSub = $script:Colors.NavTextDim
        $sub = $st.Sub
    }

    Invoke-DrawText -Graphics $e.Graphics -Text $st.Title -Font $script:Fonts.Nav -Color $colTitle `
        -X 28 -Y 10 -W 210 -H 20
    Invoke-DrawText -Graphics $e.Graphics -Text $sub -Font $script:Fonts.NavSub -Color $colSub `
        -X 29 -Y 30 -W 210 -H 16
}

function New-NavItem {
    param([int]$Index, [string]$Title, [string]$Sub)
    $p = [System.Windows.Forms.Panel]::new()
    $p.Location = [System.Drawing.Point]::new(0, (144 + 60 * ($Index - 1)))   # 144, 204, 264…
    $p.Size = [System.Drawing.Size]::new(260, 56)
    $p.BackColor = $C.Sidebar
    $p.Tag = @{ Index = $Index; Title = $Title; Sub = $Sub; Hover = $false }
    $p.Add_Paint($script:NavPaint)
    $p.Add_MouseEnter({ $this.Tag.Hover = $true; $this.Invalidate() })
    $p.Add_MouseLeave({ $this.Tag.Hover = $false; $this.Invalidate() })
    $p.Add_Click({ Select-Page $this.Tag.Index })
    $sidebar.Controls.Add($p)
    $script:NavItems += $p
    return $p
}

# --- Bloc statut (bas de la sidebar) ---
$statusBlock = [System.Windows.Forms.Panel]::new()
$statusBlock.Location = [System.Drawing.Point]::new(0, 648)
$statusBlock.Size = [System.Drawing.Size]::new(260, 56)
$statusBlock.BackColor = $C.Sidebar
$statusBlock.Tag = @{ Connected = $false; Tenant = "Aucun tenant" }
$statusBlock.Add_Paint({
    param($s, $e)
    $st = $s.Tag
    $col = if ($st.Connected) { $script:Colors.Success } else { $script:Colors.Error }
    $e.Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $brush = [System.Drawing.SolidBrush]::new($col)
    $e.Graphics.FillEllipse($brush, 28, 10, 9, 9)
    $brush.Dispose()
    $txt = if ($st.Connected) { "Connecté" } else { "Non connecté" }
    Invoke-DrawText -Graphics $e.Graphics -Text $txt -Font $script:Fonts.Base `
        -Color $script:Colors.NavText -X 46 -Y 6 -W 190 -H 18
    Invoke-DrawText -Graphics $e.Graphics -Text $st.Tenant -Font $script:Fonts.NavSub `
        -Color $script:Colors.NavTextDim -X 47 -Y 26 -W 190 -H 16
})
$sidebar.Controls.Add($statusBlock)

# ------------------------------------------------------- BARRE DE TITRE ----
$titleBar = [System.Windows.Forms.Panel]::new()
$titleBar.Location = [System.Drawing.Point]::new(260, 0)
$titleBar.Size = [System.Drawing.Size]::new(800, 44)
$titleBar.BackColor = [System.Drawing.Color]::White
$titleBar.Add_Paint({
    param($s, $e)
    Invoke-DrawText -Graphics $e.Graphics -Text "$($script:App.Title)   ·   $($script:App.Version)" `
        -Font $script:Fonts.Base -Color $script:Colors.TextMuted -X 24 -Y 0 -W 500 -H $s.Height
})
$form.Controls.Add($titleBar)

$titleBar.Add_MouseDown($script:DragStart)
$titleBar.Add_MouseMove($script:DragMove)
$titleBar.Add_MouseUp($script:DragStop)
$form.Add_MouseMove($script:DragMove)
$form.Add_MouseUp($script:DragStop)

$script:WinBtnPaint = {
    param($s, $e)
    $st = $s.Tag
    if ($st.Hover) {
        $fill = if ($st.Kind -eq 'close') { $script:Colors.Close } else { $script:Colors.GhostHover }
        Invoke-RoundedFill -Graphics $e.Graphics -X 0 -Y 0 -W ($s.Width - 1) -H ($s.Height - 1) -Fill $fill -R 8
    }
    $fore = if ($st.Hover -and $st.Kind -eq 'close') { [System.Drawing.Color]::White } else { $script:Colors.TextMuted }
    $pen = [System.Drawing.Pen]::new($fore, 1.4)
    $e.Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $cx = [int]($s.Width / 2)
    $cy = [int]($s.Height / 2)
    if ($st.Kind -eq 'close') {
        $e.Graphics.DrawLine($pen, ($cx - 5), ($cy - 5), ($cx + 5), ($cy + 5))
        $e.Graphics.DrawLine($pen, ($cx + 5), ($cy - 5), ($cx - 5), ($cy + 5))
    } else {
        $e.Graphics.DrawLine($pen, ($cx - 5), $cy, ($cx + 5), $cy)
    }
    $pen.Dispose()
}

function New-WindowButton {
    param([string]$Kind, [int]$X)
    $b = [System.Windows.Forms.Panel]::new()
    $b.Location = [System.Drawing.Point]::new($X, 7)
    $b.Size = [System.Drawing.Size]::new(30, 30)
    $b.BackColor = [System.Drawing.Color]::White
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    $b.Tag = @{ Kind = $Kind; Hover = $false }
    $b.Add_Paint($script:WinBtnPaint)
    $b.Add_MouseEnter({ $this.Tag.Hover = $true; $this.Invalidate() })
    $b.Add_MouseLeave({ $this.Tag.Hover = $false; $this.Invalidate() })
    $titleBar.Controls.Add($b)
    return $b
}

$btnMin = New-WindowButton -Kind 'min' -X 714
$btnClose = New-WindowButton -Kind 'close' -X 752
$btnMin.Add_Click({ $form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized })
$btnClose.Add_Click({ $form.Close() })

$form.Add_KeyDown({
    param($s, $e)
    if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $form.Close() }
})

# ---------------------------------------------------------------- HEADER ---
$header = [System.Windows.Forms.Panel]::new()
$header.Location = [System.Drawing.Point]::new(260, 44)
$header.Size = [System.Drawing.Size]::new(800, 72)
$header.BackColor = [System.Drawing.Color]::White
$header.Tag = @{ Title = ""; Sub = "" }
$header.Add_Paint({
    param($s, $e)
    $st = $s.Tag
    Invoke-DrawText -Graphics $e.Graphics -Text $st.Title -Font $script:Fonts.PageTitle `
        -Color $script:Colors.TextDark -X 24 -Y 12 -W 740 -H 26
    Invoke-DrawText -Graphics $e.Graphics -Text $st.Sub -Font $script:Fonts.CardSub `
        -Color $script:Colors.TextMuted -X 25 -Y 40 -W 740 -H 18
    $pen = [System.Drawing.Pen]::new($script:Colors.CardBorder, 1)
    $e.Graphics.DrawLine($pen, 0, ($s.Height - 1), $s.Width, ($s.Height - 1))
    $pen.Dispose()
})
$form.Controls.Add($header)

# --------------------------------------------------- MESSAGES (console) ----
# Pas de journal dans la fenêtre : les messages détaillés vont dans la console du lanceur ;
# la progression s'affiche dans la fenêtre et les erreurs bloquantes en boîte de dialogue.
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $couleur = switch ($Level) { "OK" { 'Green' } "WARN" { 'Yellow' } "ERROR" { 'Red' } default { 'Gray' } }
    Write-Host ("{0}  {1,-5}  {2}" -f (Get-Date -Format "HH:mm:ss"), $Level, $Message) -ForegroundColor $couleur
    [System.Windows.Forms.Application]::DoEvents()
}

function Show-Erreur {
    param([string]$Message)
    [void][System.Windows.Forms.MessageBox]::Show($form, $Message, $script:App.Title,
        [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
}

# ============================================================================
#  PAGES ET NAVIGATION
#  Dimensions utiles dans une page : carte pleine largeur $CW, marge interne $CL,
#  deux colonnes de champs $COLW à X = $CL et X = $COL2.
# ============================================================================
$CW = 736
$CL = 24
$COLW = 330
$COL2 = 382

function New-Page {
    $page = [System.Windows.Forms.Panel]::new()
    $page.Location = [System.Drawing.Point]::new(260, 116)
    $page.Size = [System.Drawing.Size]::new(800, 674)
    $page.BackColor = $C.Canvas
    $page.Visible = $false
    $form.Controls.Add($page)

    $scroll = [System.Windows.Forms.Panel]::new()
    $scroll.Location = [System.Drawing.Point]::new(0, 0)
    $scroll.Size = [System.Drawing.Size]::new(800, 614)
    $scroll.BackColor = $C.Canvas
    $scroll.AutoScroll = $true
    $page.Controls.Add($scroll)

    $bar = [System.Windows.Forms.Panel]::new()
    $bar.Location = [System.Drawing.Point]::new(0, 614)
    $bar.Size = [System.Drawing.Size]::new(800, 60)
    $bar.BackColor = [System.Drawing.Color]::White
    $bar.Add_Paint({
        param($s, $e)
        $pen = [System.Drawing.Pen]::new($script:Colors.CardBorder, 1)
        $e.Graphics.DrawLine($pen, 0, 0, $s.Width, 0)
        $pen.Dispose()
    })
    $page.Controls.Add($bar)

    return @{ Page = $page; Scroll = $scroll; Bar = $bar }
}

# Pages déclarées par Add-Step : index -> @{ Obj; Title; Sub }
$script:PageMeta = @{}
# Pages accessibles sans connexion (par défaut : la page 1 seulement)
$script:OpenPages = @(1)

function Add-Step {
    param([int]$Index, [string]$NavTitle, [string]$NavSub, [string]$PageTitle, [string]$PageSub)
    $obj = New-Page
    $script:PageMeta[$Index] = @{ Obj = $obj; Title = $PageTitle; Sub = $PageSub }
    New-NavItem -Index $Index -Title "$Index · $NavTitle" -Sub $NavSub | Out-Null
    return $obj
}

function Test-PageLocked {
    param([int]$Index)
    return (($script:OpenPages -notcontains $Index) -and -not $script:Unlocked)
}

function Show-PageCore {
    param([int]$Index)
    $script:CurrentPage = $Index
    foreach ($k in $script:PageMeta.Keys) {
        $script:PageMeta[$k].Obj.Page.Visible = ($k -eq $Index)
    }
    $header.Tag.Title = $script:PageMeta[$Index].Title
    $header.Tag.Sub = $script:PageMeta[$Index].Sub
    $header.Invalidate()
    foreach ($n in $script:NavItems) { $n.Invalidate() }
}

function Select-Page {
    param([int]$Index)
    if (-not $script:PageMeta.ContainsKey($Index)) { return }
    if (Test-PageLocked $Index) {
        Write-Log "Étape $Index verrouillée : connectez-vous d'abord." "WARN"
        return
    }
    Show-PageCore $Index
}

# Met à jour le bloc statut et déverrouille / reverrouille les étapes.
function Set-ConnectionState {
    param([bool]$Connected, [string]$Tenant = '')
    $script:IsConnected = $Connected
    $script:Unlocked = $Connected
    $statusBlock.Tag.Connected = $Connected
    $statusBlock.Tag.Tenant = if ($Connected) { if ($Tenant) { $Tenant } else { "Tenant du compte connecté" } } else { "Aucun tenant" }
    $statusBlock.Invalidate()
    if (-not $Connected -and (Test-PageLocked $script:CurrentPage)) {
        Show-PageCore ($script:OpenPages | Select-Object -First 1)
    }
    foreach ($n in $script:NavItems) { $n.Invalidate() }
}

# Indicateur « Connecté » de la barre latérale, sans déverrouiller la page Résultat
function Set-StatutConnexion {
    param([string]$Libelle)
    $statusBlock.Tag.Connected = $true
    $statusBlock.Tag.Tenant = $Libelle
    $statusBlock.Invalidate()
    [System.Windows.Forms.Application]::DoEvents()
}

# ============================================================================
#  ===================  A PERSONNALISER (logique du script)  =================
# ============================================================================
function New-Texte {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string]$Text, $Font = $null, $Color = $null)
    $lbl = [System.Windows.Forms.Label]::new()
    $lbl.Text = $Text
    $lbl.Font = if ($null -ne $Font) { $Font } else { $F.Base }
    $lbl.ForeColor = if ($null -ne $Color) { $Color } else { $C.TextDark }
    $lbl.BackColor = $C.Card
    $lbl.AutoSize = $false
    $lbl.Location = [System.Drawing.Point]::new($X, $Y)
    $lbl.Size = [System.Drawing.Size]::new($W, $H)
    $Parent.Controls.Add($lbl)
    return $lbl
}

$script:Resultat = $null

$p1 = Add-Step -Index 1 -NavTitle "Réglages" -NavSub "Options et connexion" `
    -PageTitle "Licences payées pour des fantômes" `
    -PageSub "Repérez les licences attribuées à des comptes bloqués ou inactifs depuis 90 jours, et leur coût."
$p2 = Add-Step -Index 2 -NavTitle "Résultat" -NavSub "Synthèse et rapport" `
    -PageTitle "Résultat de l'analyse" -PageSub "Synthèse des montants ; le détail compte par compte est dans le rapport."

# --- Page 1 : réglages
$cardOrg = New-Card -Parent $p1.Scroll -X 24 -Y 20 -W $CW -H 128 `
    -Title "Votre organisation" -Subtitle "Les associations bénéficient de tarifs Microsoft spécifiques."
$chkAssociation = New-Check -Parent $cardOrg -X $CL -Y 68 -W 680 -Text "Mon organisation est une association (offres Microsoft pour les organismes à but non lucratif)"
New-Texte -Parent $cardOrg -X ($CL + 18) -Y 92 -W 660 -H 30 -Font $F.CardSub -Color $C.TextMuted `
    -Text "Business Basic est alors compté gratuit (subvention, jusqu'à 300 utilisateurs), Business Standard et Premium au tarif associatif." | Out-Null

$cardRapport = New-Card -Parent $p1.Scroll -X 24 -Y 164 -W $CW -H 118 `
    -Title "Rapport" -Subtitle "Le rapport HTML sera enregistré dans ce dossier."
$txtDossier = New-TextField -Parent $cardRapport -X $CL -Y 64 -W 520 -Label "Dossier du rapport" `
    -Value ([Environment]::GetFolderPath('MyDocuments'))
$btnParcourir = New-Pill -Parent $cardRapport -Text "Parcourir…" -X 560 -Y 83 -W 150 -H 34 -Kind 'ghost' -BackColor $C.Card -Font $F.PillSmall
$btnParcourir.Add_Click({
    $dialogue = [System.Windows.Forms.FolderBrowserDialog]::new()
    $dialogue.Description = "Choisissez le dossier du rapport"
    if (Test-Path -LiteralPath $txtDossier.Text) { $dialogue.SelectedPath = $txtDossier.Text }
    if ($dialogue.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) { $txtDossier.Text = $dialogue.SelectedPath }
    $dialogue.Dispose()
})

$cardInfo = New-Card -Parent $p1.Scroll -X 24 -Y 298 -W $CW -H 150 `
    -Title "Avant de commencer" -Subtitle "Lecture seule : rien n'est modifié dans votre Microsoft 365."
New-Texte -Parent $cardInfo -X $CL -Y 66 -W 690 -H 78 -Font $F.Base -Color $C.TextDark -Text (
    "•  Connectez-vous avec un compte administrateur, ou au moins « Lecteur général ».`r`n" +
    "•  Une fenêtre de connexion Microsoft va s'ouvrir. Si une demande d'autorisation s'affiche, NE cochez PAS " +
    "« Consentir au nom de votre organisation » : votre accord personnel suffit.`r`n" +
    "•  L'analyse prend de quelques secondes à quelques minutes selon le nombre de comptes.") | Out-Null

# Progression (barre du bas de la page 1)
$lblEtape = [System.Windows.Forms.Label]::new()
$lblEtape.Text = "Prêt."
$lblEtape.Font = $F.Label
$lblEtape.ForeColor = $C.TextMuted
$lblEtape.BackColor = [System.Drawing.Color]::White
$lblEtape.Location = [System.Drawing.Point]::new(24, 8)
$lblEtape.Size = [System.Drawing.Size]::new(500, 18)
$p1.Bar.Controls.Add($lblEtape)
$barre = [System.Windows.Forms.ProgressBar]::new()
$barre.Location = [System.Drawing.Point]::new(24, 30)
$barre.Size = [System.Drawing.Size]::new(500, 14)
$barre.Minimum = 0
$barre.Maximum = 100
$p1.Bar.Controls.Add($barre)

function Set-Progression {
    param([int]$Valeur, [string]$Texte)
    $barre.Value = [Math]::Max(0, [Math]::Min(100, $Valeur))
    $lblEtape.Text = $Texte
    [System.Windows.Forms.Application]::DoEvents()
}

$btnAnalyser = New-Pill -Parent $p1.Bar -Text "Se connecter et analyser" -X 552 -Y 11 -W 224 -H 38 -Kind 'primary'

# --- Page 2 : résultat
$cardSynthese = New-Card -Parent $p2.Scroll -X 24 -Y 20 -W $CW -H 316 `
    -Title "Synthèse" -Subtitle "Prix publics Microsoft France, HT, engagement annuel."
$lblTotal = New-Texte -Parent $cardSynthese -X $CL -Y 70 -W 690 -H 30 -Font $F.PageTitle -Color $C.TextDark -Text ""
$lblTotalAn = New-Texte -Parent $cardSynthese -X $CL -Y 100 -W 690 -H 20 -Font $F.CardSub -Color $C.TextMuted -Text ""
$lblFantomes = New-Texte -Parent $cardSynthese -X $CL -Y 134 -W 690 -H 22 -Font $F.Input -Text ""
$lblConvertir = New-Texte -Parent $cardSynthese -X ($CL + 18) -Y 158 -W 672 -H 22 -Font $F.Base -Color $C.TextMuted -Text ""
$lblLibres = New-Texte -Parent $cardSynthese -X $CL -Y 184 -W 690 -H 22 -Font $F.Input -Text ""
$lblGratuites = New-Texte -Parent $cardSynthese -X $CL -Y 210 -W 690 -H 22 -Font $F.Input -Text ""
$lblSource = New-Texte -Parent $cardSynthese -X $CL -Y 240 -W 690 -H 70 -Font $F.CardSub -Color $C.TextMuted -Text ""


function Export-ResultatCsv {
    param([object[]]$Lignes, [string]$CheminRapport)
    $dialogue = [System.Windows.Forms.SaveFileDialog]::new()
    $dialogue.Title = 'Exporter en CSV'
    $dialogue.Filter = 'Fichier CSV pour Excel (*.csv)|*.csv'
    $dialogue.InitialDirectory = Split-Path -Path $CheminRapport -Parent
    $dialogue.FileName = [System.IO.Path]::ChangeExtension((Split-Path -Path $CheminRapport -Leaf), '.csv')
    try {
        if ($dialogue.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
            # Séparateur « ; » et UTF-8 avec BOM : ouverture directe dans Excel en français
            $Lignes | Export-Csv -LiteralPath $dialogue.FileName -Delimiter ';' -NoTypeInformation -Encoding utf8BOM
            Start-Process -FilePath 'explorer.exe' -ArgumentList "/select,`"$($dialogue.FileName)`""
        }
    } catch {
        Show-Erreur "L'export CSV a échoué :`r`n`r`n$($_.Exception.Message)"
    } finally {
        $dialogue.Dispose()
    }
}

$btnOuvrir = New-Pill -Parent $p2.Bar -Text "Ouvrir le rapport HTML" -X 552 -Y 11 -W 224 -H 38 -Kind 'primary'
$btnCsv = New-Pill -Parent $p2.Bar -Text "Exporter en CSV" -X 334 -Y 11 -W 204 -H 38 -Kind 'ghost'
$btnOuvrir.Add_Click({
    if ($script:Resultat -and (Test-Path -LiteralPath $script:Resultat.Chemin)) { Invoke-Item -LiteralPath $script:Resultat.Chemin }
})
$btnCsv.Add_Click({
    if ($script:Resultat) { Export-ResultatCsv -Lignes $script:Resultat.LignesCsv -CheminRapport $script:Resultat.Chemin }
})

function Show-Resultat {
    param($R)
    $lblTotal.Text = "$(Format-Euro $R.Total) gaspillés par mois"
    $lblTotalAn.Text = "soit $(Format-Euro ($R.Total * 12)) par an"
    $lblFantomes.Text = "•  $($R.NbFantomes) compte(s) fantôme(s) licencié(s) : $(Format-Euro $R.CoutFantomes) par mois"
    $lblConvertir.Text = if ($R.NbAConvertir -gt 0) { "dont $($R.NbAConvertir) boîte(s) à convertir en boîte partagée : $(Format-Euro $R.CoutAConvertir) par mois" } else { "" }
    $lblLibres.Text = "•  $($R.NbLibres) licence(s) payée(s) non attribuée(s) : $(Format-Euro $R.CoutLibres) par mois"
    $lblGratuites.Text = if ($R.Associatif) { "•  Licences gratuites (subvention) : $($R.GratuitesFantomes) attribuée(s) à des fantômes, sur $($R.GratuitesAttribuees) attribuées et $($R.GratuitesTotal) obtenues" } else { "" }
    $source = if ($R.Mode -eq 'Connexions') { "Activité mesurée par la dernière connexion Microsoft Entra ID." } else { "Activité mesurée par le rapport d'activité Microsoft 365 (180 jours), faute de licence Entra ID P1." }
    if ($R.Anonymise) {
        $source += " ATTENTION : le rapport d'activité masque les noms des utilisateurs, seuls les comptes bloqués sont comptés (voir le rapport)."
    }
    if ($R.BoitesAnonymisees) {
        $source += " ATTENTION : le rapport des boîtes aux lettres masque les noms, les boîtes partagées sous licence peuvent apparaître comme comptes bloqués (voir le rapport)."
    }
    if ($R.Anonymise -or $R.BoitesAnonymisees) {
        $lblSource.ForeColor = $C.Error
    } else {
        $lblSource.ForeColor = $C.TextMuted
    }
    $lblSource.Text = $source
}

$btnAnalyser.Add_Click({
    $btnAnalyser.Enabled = $false
    $chkAssociation.Enabled = $false
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        $dossier = $txtDossier.Text.Trim()
        if (-not $dossier) { $dossier = [Environment]::GetFolderPath('MyDocuments'); $txtDossier.Text = $dossier }

        Set-Progression 5 'Connexion à Microsoft 365'
        Write-Log "Connexion à Microsoft 365 : cette fenêtre se réduit le temps de la connexion Microsoft, puis revient."
        Write-Log "Si une demande d'autorisation s'affiche, NE cochez PAS « Consentir au nom de votre organisation » : votre accord personnel suffit." "WARN"
        if (Get-MgContext -ErrorAction SilentlyContinue) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized   # la fenêtre Microsoft passe au premier plan
        [System.Windows.Forms.Application]::DoEvents()
        try {
            Connect-MgGraph -Scopes @('User.Read.All', 'AuditLog.Read.All', 'Organization.Read.All', 'Reports.Read.All') -NoWelcome -ContextScope Process -ErrorAction Stop
        } finally {
            $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
            $form.Activate()
        }
        Write-Log "Connecté." "OK"
        $contexte = Get-MgContext -ErrorAction SilentlyContinue
        Set-StatutConnexion -Libelle $(if ($contexte -and $contexte.Account) { [string]$contexte.Account } else { 'Microsoft 365' })

        $script:Resultat = Invoke-AnalyseLicences -Association $chkAssociation.Checked -DossierRapport $dossier
        Set-Progression 100 'Analyse terminée'
        Write-Log "Rapport enregistré : $($script:Resultat.Chemin)" "OK"
        if ($script:Resultat.NbGratuitsEcartes -gt 0) {
            Write-Log "$($script:Resultat.NbGratuitsEcartes) compte(s) ne portant que des licences gratuites ont été écartés." "INFO"
        }
        Set-ConnectionState -Connected $true -Tenant $script:Resultat.Tenant
        Show-Resultat -R $script:Resultat
        Select-Page 2
    } catch {
        Set-Progression 0 'Échec'
        Write-Log "Échec : $($_.Exception.Message)" "ERROR"
        if ($_.ErrorDetails) { Write-Log "$($_.ErrorDetails)" "ERROR" }
        Show-Erreur "L'analyse n'a pas pu aboutir :`r`n`r`n$($_.Exception.Message)"
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        $btnAnalyser.Enabled = $true
        $chkAssociation.Enabled = $true
    }
})

# ============================================================================
#  DEMARRAGE
# ============================================================================
$form.Add_Shown({
    $form.Activate()
    Write-Log "Prêt. Choisissez vos réglages puis cliquez sur « Se connecter et analyser »."
})

$form.Add_FormClosing({
    if (Get-MgContext -ErrorAction SilentlyContinue) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
})

Show-PageCore 1
[void]$form.ShowDialog()
