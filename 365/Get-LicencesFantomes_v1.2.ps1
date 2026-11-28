#Requires -Version 7.2
<#
.SYNOPSIS
    Licences Microsoft 365 payées pour des « fantômes » : comptes bloqués ou inactifs,
    licences non attribuées, et coût mensuel gaspillé, dans un rapport HTML.

.DESCRIPTION
    Script en LECTURE SEULE : il ne modifie rien dans le tenant.

    Il liste les comptes qui ont au moins une licence et qui sont :
      - bloqués (connexion désactivée) ;
      - inactifs depuis plus de N jours (90 par défaut) ;
      - jamais connectés alors qu'ils ont été créés il y a plus de N jours.
    Il ajoute les licences achetées mais non attribuées, puis valorise le tout au prix public
    Microsoft France (HT, engagement annuel). Les comptes créés il y a moins de N jours et
    jamais connectés sont signalés à part, sans être comptés dans le gaspillage.

    Dernière activité :
      - tenant avec Microsoft Entra ID P1 (inclus dans Business Premium, Microsoft 365 E3/E5) :
        date de dernière connexion réussie (signInActivity) ;
      - sans P1 : repli automatique sur le rapport d'activité Microsoft 365 (180 derniers jours :
        Exchange, OneDrive, SharePoint, Teams...).

    Associations : avec -Association, Business Basic est compté comme subvention gratuite
    (jusqu'à 300 utilisateurs), Business Standard et Business Premium au tarif associatif.
    Le rapport indique combien de licences gratuites sont occupées par des fantômes.

.PARAMETER JoursInactivite
    Nombre de jours sans activité au-delà duquel un compte est considéré comme inactif (90 par défaut).

.PARAMETER Association
    Le tenant est celui d'une association bénéficiant des offres Microsoft pour les organismes
    à but non lucratif. Le script ne peut pas le lire dans le tenant : c'est ce paramètre qui l'indique.

.PARAMETER PrixLicences
    Prix à ajouter ou à remplacer, en € HT par utilisateur et par mois, indexés par le code
    de la licence (SkuPartNumber, affiché dans le rapport).
    Exemple : -PrixLicences @{ 'SPB' = 17.50; 'Microsoft_365_Copilot' = 28.10 }

.PARAMETER DossierRapport
    Dossier où écrire le rapport HTML (Documents\RapportLicences par défaut).

.PARAMETER TenantId
    Identifiant ou domaine du tenant à analyser (facultatif).

.PARAMETER SansOuvrir
    N'ouvre pas le rapport dans le navigateur à la fin.

.EXAMPLE
    .\Get-LicencesFantomes_v1.2.ps1

.EXAMPLE
    .\Get-LicencesFantomes_v1.2.ps1 -JoursInactivite 60 -Association

.NOTES
    Version   : 1.2 – 2026-11-28
    Auteur    : Jesto Informatique – www.jesto.fr
    Prérequis : PowerShell 7.2 ou plus. Aucun droit administrateur sur le PC.
                Module Microsoft.Graph.Authentication (installé automatiquement pour l'utilisateur courant).
                Compte Microsoft 365 avec le rôle Lecteur général (Global Reader) au minimum.
    Permissions Microsoft Graph demandées (déléguées, lecture seule) :
                User.Read.All, AuditLog.Read.All, Organization.Read.All, Reports.Read.All
    Prix      : tarifs publics Microsoft France, € HT par utilisateur et par mois, engagement annuel,
                relevés sur microsoft.com/fr-fr le 28/11/2026. Vos prix réels peuvent différer
                (revendeur, remise, engagement mensuel) : ajustez-les avec -PrixLicences.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)]
    [int]$JoursInactivite = 90,

    [switch]$Association,

    [hashtable]$PrixLicences = @{},

    [string]$DossierRapport = (Join-Path -Path ([Environment]::GetFolderPath('MyDocuments')) -ChildPath 'RapportLicences'),

    [string]$TenantId,

    [switch]$SansOuvrir
)

$ErrorActionPreference = 'Stop'
$VersionScript = '1.2'
$DateReleveTarifs = '28/11/2026'
$CultureFr = [System.Globalization.CultureInfo]::GetCultureInfo('fr-FR')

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
}

# Licences gratuites ou d'essai (coût nul, non associatives)
$SkusGratuits = @(
    'FLOW_FREE'                # Microsoft Power Automate Free
    'PHONESYSTEM_VIRTUALUSER'  # Microsoft Teams Phone Resource Account
    'NONPROFIT_PORTAL'         # Nonprofit Portal
    'POWER_BI_STANDARD'        # Microsoft Fabric (Free)
    'POWERAPPS_VIRAL'          # Microsoft Power Apps Plan 2 Trial
    'CCIBOTS_PRIVPREV_VIRAL'   # Microsoft Copilot Studio Viral Trial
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
        if ((Get-PSRepository -Name 'PSGallery' -ErrorAction SilentlyContinue).InstallationPolicy -ne 'Trusted') {
            Set-PSRepository -Name 'PSGallery' -InstallationPolicy Trusted
        }
        Install-Module -Name $Name -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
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

# ---------------------------------------------------------------------------------------------
# Connexion
# ---------------------------------------------------------------------------------------------
Confirm-Module -Name 'Microsoft.Graph.Authentication'

Write-Host ''
Write-Host 'Connexion à Microsoft 365 (lecture seule).' -ForegroundColor Cyan
Write-Host "Si une fenêtre de consentement s'affiche, NE COCHEZ PAS « Consentir au nom de votre organisation » :" -ForegroundColor Yellow
Write-Host "votre consentement personnel suffit pour ce script, et cocher la case donnerait ces droits de lecture" -ForegroundColor Yellow
Write-Host "à l'application « Microsoft Graph Command Line Tools » pour tous les comptes du tenant." -ForegroundColor Yellow
Write-Host ''

$parametresConnexion = @{
    Scopes       = @('User.Read.All', 'AuditLog.Read.All', 'Organization.Read.All', 'Reports.Read.All')
    NoWelcome    = $true
    ContextScope = 'Process'
}
if ($TenantId) { $parametresConnexion['TenantId'] = $TenantId }

try {
    Connect-MgGraph @parametresConnexion

    # -----------------------------------------------------------------------------------------
    # Collecte
    # -----------------------------------------------------------------------------------------
    $organisation = (Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization' -OutputType Hashtable)['value'][0]
    $nomTenant = [string]$organisation['displayName']
    Write-Host "Tenant : $nomTenant" -ForegroundColor Cyan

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
        Write-Host 'Table des noms de licences indisponible : les codes techniques seront affichés.' -ForegroundColor DarkYellow
    }

    # Abonnements et prix applicables
    Write-Host 'Lecture des abonnements...' -ForegroundColor Cyan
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
            $prix = [double]$PrixLicences[$code]; $sourcePrix = 'Paramètre -PrixLicences'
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
    Write-Host 'Lecture des comptes...' -ForegroundColor Cyan
    $champs = 'id,displayName,userPrincipalName,accountEnabled,createdDateTime,userType,assignedLicenses,licenseAssignmentStates'
    $modeActivite = 'Connexions'
    try {
        $utilisateurs = Invoke-GraphCollection -Uri "https://graph.microsoft.com/v1.0/users?`$select=$champs,signInActivity&`$top=120"
    } catch {
        $detailErreur = [string]$_.Exception.Message + ' ' + [string]$_.ErrorDetails
        if ($detailErreur -match 'Premium|NonPremium') {
            Write-Host "Pas de licence Microsoft Entra ID P1 : repli sur le rapport d'activité Microsoft 365." -ForegroundColor DarkYellow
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
        Write-Host "Lecture du rapport d'activité Microsoft 365 (180 jours)..." -ForegroundColor Cyan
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

    # Boîtes partagées et ressources licenciées (rapport d'utilisation des boîtes aux lettres)
    $boitesPartagees = @{}
    $noteBoites = ''
    try {
        $lignesBoites = Get-RapportGraph -Rapport "getMailboxUsageDetail(period='D7')"
        foreach ($ligne in $lignesBoites) {
            $type = [string]$ligne.'Recipient Type'
            if ($type -in @('Shared', 'Room', 'Equipment')) {
                $octets = 0.0
                [double]::TryParse([string]$ligne.'Storage Used (Byte)', [System.Globalization.NumberStyles]::Any, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$octets) | Out-Null
                $boitesPartagees[([string]$ligne.'User Principal Name').ToLowerInvariant()] = [pscustomobject]@{
                    Type    = $type
                    TailleGo = [math]::Round($octets / 1GB, 1)
                    Archive = ([string]$ligne.'Has Archive' -eq 'True')
                }
            }
        }
    } catch {
        $noteBoites = "Le rapport d'utilisation des boîtes aux lettres n'a pas pu être lu : les boîtes partagées licenciées ne sont pas distinguées."
    }

    # -----------------------------------------------------------------------------------------
    # Analyse
    # -----------------------------------------------------------------------------------------
    $maintenant = (Get-Date).ToUniversalTime()
    $limite = $maintenant.AddDays(-$JoursInactivite)
    $libelleSansActivite = if ($modeActivite -eq 'Connexions') { 'Jamais connecté' } else { 'Aucune activité sur 180 jours' }
    $libelles = @{
        Bloque               = 'Compte bloqué'
        Inactif              = "Inactif depuis plus de $JoursInactivite jours"
        JamaisConnecte       = $libelleSansActivite
        RecentJamaisConnecte = "Créé il y a moins de $JoursInactivite jours, jamais connecté"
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
        if ($modeActivite -eq 'Connexions') {
            $connexions = $utilisateur['signInActivity']
            if ($connexions) {
                $derniere = ConvertTo-DateUtc -Valeur $connexions['lastSuccessfulSignInDateTime']
                if (-not $derniere) {
                    $derniere = Get-DatePlusRecente -Dates @(
                        (ConvertTo-DateUtc -Valeur $connexions['lastSignInDateTime']),
                        (ConvertTo-DateUtc -Valeur $connexions['lastNonInteractiveSignInDateTime'])
                    )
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
        }
    }
    $comptes = @($comptes)

    $statutsFantomes = @('Bloque', 'Inactif', 'JamaisConnecte')
    $fantomes = @($comptes | Where-Object { $_.Statut -in $statutsFantomes } | Sort-Object -Property Cout -Descending)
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

    # Comptes fantômes
    [void]$html.Append("<h2>Comptes fantômes ($($fantomes.Count))</h2>`n")
    if ($fantomes.Count -eq 0) {
        [void]$html.Append("<p>Aucun compte bloqué ou inactif ne porte de licence.</p>`n")
    } else {
        [void]$html.Append("<div class=`"table-wrap`"><table><thead><tr><th>Nom</th><th>Compte</th><th>Situation</th><th>Dernière activité</th><th>Licences</th><th>Attribution</th><th class=`"num`">Coût / mois</th></tr></thead><tbody>`n")
        foreach ($compte in $fantomes) {
            $listeLicences = ($compte.Licences | ForEach-Object {
                $texte = Get-TexteHtml $_.Nom
                if ($_.Gratuit) { $texte += ' <span class="muted">(gratuite)</span>' } elseif ($null -eq $_.Prix) { $texte += ' <span class="muted">(prix inconnu)</span>' }
                $texte
            }) -join '<br>'
            $derniereTexte = if ($compte.Derniere) { "$(Format-Date $compte.Derniere) <span class=`"muted`">($($compte.Jours) j)</span>" } else { '—' }
            $attribution = if ($compte.ParGroupe) { 'Par groupe <span class="muted">(retirer du groupe)</span>' } else { 'Directe' }
            $cout = (Format-Euro $compte.Cout) + $(if ($compte.PrixInconnu) { ' <span class="muted">+ ?</span>' } else { '' })
            [void]$html.Append("<tr><td>$(Get-TexteHtml $compte.Nom)</td><td>$(Get-TexteHtml $compte.Upn)</td><td>$(Get-TexteHtml $libelles[$compte.Statut])</td><td>$derniereTexte</td><td>$listeLicences</td><td>$attribution</td><td class=`"num`">$cout</td></tr>`n")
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
    [void]$html.Append("<li>Les prix utilisés sont les tarifs publics Microsoft France (HT, engagement annuel, relevé du $DateReleveTarifs). Vos prix réels peuvent différer : relancez le script avec le paramètre <code>-PrixLicences</code> pour les ajuster.</li>`n")
    if ($licencesSansPrix.Count -gt 0) {
        $codes = ($licencesSansPrix | ForEach-Object { Get-TexteHtml $_.Code }) -join ', '
        [void]$html.Append("<li>Licences portées par des fantômes sans prix connu, non comptées dans les montants : $codes.</li>`n")
    }
    if ($Association) {
        [void]$html.Append("<li>Tarifs associatifs appliqués à Business Basic (subvention gratuite jusqu’à 300 utilisateurs), Business Standard et Business Premium, à la demande (paramètre <code>-Association</code>) : Microsoft ne permet pas de lire le tarif d’un abonnement dans le tenant.</li>`n")
    }
    if ($noteBoites) { [void]$html.Append("<li>$(Get-TexteHtml $noteBoites)</li>`n") }
    [void]$html.Append("<li>Script en lecture seule : rien n’a été modifié dans le tenant.</li>`n</ul>`n")

    [void]$html.Append("</main>`n<footer class=`"jesto-footer`"><div class=`"in`"><img src=`"$logo`" alt=`"`"><span class=`"brand`">Jesto Informatique</span><span class=`"right`">www.jesto.fr – version $VersionScript</span></div></footer>`n</body>`n</html>`n")

    if (-not (Test-Path -LiteralPath $DossierRapport)) { New-Item -Path $DossierRapport -ItemType Directory -Force | Out-Null }
    $nomFichierTenant = ($nomTenant -replace '[^\w\-]', '_')
    $cheminRapport = Join-Path -Path $DossierRapport -ChildPath ('Licences-fantomes_{0}_{1}.html' -f $nomFichierTenant, (Get-Date).ToString('yyyyMMdd-HHmm'))
    Set-Content -LiteralPath $cheminRapport -Value $html.ToString() -Encoding utf8

    # -----------------------------------------------------------------------------------------
    # Résumé console
    # -----------------------------------------------------------------------------------------
    Write-Host ''
    Write-Host '==================== LICENCES PAYEES POUR DES FANTOMES ====================' -ForegroundColor Cyan
    Write-Host ("Tenant                   : {0}" -f $nomTenant)
    Write-Host ("Source d'activite        : {0}" -f $(if ($modeActivite -eq 'Connexions') { 'connexions Entra ID' } else { "rapport d'activite 180 j" }))
    Write-Host ("Comptes fantomes         : {0}  ->  {1} / mois" -f $fantomes.Count, (Format-Euro $coutFantomes))
    Write-Host ("Licences non attribuees  : {0}  ->  {1} / mois" -f (($nonAttribuees | Measure-Object -Property Libres -Sum).Sum + 0), (Format-Euro $coutNonAttribuees))
    Write-Host ("TOTAL gaspille           : {0} / mois  ({1} / an)" -f (Format-Euro $coutTotal), (Format-Euro ($coutTotal * 12))) -ForegroundColor Yellow
    if ($skusAssociatifs.Count -gt 0) {
        Write-Host ("Licences gratuites       : {0} obtenues, {1} attribuees, dont {2} a des fantomes" -f $gratuitesTotal, $gratuitesAttribuees, $gratuitesFantomes)
    }
    if ($rapportAnonymise) { Write-Host "ATTENTION : rapport d'activite anonymise, seuls les comptes bloques sont comptes." -ForegroundColor Red }
    Write-Host ("Rapport                  : {0}" -f $cheminRapport)
    Write-Host '===========================================================================' -ForegroundColor Cyan

    if (-not $SansOuvrir) { Invoke-Item -LiteralPath $cheminRapport }
} catch {
    Write-Host "[ERREUR] $($_.Exception.Message)" -ForegroundColor Red
    if ($_.ErrorDetails) { Write-Host $_.ErrorDetails -ForegroundColor DarkRed }
    exit 1
} finally {
    if (Get-MgContext -ErrorAction SilentlyContinue) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
}
