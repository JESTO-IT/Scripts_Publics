<#
.SYNOPSIS
    SMTP AUTH en authentification de base : inventaire avant la désactivation par Microsoft
    (fin décembre 2026). Qui envoie encore des mails avec un identifiant et un mot de passe,
    depuis quelle adresse IP, avec quel client, et quelle solution pour chacun.

.DESCRIPTION
    Interface graphique, sans paramètre (lancement par double-clic via Lanceur-Scripts-JESTO.cmd).
    Script en LECTURE SEULE : il ne modifie rien.

    Contrôles :
      - réglage SMTP AUTH du tenant (Get-TransportConfig) et des boîtes (Get-EXOCASMailbox) ;
      - paramètres de sécurité par défaut (Entra) ;
      - connexions SMTP AUTH des 30 derniers jours : compte, adresse IP, pays, user agent, succès ou échec
          . avec Microsoft Entra ID P1 : journaux de connexion Entra (type de client « Authenticated SMTP ») ;
          . sans P1 : journal d'audit Purview (connexions au user agent « BAV2ROPC », authentification
            par mot de passe héritée, aujourd'hui presque uniquement SMTP AUTH dans Exchange Online) ;
      - échecs en série (pulvérisation de mots de passe), depuis l'étranger quand le pays est connu ;
      - comptes qui envoient en SMTP AUTH et qui sont exclus d'une stratégie d'accès conditionnel
        bloquant l'authentification héritée ou imposant la MFA (P1) ;
      - connecteurs entrants existants, relais et partenaires (Get-InboundConnector) ;
      - état de Reject Direct Send (Get-OrganizationConfig) : tant qu'il est désactivé, n'importe qui peut
        envoyer à vos boîtes des mails anonymes qui se font passer pour vos adresses internes ;
      - une piste de solution par expéditeur : OAuth, connecteur sur IP fixe ou certificat, High Volume
        Email, relais ou service d'envoi. Direct Send n'est jamais conseillé.
    Résultat : rapport HTML daté, exportable en CSV.

.NOTES
    Version   : 1.3 – 2026-12-03
    Auteur    : Jesto Informatique – www.jesto.fr
    Prérequis : Windows, PowerShell 7.6 ou plus. Aucun droit administrateur sur le PC.
                Module ExchangeOnlineManagement (installé automatiquement pour l'utilisateur courant ;
                la galerie PSGallery n'est passée en « Trusted » que le temps de l'installation).
                Compte administrateur Microsoft 365, ou au moins Lecteur général (le journal d'audit Purview
                peut demander en plus le rôle « View-Only Audit Logs »).
    Connexions : Microsoft Graph (AuditLog.Read.All, Policy.Read.All, Directory.Read.All, lecture seule)
                puis Exchange Online, avec le même compte.
#>
#Requires -Version 7.2

# ExchangeOnlineManagement 3.10 et plus exige .NET 10, donc PowerShell 7.6
if ($PSVersionTable.PSVersion -lt [Version]'7.6.0') {
    Write-Host "PowerShell $($PSVersionTable.PSVersion) : ce script exige PowerShell 7.6 ou plus récent." -ForegroundColor Red
    Write-Host 'Mettez PowerShell à jour (commande : winget upgrade Microsoft.PowerShell), puis relancez.' -ForegroundColor Red
    Read-Host 'Appuyez sur Entrée pour fermer'
    exit 1
}

# WinForms exige un thread STA : relance de PowerShell 7 lui-même en -STA si besoin (jamais 5.1)
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $child = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', "`"$PSCommandPath`"") -Wait -PassThru -NoNewWindow
    exit $child.ExitCode
}

$ErrorActionPreference = 'Stop'
$VersionScript = '1.3'
$JoursAnalyse = 30
$MaxConnexions = 50000
# Applications publiques Microsoft : Microsoft Graph Command Line Tools et module Exchange Online
$ClientGraph = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
$ClientExchange = 'fb78d390-0c51-40cd-8e17-fdbfab77341b'
$PorteesGraph = [string[]]@('https://graph.microsoft.com/AuditLog.Read.All', 'https://graph.microsoft.com/Policy.Read.All', 'https://graph.microsoft.com/Directory.Read.All')
$PorteeExchange = [string[]]@('https://outlook.office365.com/.default')
# Seuils de pulvérisation : une IP qui échoue sur 3 comptes ou plus, ou 20 fois ou plus
$SeuilComptesEchec = 3
$SeuilTentativesEchec = 20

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

function Get-TexteHtml {
    param($Texte)
    return [System.Net.WebUtility]::HtmlEncode([string]$Texte)
}

# Rapport HTML aux couleurs Jesto (même feuille de style que les autres scripts)
$script:LogoRapport = 'data:image/png;base64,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'
$script:css = @'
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

function Wait-Tache {
    param($Tache)
    while (-not $Tache.IsCompleted) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 100
    }
    return $Tache.GetAwaiter().GetResult()
}

function Get-ClientMsal {
    param([string]$ClientId)
    if (-not ('Microsoft.Identity.Client.PublicClientApplicationBuilder' -as [type])) {
        $base = (Get-Module -Name ExchangeOnlineManagement).ModuleBase
        $dll = Get-ChildItem -LiteralPath $base -Recurse -Filter 'Microsoft.Identity.Client.dll' -ErrorAction SilentlyContinue |
            Sort-Object -Property @{ Expression = { $_.FullName -match 'netCore' } } -Descending | Select-Object -First 1
        if (-not $dll) { throw 'bibliothèque d''authentification introuvable dans le module Exchange Online' }
        Add-Type -LiteralPath $dll.FullName
    }
    return [Microsoft.Identity.Client.PublicClientApplicationBuilder]::Create($ClientId).
        WithAuthority('https://login.microsoftonline.com/organizations').
        WithRedirectUri('http://localhost').Build()
}

# Connexion interactive (navigateur) ; avec un compte indiqué, la session du navigateur évite souvent une seconde saisie
function Get-JetonInteractif {
    param([string]$ClientId, [string[]]$Portees, [string]$Compte)
    $msal = Get-ClientMsal -ClientId $ClientId
    $demande = $msal.AcquireTokenInteractive($Portees)
    if ($Compte) { $demande = $demande.WithLoginHint($Compte) }
    else { $demande = $demande.WithPrompt([Microsoft.Identity.Client.Prompt]::SelectAccount) }
    $resultat = Wait-Tache ($demande.ExecuteAsync())
    return @{ Msal = $msal; Resultat = $resultat; Portees = $Portees }
}

function Get-JetonGraph {
    $session = $script:SessionGraph
    if ($session.Resultat.ExpiresOn.UtcDateTime -lt (Get-Date).ToUniversalTime().AddMinutes(5)) {
        $session.Resultat = Wait-Tache ($session.Msal.AcquireTokenSilent($session.Portees, $session.Resultat.Account).ExecuteAsync())
    }
    return $session.Resultat.AccessToken
}

# Appel Microsoft Graph (lecture), pagination comprise ; l'erreur renvoyée garde le code Graph
function Invoke-Graph {
    param([string]$Uri, [switch]$Tout, [int]$Max = 0)
    $resultats = [System.Collections.Generic.List[object]]::new()
    $suivant = $Uri
    while ($suivant) {
        $reponse = $null
        for ($essai = 1; $essai -le 5 -and $null -eq $reponse; $essai++) {
            try {
                $reponse = Invoke-RestMethod -Method Get -Uri $suivant -Headers @{ Authorization = "Bearer $(Get-JetonGraph)"; ConsistencyLevel = 'eventual' } -TimeoutSec (120 + 60 * ($essai - 1))
            } catch {
                $code = 0
                try { $code = [int]$_.Exception.Response.StatusCode } catch { }
                $detail = [string]$_.ErrorDetails.Message
                $delaiDepasse = ($code -eq 0) -and ($_.Exception.Message -match '(?i)timeout|timed out|canceled|cancelled')
                if ($delaiDepasse -and $essai -lt 5) {
                    Write-Log "Microsoft Graph n'a pas répondu à temps : nouvelle tentative ($($essai + 1)/5)." 'WARN'
                    continue
                }
                if (($code -eq 429 -or $code -ge 500) -and $essai -lt 5) {
                    $attente = 10 * $essai
                    try { $ra = $_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds; if ($ra) { $attente = [int]$ra } } catch { }
                    Write-Log "Microsoft Graph limite les requêtes : nouvelle tentative dans $attente s." 'WARN'
                    Start-Sleep -Seconds $attente
                    continue
                }
                $codeGraph = ''
                try { $codeGraph = ($detail | ConvertFrom-Json).error.code } catch { }
                throw [System.Exception]::new("Graph $code $codeGraph : $($_.Exception.Message)")
            }
        }
        if (-not $Tout -or $null -eq $reponse.value) { return $reponse }
        foreach ($element in @($reponse.value)) { $resultats.Add($element) }
        if ($Max -gt 0 -and $resultats.Count -ge $Max) { break }
        $suivant = $reponse.'@odata.nextLink'
    }
    return , $resultats
}

function Connect-ExchangeJeton {
    param([string]$Organisation, [string]$Compte)
    try {
        $jeton = Get-JetonInteractif -ClientId $ClientExchange -Portees $PorteeExchange -Compte $Compte
        Connect-ExchangeOnline -AccessToken $jeton.Resultat.AccessToken -Organization $Organisation -ShowBanner:$false -ErrorAction Stop
        Write-Log 'Exchange Online : connexion par jeton.' 'OK'
    } catch {
        Write-Log "Connexion Exchange par jeton impossible ($($_.Exception.Message)) : connexion classique." 'WARN'
        $parametres = @{ ShowBanner = $false; ErrorAction = 'Stop' }
        if ($Compte) { $parametres['UserPrincipalName'] = $Compte }
        Connect-ExchangeOnline @parametres
    }
}

function Format-DateFr {
    param($Date)
    if ($null -eq $Date) { return '' }
    return ([datetime]$Date).ToLocalTime().ToString('dd/MM/yyyy HH:mm', [System.Globalization.CultureInfo]::GetCultureInfo('fr-FR'))
}

function Get-Raccourci {
    param([string[]]$Valeurs, [int]$Max = 3)
    $liste = @($Valeurs | Where-Object { $_ } | Select-Object -Unique)
    if ($liste.Count -le $Max) { return ($liste -join ', ') }
    return (($liste | Select-Object -First $Max) -join ', ') + " (+$($liste.Count - $Max))"
}

# ---------------------------------------------------------------------------------------------
# Inventaire complet (appelé par le bouton de l'interface, une fois connecté à Graph)
# ---------------------------------------------------------------------------------------------
function Invoke-InventaireSmtp {
    param([string]$Dossier, [string]$Compte)

    $fin = (Get-Date).ToUniversalTime()
    $debut = $fin.AddDays(-$JoursAnalyse)
    $notes = [System.Collections.Generic.List[string]]::new()

    # --- Organisation (Graph)
    Set-Progression 8 'Lecture de l''organisation'
    $org = @((Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/organization?$select=displayName,countryLetterCode,verifiedDomains').value)[0]
    $nomTenant = [string]$org.displayName
    $paysTenant = ([string]$org.countryLetterCode).ToUpperInvariant()
    $domaineInitial = [string](@($org.verifiedDomains | Where-Object { $_.isInitial })[0].name)
    Write-Log "Organisation : $nomTenant ($paysTenant)"
    Set-StatutConnexion -Libelle $nomTenant

    # --- Paramètres de sécurité par défaut
    $securiteDefaut = $null
    try {
        $securiteDefaut = [bool](Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy').isEnabled
    } catch {
        Write-Log "Paramètres de sécurité par défaut illisibles : $($_.Exception.Message)" 'WARN'
    }

    # --- Exchange Online
    Set-Progression 15 'Connexion à Exchange Online'
    $form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized
    [System.Windows.Forms.Application]::DoEvents()
    try { Connect-ExchangeJeton -Organisation $domaineInitial -Compte $Compte }
    finally { $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal; $form.Activate() }

    Set-Progression 22 'Réglage SMTP AUTH du tenant et des boîtes'
    $tenantSmtpDesactive = [bool](Get-TransportConfig).SmtpClientAuthenticationDisabled
    $rejectDirectSend = $null
    try {
        $configOrg = Get-OrganizationConfig
        if ($configOrg.PSObject.Properties.Name -contains 'RejectDirectSend') { $rejectDirectSend = [bool]$configOrg.RejectDirectSend }
    } catch {
        Write-Log "Réglage Reject Direct Send illisible : $($_.Exception.Message)" 'WARN'
    }
    if ($null -ne $rejectDirectSend) { Write-Log "Reject Direct Send : $(if ($rejectDirectSend) { 'activé' } else { 'désactivé' })." $(if ($rejectDirectSend) { 'INFO' } else { 'WARN' }) }
    $boites = @{}
    foreach ($b in @(Get-EXOMailbox -ResultSize Unlimited -Properties UserPrincipalName, RecipientTypeDetails)) {
        $info = [pscustomobject]@{ Adresse = [string]$b.PrimarySmtpAddress; Upn = [string]$b.UserPrincipalName; Type = [string]$b.RecipientTypeDetails; Reglage = $null }
        $boites[$info.Adresse.ToLowerInvariant()] = $info
        if ($info.Upn) { $boites[$info.Upn.ToLowerInvariant()] = $info }
    }
    foreach ($c in @(Get-EXOCASMailbox -ResultSize Unlimited -Properties SmtpClientAuthenticationDisabled)) {
        $cle = ([string]$c.PrimarySmtpAddress).ToLowerInvariant()
        if ($boites.ContainsKey($cle)) { $boites[$cle].Reglage = $c.SmtpClientAuthenticationDisabled }
    }
    $listeBoites = @($boites.Values | Sort-Object -Property Adresse -Unique)
    $boitesForcees = @($listeBoites | Where-Object { $_.Reglage -eq $false })
    Write-Log "SMTP AUTH du tenant : $(if ($tenantSmtpDesactive) { 'désactivé' } else { 'activé' }) ; $($boitesForcees.Count) boîte(s) l'activent explicitement."

    # --- Connecteurs de relais
    $connecteurs = @()
    try {
        $connecteurs = @(Get-InboundConnector | Where-Object {
            [string]$_.ConnectorType -eq 'OnPremises' -or @($_.SenderIPAddresses).Count -gt 0 -or $_.TlsSenderCertificateName
        } | ForEach-Object {
            [pscustomobject]@{
                Nom = [string]$_.Name; Actif = [bool]$_.Enabled
                Type = $(if ([string]$_.ConnectorType -eq 'OnPremises') { 'Relais' } else { 'Partenaire' })
                IPs = @($_.SenderIPAddresses | ForEach-Object { [string]$_ })
                Certificat = [string]$_.TlsSenderCertificateName
            }
        })
    } catch {
        Write-Log "Connecteurs entrants illisibles : $($_.Exception.Message)" 'WARN'
    }

    # --- Connexions SMTP AUTH : Entra (P1), sinon journal d'audit Purview
    Set-Progression 30 'Journaux de connexion Entra'
    $connexions = [System.Collections.Generic.List[object]]::new()
    $source = 'Entra'
    $tronque = $false
    try {
        # Lecture jour par jour : une requête sur 30 jours dépasse souvent le délai de réponse de Graph
        $joursNonLus = [System.Collections.Generic.List[string]]::new()
        $premier = $true
        for ($jour = 0; $jour -lt $JoursAnalyse -and -not $tronque; $jour++) {
            $de = $debut.AddDays($jour)
            $a = $de.AddDays(1)
            Set-Progression ([int](30 + 25 * $jour / $JoursAnalyse)) "Journaux de connexion Entra : jour $($jour + 1) / $JoursAnalyse"
            $filtre = "createdDateTime ge $($de.ToString('yyyy-MM-ddTHH:mm:ssZ')) and createdDateTime lt $($a.ToString('yyyy-MM-ddTHH:mm:ssZ')) and clientAppUsed eq 'Authenticated SMTP'"
            $uri = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=500&$filter=' + [uri]::EscapeDataString($filtre)
            try {
                $brut = Invoke-Graph -Uri $uri -Tout -Max ($MaxConnexions - $connexions.Count)
            } catch {
                # Le premier jour sert de test : absence de P1 ou de droits → repli Purview
                if ($premier -and $_.Exception.Message -match '(?i)premium|NonPremium|B2C|Graph 403') { throw }
                $joursNonLus.Add($de.ToLocalTime().ToString('dd/MM'))
                Write-Log "Journaux du $($de.ToLocalTime().ToString('dd/MM')) non lus : $($_.Exception.Message)" 'WARN'
                $premier = $false
                continue
            }
            $premier = $false
            foreach ($s in $brut) {
                $connexions.Add([pscustomobject]@{
                    Date = [datetime]$s.createdDateTime; Compte = ([string]$s.userPrincipalName).ToLowerInvariant()
                    IP = [string]$s.ipAddress; Pays = ([string]$s.location.countryOrRegion).ToUpperInvariant(); Ville = [string]$s.location.city
                    UserAgent = [string]$s.userAgent; Succes = ([int]$s.status.errorCode -eq 0)
                    Erreur = $(if ([int]$s.status.errorCode -ne 0) { "$($s.status.errorCode) $($s.status.failureReason)".Trim() } else { '' })
                })
            }
            if ($connexions.Count -ge $MaxConnexions) { $tronque = $true }
        }
        if ($joursNonLus.Count -gt 0) {
            $notes.Add("Journaux de connexion non lus pour $($joursNonLus.Count) jour(s) ($($joursNonLus -join ', ')) : Microsoft Graph n'a pas répondu à temps. Relancez l'inventaire pour les compléter.")
        }
        Write-Log "Journaux Entra : $($connexions.Count) connexion(s) SMTP AUTH sur $JoursAnalyse jours."
    } catch {
        $message = $_.Exception.Message
        if ($message -match '(?i)premium|NonPremium|B2C|Graph 403') {
            $source = 'Purview'
            Write-Log 'Pas de licence Microsoft Entra ID P1 (ou droits insuffisants) : repli sur le journal d''audit Purview.' 'WARN'
        } else { throw }
    }

    $auditActif = $true
    if ($source -eq 'Purview') {
        Set-Progression 35 'Journal d''audit Purview'
        try { $auditActif = [bool](Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled } catch { }
        if (-not $auditActif) {
            $notes.Add('Le journal d''audit unifié (Purview) est désactivé sur ce tenant : l''usage réel de SMTP AUTH n''a pas pu être mesuré. Activez-le (Purview, Audit) : il ne commence à enregistrer qu''à partir de son activation.')
            Write-Log 'Journal d''audit unifié désactivé.' 'WARN'
        } else {
            $sessionAudit = [guid]::NewGuid().ToString()
            $lus = 0
            do {
                $lot = @(Search-UnifiedAuditLog -StartDate $debut -EndDate $fin -RecordType AzureActiveDirectoryStsLogon `
                    -Operations UserLoggedIn, UserLoginFailed -FreeText 'BAV2ROPC' -SessionId $sessionAudit -SessionCommand ReturnLargeSet -ResultSize 5000)
                $lus += $lot.Count
                foreach ($r in $lot) {
                    try { $d = $r.AuditData | ConvertFrom-Json } catch { continue }
                    $ua = [string](@($d.ExtendedProperties | Where-Object { $_.Name -eq 'UserAgent' })[0].Value)
                    if ($ua -notmatch 'BAV2ROPC') { continue }
                    $erreur = [string]$d.LogonError
                    $connexions.Add([pscustomobject]@{
                        Date = [datetime]$d.CreationTime; Compte = ([string]$d.UserId).ToLowerInvariant()
                        IP = (([string]$d.ClientIP -replace '^\[([^\]]+)\](:\d+)?$', '$1') -replace '^(\d{1,3}(\.\d{1,3}){3}):\d+$', '$1'); Pays = ''; Ville = ''
                        UserAgent = $ua; Succes = ([string]$d.Operation -eq 'UserLoggedIn'); Erreur = $erreur
                    })
                }
                Set-Progression 40 "Journal d'audit Purview : $lus événement(s) lus"
            } while ($lot.Count -gt 0 -and $lus -lt $MaxConnexions)
            if ($lus -ge $MaxConnexions) { $tronque = $true }
            Write-Log "Journal d'audit Purview : $($connexions.Count) connexion(s) par mot de passe hérité (BAV2ROPC) sur $JoursAnalyse jours."
        }
    }
    if ($tronque) { $notes.Add("Plus de $MaxConnexions connexions : seules les $MaxConnexions premières ont été analysées.") }

    # --- Accès conditionnel (P1) : stratégies qui bloquent l'authentification héritée ou imposent la MFA
    Set-Progression 60 'Accès conditionnel'
    $strategies = @()
    $acLisible = $false
    if ($source -eq 'Entra') {
        try {
            $strategies = @(Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -Tout)
            $acLisible = $true
        } catch {
            Write-Log "Stratégies d'accès conditionnel illisibles : $($_.Exception.Message)" 'WARN'
        }
    }
    $cacheGroupes = @{}
    $resoudreExclus = {
        param($Strategie)
        $exclus = @{}
        foreach ($id in @($Strategie.conditions.users.excludeUsers)) { if ($id) { $exclus["id:$id"] = $true } }
        foreach ($gid in @($Strategie.conditions.users.excludeGroups)) {
            if (-not $gid) { continue }
            if (-not $cacheGroupes.ContainsKey($gid)) {
                $membres = @()
                try {
                    $membres = @(Invoke-Graph -Uri "https://graph.microsoft.com/v1.0/groups/$gid/transitiveMembers/microsoft.graph.user?`$select=id,userPrincipalName&`$top=999" -Tout |
                        ForEach-Object { [string]$_.id })
                } catch { }
                $cacheGroupes[$gid] = $membres
            }
            foreach ($id in $cacheGroupes[$gid]) { $exclus["id:$id"] = $true }
        }
        return $exclus
    }
    $protections = foreach ($p in $strategies) {
        if ([string]$p.state -eq 'disabled') { continue }
        $tous = @($p.conditions.users.includeUsers) -contains 'All'
        $clients = @($p.conditions.clientAppTypes | ForEach-Object { [string]$_ })
        $controles = @($p.grantControls.builtInControls | ForEach-Object { [string]$_ })
        $type = $null
        if ($controles -contains 'block' -and ($clients -contains 'other' -or $clients -contains 'exchangeActiveSync')) { $type = 'Blocage de l''authentification héritée' }
        elseif ($controles -contains 'mfa' -and ($clients.Count -eq 0 -or $clients -contains 'all' -or $clients -contains 'other')) { $type = 'MFA' }
        if (-not $type -or -not $tous) { continue }
        [pscustomobject]@{ Nom = [string]$p.displayName; Type = $type; Applique = ([string]$p.state -eq 'enabled'); Exclus = (& $resoudreExclus $p) }
    }
    $protections = @($protections)
    $idsComptes = @{}

    # --- Synthèse par expéditeur (connexions réussies)
    Set-Progression 70 'Analyse des expéditeurs'
    $reussies = @($connexions | Where-Object { $_.Succes })
    $echecs = @($connexions | Where-Object { -not $_.Succes })
    $ipsRelais = @{}
    $ipsPartenaire = @{}
    foreach ($c in $connecteurs) {
        foreach ($ip in $c.IPs) { if ($c.Type -eq 'Relais') { $ipsRelais[$ip] = $c.Nom } else { $ipsPartenaire[$ip] = $c.Nom } }
    }

    $expediteurs = foreach ($g in ($reussies | Group-Object -Property Compte)) {
        $lignes = @($g.Group)
        $ips = @($lignes | Group-Object -Property IP | Sort-Object -Property Count -Descending)
        $pays = @($lignes | ForEach-Object { $_.Pays } | Where-Object { $_ } | Select-Object -Unique)
        $etranger = @($pays | Where-Object { $paysTenant -and $_ -ne $paysTenant })
        $boite = $boites[$g.Name]
        $reglage = if (-not $boite) { 'Boîte inconnue' } elseif ($boite.Reglage -eq $false) { 'Activé sur la boîte' } elseif ($boite.Reglage -eq $true) { 'Désactivé sur la boîte' } else { 'Suit le tenant' }

        # Exclusions d'accès conditionnel (identifiant du compte via Graph, une fois)
        $exclusions = @()
        if ($protections.Count -gt 0) {
            if (-not $idsComptes.ContainsKey($g.Name)) {
                try { $idsComptes[$g.Name] = [string](Invoke-Graph -Uri "https://graph.microsoft.com/v1.0/users/$([uri]::EscapeDataString($g.Name))?`$select=id").id } catch { $idsComptes[$g.Name] = '' }
            }
            $idCompte = $idsComptes[$g.Name]
            foreach ($p in $protections) { if ($idCompte -and $p.Exclus.ContainsKey("id:$idCompte")) { $exclusions += "$($p.Type) (« $($p.Nom) »)" } }
        }

        $ipPrincipale = [string]$ips[0].Name
        $suggestion = if ($etranger.Count -gt 0) {
            "À vérifier en priorité : connexion réussie depuis l'étranger ($($etranger -join ', ')). Compte peut-être compromis : mot de passe, sessions, journaux."
        } elseif ($ips.Count -eq 1 -and $ipsRelais.ContainsKey($ipPrincipale)) {
            "Un connecteur de relais couvre déjà l'IP $ipPrincipale (« $($ipsRelais[$ipPrincipale]) ») : basculer l'appareil sur ce relais."
        } elseif ($ips.Count -eq 1 -and $ipsPartenaire.ContainsKey($ipPrincipale)) {
            "Un connecteur partenaire couvre déjà l'IP $ipPrincipale (« $($ipsPartenaire[$ipPrincipale]) ») : l'appareil peut envoyer vers vos boîtes internes sans mot de passe, même avec Reject Direct Send activé. Pour l'extérieur : OAuth ou connecteur de relais."
        } elseif ($ips.Count -eq 1) {
            "Appareil ou logiciel sur un site fixe (IP $ipPrincipale) : OAuth s'il le gère ; sinon connecteur de relais sur cette IP si elle est fixe ; sans IP fixe et pour des envois internes uniquement, High Volume Email. Pas de Direct Send anonyme."
        } else {
            "Envois depuis $($ips.Count) adresses IP (poste nomade, logiciel ou service) : OAuth si possible, sinon relais dédié ou service d'envoi transactionnel."
        }

        [pscustomobject]@{
            Compte = $g.Name; Type = $(if ($boite) { $boite.Type } else { '' }); Reglage = $reglage
            Connexions = $lignes.Count
            IPs = Get-Raccourci -Valeurs @($ips | ForEach-Object { "$($_.Name) ($($_.Count))" })
            NbIPs = $ips.Count
            Pays = ($pays -join ', ')
            UserAgents = Get-Raccourci -Valeurs @($lignes | ForEach-Object { $_.UserAgent })
            Premier = ($lignes | Measure-Object -Property Date -Minimum).Minimum
            Dernier = ($lignes | Measure-Object -Property Date -Maximum).Maximum
            Etranger = ($etranger.Count -gt 0)
            Exclusions = ($exclusions -join ' ; ')
            Suggestion = $suggestion
        }
    }
    $expediteurs = @($expediteurs | Sort-Object -Property @{ Expression = { $_.Etranger } ; Descending = $true }, @{ Expression = { $_.Connexions }; Descending = $true })

    # --- Échecs par IP : pulvérisation de mots de passe
    Set-Progression 82 'Analyse des échecs'
    $ipsEchec = foreach ($g in ($echecs | Group-Object -Property IP)) {
        $lignes = @($g.Group)
        $comptesVises = @($lignes | ForEach-Object { $_.Compte } | Select-Object -Unique)
        $pays = @($lignes | ForEach-Object { $_.Pays } | Where-Object { $_ } | Select-Object -Unique)
        $etranger = @($pays | Where-Object { $paysTenant -and $_ -ne $paysTenant }).Count -gt 0
        $suspect = ($comptesVises.Count -ge $SeuilComptesEchec) -or ($lignes.Count -ge $SeuilTentativesEchec) -or $etranger
        [pscustomobject]@{
            IP = $g.Name; Tentatives = $lignes.Count; Comptes = $comptesVises.Count
            ComptesListe = Get-Raccourci -Valeurs $comptesVises -Max 4
            Pays = ($pays -join ', '); Etranger = $etranger; Suspect = $suspect
            Erreurs = Get-Raccourci -Valeurs @($lignes | ForEach-Object { $_.Erreur }) -Max 2
            Dernier = ($lignes | Measure-Object -Property Date -Maximum).Maximum
        }
    }
    $ipsEchec = @($ipsEchec | Sort-Object -Property @{ Expression = { $_.Suspect }; Descending = $true }, @{ Expression = { $_.Tentatives }; Descending = $true })
    $ipsSuspectes = @($ipsEchec | Where-Object { $_.Suspect })

    # Boîtes qui activent SMTP AUTH sans l'avoir utilisé sur la période
    $comptesActifs = @{}
    foreach ($e in $expediteurs) { $comptesActifs[$e.Compte] = $true }
    $forceesInutilisees = @($boitesForcees | Where-Object { -not $comptesActifs.ContainsKey($_.Adresse.ToLowerInvariant()) -and -not ($_.Upn -and $comptesActifs.ContainsKey($_.Upn.ToLowerInvariant())) })

    # --- Rapport HTML
    Set-Progression 92 'Écriture du rapport'
    if (-not (Test-Path -LiteralPath $Dossier)) { New-Item -Path $Dossier -ItemType Directory -Force | Out-Null }
    $chemin = Join-Path -Path $Dossier -ChildPath ('SMTP-AUTH_{0}_{1}.html' -f ($nomTenant -replace '[^\w\-]', '_'), (Get-Date).ToString('yyyyMMdd-HHmm'))
    $etatTenant = if ($tenantSmtpDesactive) { 'désactivé' } else { 'activé' }
    $libSource = if ($source -eq 'Entra') { "journaux de connexion Microsoft Entra (type de client « Authenticated SMTP »)" } else { "journal d'audit Purview (user agent « BAV2ROPC », faute de licence Microsoft Entra ID P1)" }
    $nbExclus = @($expediteurs | Where-Object { $_.Exclusions }).Count
    $nbEtranger = @($expediteurs | Where-Object { $_.Etranger }).Count

    $css = $script:css + @'
.g-critique { color: var(--alerte); font-weight: bold; }
.kpi.rouge { border-left-color: var(--alerte); }
.jesto-header .in, .jesto-footer .in, main { max-width: 1600px; }
th { white-space: normal; }
td { overflow-wrap: anywhere; }
table.fiches { table-layout: fixed; }
@media (max-width: 700px) {
  main { padding-left: .75rem; padding-right: .75rem; }
  table.fiches, table.fiches tbody, table.fiches tr, table.fiches td { display: block; width: 100%; }
  table.fiches thead, table.fiches colgroup { display: none; }
  table.fiches tr { border: 1px solid var(--border); border-radius: 6px; margin-bottom: .6rem; }
  table.fiches td { border-bottom: none; padding: .25rem .6rem; }
  table.fiches td:empty { display: none; }
  table.fiches td::before { content: attr(data-label) " : "; font-weight: bold; color: var(--text-muted); }
}
'@
    $td = {
        param($Label, $Valeur, $Classe = '')
        $attribut = if ($Classe) { ' class="' + $Classe + '"' } else { '' }
        return '<td data-label="' + $Label + '"' + $attribut + '>' + [string]$Valeur + '</td>'
    }
    $html = [System.Text.StringBuilder]::new()
    $titre = 'Inventaire SMTP AUTH'
    [void]$html.Append("<!DOCTYPE html>`n<html lang=`"fr`">`n<head>`n<meta charset=`"utf-8`">`n<meta name=`"viewport`" content=`"width=device-width, initial-scale=1`">`n")
    [void]$html.Append("<title>$titre – $(Get-TexteHtml $nomTenant)</title>`n<style>$css</style>`n</head>`n<body>`n")
    [void]$html.Append("<header class=`"jesto-header`"><div class=`"in`"><img class=`"jesto-logo`" src=`"$($script:LogoRapport)`" alt=`"Jesto Informatique`"><span class=`"jesto-brand`">Jesto Informatique</span><span class=`"jesto-doc-title`">$(Get-TexteHtml $nomTenant)</span></div></header>`n<main>`n")
    [void]$html.Append("<h1>$titre</h1>`n<p class=`"jesto-version`">$(Get-TexteHtml $nomTenant) – inventaire du $(Format-DateFr (Get-Date)) – $JoursAnalyse derniers jours – script version $VersionScript</p>`n")

    [void]$html.Append("<div class=`"kpis`">")
    [void]$html.Append("<div class=`"kpi$(if (-not $tenantSmtpDesactive) { ' or' })`"><div class=`"val`">$etatTenant</div><div class=`"lib`">SMTP AUTH au niveau du tenant</div></div>")
    [void]$html.Append("<div class=`"kpi or`"><div class=`"val`">$($expediteurs.Count)</div><div class=`"lib`">compte(s) qui envoient encore en authentification de base</div></div>")
    [void]$html.Append("<div class=`"kpi`"><div class=`"val`">$($boitesForcees.Count)</div><div class=`"lib`">boîte(s) qui activent SMTP AUTH explicitement</div></div>")
    [void]$html.Append("<div class=`"kpi$(if ($ipsSuspectes.Count -gt 0) { ' rouge' })`"><div class=`"val`">$($ipsSuspectes.Count)</div><div class=`"lib`">adresse(s) IP aux échecs suspects</div></div>")
    [void]$html.Append("</div>`n<p class=`"muted`">Usage mesuré par : $(Get-TexteHtml $libSource).</p>`n")

    if ($nbEtranger -gt 0) { [void]$html.Append("<div class=`"card alerte`"><strong>$nbEtranger compte(s) se sont connectés avec succès en SMTP AUTH depuis l&rsquo;étranger.</strong> Un mot de passe valide entre de mauvaises mains : traitez ces comptes en priorité (mot de passe, sessions, journaux de connexion, mails envoyés).</div>`n") }
    if ($ipsSuspectes.Count -gt 0) { [void]$html.Append("<div class=`"card alerte`"><strong>$($ipsSuspectes.Count) adresse(s) IP tentent des connexions SMTP AUTH en série.</strong> C&rsquo;est le profil d&rsquo;une pulvérisation de mots de passe : SMTP AUTH ne demande pas de double authentification, il sert à tester des mots de passe. Raison de plus pour le couper.</div>`n") }
    if ($rejectDirectSend -eq $false) { [void]$html.Append("<div class=`"card alerte`"><strong>Reject Direct Send est désactivé.</strong> N&rsquo;importe qui sur Internet peut envoyer à vos boîtes des mails anonymes qui se font passer pour vos propres adresses : c&rsquo;est utilisé dans des campagnes de phishing depuis 2025. Une fois les appareils légitimes couverts par un connecteur (IP fixe ou certificat), activez-le : <code>Set-OrganizationConfig -RejectDirectSend `$true</code>.</div>`n") }
    if ($nbExclus -gt 0) { [void]$html.Append("<div class=`"card alerte`"><strong>$nbExclus compte(s) d&rsquo;envoi sont exclus d&rsquo;une stratégie d&rsquo;accès conditionnel</strong> (blocage de l&rsquo;authentification héritée ou MFA). Ces comptes de service sont la porte d&rsquo;entrée idéale : un mot de passe suffit.</div>`n") }

    [void]$html.Append("<h2>Tenant</h2>`n<ul>`n")
    [void]$html.Append("<li>SMTP AUTH au niveau du tenant : <strong>$etatTenant</strong>$(if ($tenantSmtpDesactive) { ' (les boîtes qui l&rsquo;activent explicitement restent concernées)' }).</li>`n")
    if ($null -ne $securiteDefaut) { [void]$html.Append("<li>Paramètres de sécurité par défaut : <strong>$(if ($securiteDefaut) { 'activés' } else { 'désactivés' })</strong>$(if ($securiteDefaut) { ' : ils bloquent l&rsquo;authentification héritée.' } else { '.' })</li>`n") }
    if ($source -eq 'Entra') {
        $nbBlocage = @($protections | Where-Object { $_.Type -like 'Blocage*' -and $_.Applique }).Count
        if ($acLisible) { [void]$html.Append("<li>Accès conditionnel : $nbBlocage stratégie(s) active(s) bloquent l&rsquo;authentification héritée pour tous les utilisateurs$(if ($nbBlocage -eq 0) { ' : aucune protection de ce côté.' } else { '.' })</li>`n") }
    }
    if ($null -ne $rejectDirectSend) { [void]$html.Append("<li>Reject Direct Send : <strong>$(if ($rejectDirectSend) { 'activé' } else { 'désactivé' })</strong>$(if ($rejectDirectSend) { ' : les mails anonymes qui usurpent vos domaines sont rejetés.' } else { ' : voir l&rsquo;alerte en tête de rapport.' })</li>`n") }
    if ($connecteurs.Count -gt 0) {
        $txt = ($connecteurs | ForEach-Object { "$($_.Type.ToLower()) « $(Get-TexteHtml $_.Nom) »$(if (-not $_.Actif) { ' (désactivé)' }) : $(if ($_.IPs.Count) { 'IP ' + (Get-TexteHtml ($_.IPs -join ', ')) } elseif ($_.Certificat) { 'certificat ' + (Get-TexteHtml $_.Certificat) } else { 'sans IP ni certificat' })" }) -join ' ; '
        [void]$html.Append("<li>Connecteur(s) entrant(s) sur IP ou certificat : $txt.</li>`n")
    } else {
        [void]$html.Append("<li>Aucun connecteur sur IP ou certificat : à créer pour les copieurs qui ne gèrent pas OAuth, avant d&rsquo;activer Reject Direct Send.</li>`n")
    }
    [void]$html.Append("</ul>`n")

    [void]$html.Append("<h2>Expéditeurs en authentification de base ($($expediteurs.Count))</h2>`n")
    if ($expediteurs.Count -eq 0) {
        [void]$html.Append("<p>Aucune connexion SMTP AUTH réussie sur les $JoursAnalyse derniers jours.</p>`n")
    } else {
        [void]$html.Append("<div class=`"table-wrap`"><table class=`"fiches`"><colgroup><col style=`"width:17%`"><col style=`"width:7%`"><col style=`"width:16%`"><col style=`"width:13%`"><col style=`"width:11%`"><col style=`"width:36%`"></colgroup><thead><tr><th>Compte</th><th>Connexions</th><th>Adresses IP (nombre)</th><th>User agent</th><th>Dernière</th><th>Piste de solution</th></tr></thead><tbody>`n")
        foreach ($e in $expediteurs) {
            $compte = (Get-TexteHtml $e.Compte) + "<br><span class=`"muted`">$(Get-TexteHtml $e.Type) · $(Get-TexteHtml $e.Reglage)</span>"
            $ips = (Get-TexteHtml $e.IPs) + $(if ($e.Pays) { "<br><span class=`"muted`">$(Get-TexteHtml $e.Pays)</span>" })
            $piste = (Get-TexteHtml $e.Suggestion) + $(if ($e.Exclusions) { "<br><span class=`"g-critique`">Exclu de : $(Get-TexteHtml $e.Exclusions)</span>" })
            [void]$html.Append("<tr>$(& $td 'Compte' $compte $(if ($e.Etranger) { 'g-critique' }))$(& $td 'Connexions' $e.Connexions)$(& $td 'Adresses IP' $ips)$(& $td 'User agent' (Get-TexteHtml $e.UserAgents))$(& $td 'Dernière' (Format-DateFr $e.Dernier))$(& $td 'Piste' $piste)</tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
    }

    [void]$html.Append("<h2>Échecs de connexion par adresse IP ($($ipsEchec.Count))</h2>`n")
    if ($ipsEchec.Count -eq 0) {
        [void]$html.Append("<p>Aucun échec SMTP AUTH sur la période.</p>`n")
    } else {
        [void]$html.Append("<p class=`"muted`">Signalée suspecte : une IP qui échoue sur $SeuilComptesEchec comptes ou plus, $SeuilTentativesEchec fois ou plus, ou depuis un autre pays que celui du tenant ($paysTenant).</p>`n")
        [void]$html.Append("<div class=`"table-wrap`"><table class=`"fiches`"><thead><tr><th>Adresse IP</th><th>Pays</th><th>Tentatives</th><th>Comptes visés</th><th>Erreurs</th><th>Dernière</th></tr></thead><tbody>`n")
        foreach ($i in ($ipsEchec | Select-Object -First 200)) {
            [void]$html.Append("<tr>$(& $td 'IP' (Get-TexteHtml $i.IP) $(if ($i.Suspect) { 'g-critique' }))$(& $td 'Pays' (Get-TexteHtml $i.Pays))$(& $td 'Tentatives' $i.Tentatives)$(& $td 'Comptes' ("$($i.Comptes) : " + (Get-TexteHtml $i.ComptesListe)))$(& $td 'Erreurs' (Get-TexteHtml $i.Erreurs))$(& $td 'Dernière' (Format-DateFr $i.Dernier))</tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
        if ($ipsEchec.Count -gt 200) { [void]$html.Append("<p class=`"muted`">200 premières adresses affichées ; la liste complète est dans l&rsquo;export CSV.</p>`n") }
    }

    if ($forceesInutilisees.Count -gt 0) {
        [void]$html.Append("<h2>SMTP AUTH activé sans usage ($($forceesInutilisees.Count))</h2>`n<p class=`"muted`">Ces boîtes activent SMTP AUTH explicitement mais n&rsquo;ont envoyé aucun mail par ce moyen depuis $JoursAnalyse jours : le réglage peut être retiré.</p>`n<ul>`n")
        foreach ($b in $forceesInutilisees) { [void]$html.Append("<li>$(Get-TexteHtml $b.Adresse) <span class=`"muted`">($(Get-TexteHtml $b.Type))</span></li>`n") }
        [void]$html.Append("</ul>`n")
    }

    [void]$html.Append("<h2>Une solution par type d&rsquo;expéditeur</h2>`n<div class=`"table-wrap`"><table><thead><tr><th>Situation</th><th>Solution</th><th>À savoir</th></tr></thead><tbody>`n")
    [void]$html.Append("<tr><td>L&rsquo;appareil ou le logiciel gère OAuth</td><td>Basculer en OAuth</td><td>Même serveur, même port</td></tr>`n")
    [void]$html.Append("<tr><td>Copieur ou scanner qui envoie à l&rsquo;extérieur</td><td>Connecteur de relais (certificat ou IP publique fixe)</td><td>Pas de copie dans les éléments envoyés ; IP à ajouter au SPF</td></tr>`n")
    [void]$html.Append("<tr><td>Copieur qui n&rsquo;envoie qu&rsquo;en interne, IP publique fixe</td><td>Connecteur partenaire sur son IP ou son certificat</td><td>Compatible avec Reject Direct Send</td></tr>`n")
    [void]$html.Append("<tr><td>Copieur qui n&rsquo;envoie qu&rsquo;en interne, sans IP fixe</td><td>High Volume Email</td><td>Pas d&rsquo;envoi vers l&rsquo;extérieur</td></tr>`n")
    [void]$html.Append("<tr><td>Logiciel métier</td><td>Relais dédié ou service d&rsquo;envoi transactionnel</td><td>Vérifier SPF et DKIM du service</td></tr>`n")
    [void]$html.Append("</tbody></table></div>`n")
    [void]$html.Append("<p class=`"muted`">Direct Send anonyme n&rsquo;est pas proposé : il oblige à laisser Reject Direct Send désactivé, donc la porte ouverte aux faux mails internes.</p>`n")

    [void]$html.Append("<h2>À savoir</h2>`n<ul>`n")
    if ($source -eq 'Purview') { [void]$html.Append("<li>Sans licence Microsoft Entra ID P1, l&rsquo;usage est déduit du journal d&rsquo;audit Purview : le user agent « BAV2ROPC » signale une authentification par mot de passe héritée, aujourd&rsquo;hui presque uniquement SMTP AUTH dans Exchange Online. Le pays n&rsquo;y figure pas, et certains envois peuvent manquer : complétez avec le rapport « Clients SMTP AUTH » du centre d&rsquo;administration Exchange.</li>`n") }
    [void]$html.Append("<li>Le user agent est souvent vide ou générique pour SMTP : l&rsquo;adresse IP est en général le meilleur indice pour retrouver l&rsquo;appareil (un site, un copieur).</li>`n")
    foreach ($n in $notes) { [void]$html.Append("<li>$(Get-TexteHtml $n)</li>`n") }
    [void]$html.Append("<li>Script en lecture seule : rien n&rsquo;a été modifié.</li>`n</ul>`n")
    [void]$html.Append("</main>`n<footer class=`"jesto-footer`"><div class=`"in`"><img src=`"$($script:LogoRapport)`" alt=`"`"><span class=`"brand`">Jesto Informatique</span><span class=`"right`">www.jesto.fr – version $VersionScript</span></div></footer>`n</body>`n</html>`n")
    Set-Content -LiteralPath $chemin -Value $html.ToString() -Encoding utf8

    # --- Lignes CSV
    $lignesCsv = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $expediteurs) {
        $lignesCsv.Add([pscustomobject][ordered]@{ 'Catégorie' = 'Expéditeur'; 'Compte ou IP' = $e.Compte; 'Type de boîte' = $e.Type; 'Réglage SMTP AUTH' = $e.Reglage
            'Connexions ou tentatives' = $e.Connexions; 'Adresses IP' = $e.IPs; 'Pays' = $e.Pays; 'User agent' = $e.UserAgents
            'Première' = Format-DateFr $e.Premier; 'Dernière' = Format-DateFr $e.Dernier; 'Alerte' = $(if ($e.Etranger) { 'Connexion réussie depuis l''étranger' } else { '' }); 'Exclusions' = $e.Exclusions; 'Piste de solution' = $e.Suggestion })
    }
    foreach ($i in $ipsEchec) {
        $lignesCsv.Add([pscustomobject][ordered]@{ 'Catégorie' = 'Échecs par IP'; 'Compte ou IP' = $i.IP; 'Type de boîte' = ''; 'Réglage SMTP AUTH' = ''
            'Connexions ou tentatives' = $i.Tentatives; 'Adresses IP' = $i.IP; 'Pays' = $i.Pays; 'User agent' = ''
            'Première' = ''; 'Dernière' = Format-DateFr $i.Dernier; 'Alerte' = $(if ($i.Suspect) { "Suspect : $($i.Comptes) compte(s) visé(s)" } else { '' }); 'Exclusions' = ''; 'Piste de solution' = $i.ComptesListe })
    }
    foreach ($b in $forceesInutilisees) {
        $lignesCsv.Add([pscustomobject][ordered]@{ 'Catégorie' = 'Activé sans usage'; 'Compte ou IP' = $b.Adresse; 'Type de boîte' = $b.Type; 'Réglage SMTP AUTH' = 'Activé sur la boîte'
            'Connexions ou tentatives' = 0; 'Adresses IP' = ''; 'Pays' = ''; 'User agent' = ''; 'Première' = ''; 'Dernière' = ''; 'Alerte' = ''; 'Exclusions' = ''; 'Piste de solution' = 'Retirer le réglage SMTP AUTH de la boîte' })
    }

    return [pscustomobject]@{
        Tenant = $nomTenant; Chemin = $chemin; LignesCsv = $lignesCsv.ToArray(); Source = $source
        TenantDesactive = $tenantSmtpDesactive; SecuriteDefaut = $securiteDefaut; RejectDirectSend = $rejectDirectSend
        Expediteurs = $expediteurs; NbForcees = $boitesForcees.Count; NbForceesInutilisees = $forceesInutilisees.Count
        IpsSuspectes = $ipsSuspectes.Count; NbEtranger = $nbEtranger; NbExclus = $nbExclus; AuditActif = $auditActif
    }
}

# ---------------------------------------------------------------------------------------------
# Module Exchange Online (installé si absent, avant l'ouverture de la fenêtre)
# ---------------------------------------------------------------------------------------------
try {
    Confirm-Module -Name 'ExchangeOnlineManagement'
} catch {
    Write-Host "Impossible d'installer ou de charger le module ExchangeOnlineManagement : $($_.Exception.Message)" -ForegroundColor Red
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
    Subtitle = "SMTP AUTH · Exchange Online"
    Title    = "Inventaire SMTP AUTH"
    Version  = "V1.3"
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
$script:LogoB64 = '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'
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
$script:SessionGraph = $null

$p1 = Add-Step -Index 1 -NavTitle "Réglages" -NavSub "Options et connexion" `
    -PageTitle "Inventaire SMTP AUTH" `
    -PageSub "Qui envoie encore des mails avec un identifiant et un mot de passe, avant la désactivation par Microsoft fin décembre."
$p2 = Add-Step -Index 2 -NavTitle "Résultat" -NavSub "Expéditeurs et rapport" `
    -PageTitle "Résultat de l'inventaire" -PageSub "Le détail (IP, user agent, pistes de solution) est dans le rapport HTML, exportable en CSV."

# --- Page 1 : réglages
$cardFichier = New-Card -Parent $p1.Scroll -X 24 -Y 20 -W $CW -H 118 `
    -Title "Rapport" -Subtitle "Un rapport HTML daté sera enregistré dans ce dossier."
$txtDossier = New-TextField -Parent $cardFichier -X $CL -Y 64 -W 520 -Label "Dossier du rapport" `
    -Value ([Environment]::GetFolderPath('MyDocuments'))
$btnParcourir = New-Pill -Parent $cardFichier -Text "Parcourir…" -X 560 -Y 83 -W 150 -H 34 -Kind 'ghost' -BackColor $C.Card -Font $F.PillSmall
$btnParcourir.Add_Click({
    $dialogue = [System.Windows.Forms.FolderBrowserDialog]::new()
    $dialogue.Description = "Choisissez le dossier du rapport"
    if (Test-Path -LiteralPath $txtDossier.Text) { $dialogue.SelectedPath = $txtDossier.Text }
    if ($dialogue.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) { $txtDossier.Text = $dialogue.SelectedPath }
    $dialogue.Dispose()
})

$cardInfo = New-Card -Parent $p1.Scroll -X 24 -Y 154 -W $CW -H 196 `
    -Title "Avant de commencer" -Subtitle "Lecture seule : rien n'est modifié dans votre Microsoft 365."
New-Texte -Parent $cardInfo -X $CL -Y 66 -W 690 -H 124 -Font $F.Base -Color $C.TextDark -Text (
    "•  Connectez-vous avec un compte administrateur Microsoft 365, ou au moins « Lecteur général ».`r`n" +
    "•  Deux connexions Microsoft s'ouvrent dans le navigateur (Graph, puis Exchange), avec le même compte : la seconde est souvent automatique.`r`n" +
    "•  Si une demande d'autorisation s'affiche, NE cochez PAS « Consentir au nom de votre organisation » : votre accord personnel suffit.`r`n" +
    "•  Avec Microsoft Entra ID P1, les journaux de connexion donnent le pays ; sans P1, le journal d'audit Purview est utilisé.") | Out-Null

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
$cardSynthese = New-Card -Parent $p2.Scroll -X 24 -Y 20 -W $CW -H 170 -Title "Synthèse" -Subtitle ""
$lblVerdict = New-Texte -Parent $cardSynthese -X $CL -Y 48 -W 690 -H 30 -Font $F.PageTitle -Text ""
$lblCompteurs = New-Texte -Parent $cardSynthese -X $CL -Y 82 -W 690 -H 22 -Font $F.Input -Text ""
$lblDetails = New-Texte -Parent $cardSynthese -X $CL -Y 108 -W 690 -H 56 -Font $F.CardSub -Color $C.TextMuted -Text ""

$cardListe = New-Card -Parent $p2.Scroll -X 24 -Y 206 -W $CW -H 400 `
    -Title "Expéditeurs en authentification de base" -Subtitle "En rouge : connexion réussie depuis l'étranger ou compte exclu d'une stratégie d'accès conditionnel."
$grille = [System.Windows.Forms.DataGridView]::new()
$grille.Location = [System.Drawing.Point]::new($CL, 66)
$grille.Size = [System.Drawing.Size]::new(688, 320)
$grille.ReadOnly = $true
$grille.AllowUserToAddRows = $false
$grille.AllowUserToDeleteRows = $false
$grille.AllowUserToResizeRows = $false
$grille.RowHeadersVisible = $false
$grille.SelectionMode = [System.Windows.Forms.DataGridViewSelectionMode]::FullRowSelect
$grille.BackgroundColor = $C.Card
$grille.BorderStyle = [System.Windows.Forms.BorderStyle]::None
$grille.Font = $F.Base
$grille.GridColor = $C.CardBorder
$grille.EnableHeadersVisualStyles = $false
$grille.ColumnHeadersDefaultCellStyle.BackColor = $C.Sidebar
$grille.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::White
$grille.ColumnHeadersDefaultCellStyle.Font = $F.Label
$grille.AutoSizeColumnsMode = [System.Windows.Forms.DataGridViewAutoSizeColumnsMode]::Fill
foreach ($colonne in @(@('Compte', 34), @('Connexions', 13), @('Adresses IP', 30), @('Pays', 10), @('Dernière', 13))) {
    $index = $grille.Columns.Add($colonne[0], $colonne[0])
    $grille.Columns[$index].FillWeight = $colonne[1]
}
$cardListe.Controls.Add($grille)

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
    $nb = @($R.Expediteurs).Count
    if ($R.NbEtranger -gt 0) {
        $lblVerdict.Text = "$($R.NbEtranger) compte(s) connecté(s) depuis l'étranger"
        $lblVerdict.ForeColor = $C.Error
    } elseif ($nb -gt 0) {
        $lblVerdict.Text = "$nb compte(s) envoient encore en authentification de base"
        $lblVerdict.ForeColor = $C.Warn
    } elseif ($R.Source -eq 'Purview' -and -not $R.AuditActif) {
        $lblVerdict.Text = "Usage non mesurable : journal d'audit désactivé"
        $lblVerdict.ForeColor = $C.Warn
    } else {
        $lblVerdict.Text = "Aucun envoi en authentification de base"
        $lblVerdict.ForeColor = $C.Success
    }
    $lblCompteurs.Text = "SMTP AUTH du tenant : $(if ($R.TenantDesactive) { 'désactivé' } else { 'activé' })  ·  Boîtes forcées : $($R.NbForcees)  ·  IP suspectes : $($R.IpsSuspectes)"
    $details = @()
    $details += if ($R.Source -eq 'Entra') { "Source : journaux de connexion Entra (P1)." } else { "Source : journal d'audit Purview (pas de P1, pays non connu)." }
    if ($null -ne $R.SecuriteDefaut) { $details += "Paramètres de sécurité par défaut : $(if ($R.SecuriteDefaut) { 'activés' } else { 'désactivés' })." }
    if ($R.NbExclus -gt 0) { $details += "$($R.NbExclus) compte(s) d'envoi exclus d'une stratégie d'accès conditionnel." }
    if ($R.RejectDirectSend -eq $false) { $details += "Reject Direct Send désactivé : faux mails internes possibles." }
    if ($R.NbForceesInutilisees -gt 0) { $details += "$($R.NbForceesInutilisees) boîte(s) activent SMTP AUTH sans l'utiliser." }
    $lblDetails.Text = $details -join '  '

    $grille.Rows.Clear()
    foreach ($e in @($R.Expediteurs)) {
        $index = $grille.Rows.Add($e.Compte, $e.Connexions, $e.IPs, $e.Pays, (Format-DateFr $e.Dernier))
        if ($e.Etranger -or $e.Exclusions) { $grille.Rows[$index].Cells[0].Style.ForeColor = $C.Error }
    }
}

$btnAnalyser.Add_Click({
    $btnAnalyser.Enabled = $false
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        $dossier = $txtDossier.Text.Trim()
        if (-not $dossier) { $dossier = [Environment]::GetFolderPath('MyDocuments'); $txtDossier.Text = $dossier }

        Set-Progression 3 'Connexion à Microsoft Graph'
        Write-Log "Connexion à Microsoft Graph : cette fenêtre se réduit le temps de la connexion, puis revient."
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized
        [System.Windows.Forms.Application]::DoEvents()
        try {
            $script:SessionGraph = Get-JetonInteractif -ClientId $ClientGraph -Portees $PorteesGraph
        } finally {
            $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
            $form.Activate()
        }
        $compte = [string]$script:SessionGraph.Resultat.Account.Username
        Write-Log "Connecté à Graph : $compte" "OK"
        Set-StatutConnexion -Libelle $compte

        $script:Resultat = Invoke-InventaireSmtp -Dossier $dossier -Compte $compte
        Set-Progression 100 'Inventaire terminé'
        Write-Log "Rapport enregistré : $($script:Resultat.Chemin)" "OK"
        Set-ConnectionState -Connected $true -Tenant $script:Resultat.Tenant
        Show-Resultat -R $script:Resultat
        Select-Page 2
    } catch {
        Set-Progression 0 'Échec'
        Write-Log "Échec : $($_.Exception.Message)" "ERROR"
        Show-Erreur "L'inventaire n'a pas pu aboutir :`r`n`r`n$($_.Exception.Message)"
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        $btnAnalyser.Enabled = $true
    }
})

# ============================================================================
#  DEMARRAGE
# ============================================================================
$form.Add_Shown({
    $form.Activate()
    Write-Log "Prêt. Cliquez sur « Se connecter et analyser »."
})

$form.Add_FormClosing({
    if (Get-ConnectionInformation -ErrorAction SilentlyContinue) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
})

Show-PageCore 1
[void]$form.ShowDialog()
