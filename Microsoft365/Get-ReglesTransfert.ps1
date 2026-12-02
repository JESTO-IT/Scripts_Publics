<#
.SYNOPSIS
    Fraude au virement : détecte les transferts et les règles de messagerie suspectes sur toutes les
    boîtes Exchange Online d'un tenant Microsoft 365 : rapport HTML daté, export CSV pour Excel.

.DESCRIPTION
    Interface graphique, sans paramètre (lancement par double-clic via Lanceur-Scripts-JESTO.cmd).
    Script en LECTURE SEULE : il ne modifie et ne supprime rien.

    1. Réglages : dossier du rapport (Documents par défaut).
    2. Connexion Exchange Online, puis contrôle de toutes les boîtes (utilisateurs et partagées) :
       - Critique : règle qui déplace des mails vers le dossier Flux RSS (ou Abonnements RSS) ;
       - Grave : règle qui supprime des mails, ou qui les déplace vers un autre dossier peu consulté
         (Courrier indésirable, Archive, Historique des conversations, Éléments supprimés...) ;
       - Moyen : règle qui transfère ou redirige vers l'extérieur, sur un compte désactivé ;
       - Faible : règle qui transfère ou redirige vers l'extérieur, sur un compte actif ;
       - non remontés : transferts internes, transferts configurés sur la boîte elle-même ;
       - une règle désactivée est signalée comme telle, sans baisse de gravité ; mots-clés
         financiers, nom vide et règle masquée sont indiqués dans la raison ;
       - information : stratégies anti-spam sortantes qui autorisent le transfert externe automatique.
    3. Résultat : synthèse, liste des constats par gravité, rapport HTML daté (preuve de contrôle),
       export CSV pour Excel.

    Une seule connexion Microsoft : son jeton sert à la session principale et, au-delà de 300 boîtes,
    aux 12 fils de lecture en parallèle. Si la connexion par jeton échoue, le script se connecte de
    façon classique (une seconde fenêtre ne s'ouvrira alors que pour la lecture en parallèle).
    Si Microsoft limite les requêtes, le script retire 2 fils à chaque limitation, jusqu'à 1,
    et relit les boîtes refusées.

    Si une règle suspecte est trouvée : ne la supprimez pas tout de suite, c'est une preuve.
    Traitez le compte (sessions, mot de passe, double authentification, journaux de connexion).

.NOTES
    Version   : 2.0 – 2026-12-02
    Auteur    : Jesto Informatique – www.jesto.fr
    Prérequis : Windows, PowerShell 7.6 ou plus. Aucun droit administrateur sur le PC.
                Module ExchangeOnlineManagement (installé automatiquement pour l'utilisateur courant ;
                la galerie PSGallery n'est passée en « Trusted » que le temps de l'installation).
                Compte Microsoft 365 administrateur, ou au moins Lecteur général (Global Reader).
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
$VersionScript = '2.0'

# Dossiers peu consultés où un attaquant cache les mails (noms français et anglais).
# Comparaison sur le NOM EXACT du dossier (dernier élément du chemin) : « Notes Internes » ou
# « ERI-NAS-ARCHIVES » ne sont pas concernés.
# Dossiers RSS : la cachette la plus typique d'un attaquant (gravité Critique)
$DossiersRss = @('Flux RSS', 'Abonnements RSS', 'RSS Feeds', 'RSS Subscriptions')
$DossiersCaches = @(
    'Flux RSS', 'Abonnements RSS', 'RSS Feeds', 'RSS Subscriptions',
    'Archive', 'Archives',
    'Historique des conversations', 'Conversation History',
    'Éléments supprimés', 'Elements supprimes', 'Deleted Items',
    'Courrier indésirable', 'Courrier indesirable', 'Junk Email', 'Junk E-mail',
    'Notes', 'Brouillons', 'Drafts', "Boîte d'envoi", 'Outbox'
)
# Mots-clés financiers recherchés dans les conditions des règles
$MotifMotsFinanciers = '(?i)virement|\brib\b|iban|\bbic\b|swift|facture|paiement|règlement|reglement|banque|bancaire|invoice|payment|wire|bank|transfer|remittance'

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

# Extrait les adresses d'une liste de destinataires de règle ("Nom" [SMTP:x@y], [EX:/o=...], x@y)
function Get-Destinataires {
    param([object[]]$Valeurs)
    foreach ($valeur in @($Valeurs)) {
        if ($null -eq $valeur) { continue }
        $texte = [string]$valeur
        if (-not $texte) { continue }
        $smtp = [regex]::Match($texte, '(?i)SMTP:([^\]\s]+)')
        if ($smtp.Success) {
            [pscustomobject]@{ Adresse = $smtp.Groups[1].Value.Trim().ToLowerInvariant(); Interne = $null }
        } elseif ($texte -match '(?i)\[EX:') {
            # Destinataire de l'annuaire Exchange : interne à l'organisation
            $nom = ($texte -replace '\s*\[EX:.*$', '').Trim('" ')
            [pscustomobject]@{ Adresse = $(if ($nom) { $nom } else { 'destinataire interne' }); Interne = $true }
        } else {
            $mail = [regex]::Match($texte, '[\w\.\-+'']+@[\w\.\-]+')
            if ($mail.Success) { [pscustomobject]@{ Adresse = $mail.Value.ToLowerInvariant(); Interne = $null } }
            else { [pscustomobject]@{ Adresse = $texte; Interne = $null } }
        }
    }
}

function Test-AdresseExterne {
    param([string]$Adresse, [string[]]$Domaines)
    if ($Adresse -notmatch '@') { return $false }
    $domaine = ($Adresse -split '@')[-1].ToLowerInvariant()
    foreach ($d in $Domaines) {
        if ($d.StartsWith('*.')) {
            if ($domaine.EndsWith($d.Substring(1))) { return $false }
        } elseif ($domaine -eq $d) {
            return $false
        }
    }
    return $true
}


function Get-TexteHtml {
    param($Texte)
    return [System.Net.WebUtility]::HtmlEncode([string]$Texte)
}

# Rapport HTML aux couleurs Jesto (même feuille de style que le rapport des licences)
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

# ---------------------------------------------------------------------------------------------
# Lecture parallèle des règles (au-delà de $SeuilParallele boîtes)
# $NbFilsMax fils au départ ; dès que Microsoft limite les requêtes, on retire 2 fils (30 s mini
# entre deux baisses) jusqu'à 1. Les boîtes refusées pour limitation sont remises dans la file.
# ---------------------------------------------------------------------------------------------
$SeuilParallele = 300
$NbFilsMax = 12
$ClientExchange = 'fb78d390-0c51-40cd-8e17-fdbfab77341b'   # application publique Microsoft utilisée par le module Exchange Online
$PorteeExchange = [string[]]@('https://outlook.office365.com/.default')

function Wait-Tache {
    param($Tache)
    while (-not $Tache.IsCompleted) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 100
    }
    return $Tache.GetAwaiter().GetResult()
}

function Get-ClientMsal {
    if (-not ('Microsoft.Identity.Client.PublicClientApplicationBuilder' -as [type])) {
        $base = (Get-Module -Name ExchangeOnlineManagement).ModuleBase
        $dll = Get-ChildItem -LiteralPath $base -Recurse -Filter 'Microsoft.Identity.Client.dll' -ErrorAction SilentlyContinue |
            Sort-Object -Property @{ Expression = { $_.FullName -match 'netCore' } } -Descending | Select-Object -First 1
        if (-not $dll) { throw 'bibliothèque d''authentification introuvable dans le module Exchange Online' }
        Add-Type -LiteralPath $dll.FullName
    }
    return [Microsoft.Identity.Client.PublicClientApplicationBuilder]::Create($ClientExchange).
        WithAuthority('https://login.microsoftonline.com/organizations').
        WithRedirectUri('http://localhost').Build()
}

# Connexion unique : un jeton obtenu une fois sert à la session principale et aux fils de lecture
$script:SessionJeton = $null

function Connect-ExchangeUnique {
    # Renvoie $true si la connexion par jeton a réussi, $false si le script est passé par la connexion classique
    $script:SessionJeton = $null
    try {
        $msal = Get-ClientMsal
        $resultat = Wait-Tache ($msal.AcquireTokenInteractive($PorteeExchange).WithPrompt([Microsoft.Identity.Client.Prompt]::SelectAccount).ExecuteAsync())
    } catch {
        Write-Log "Connexion par jeton impossible ($($_.Exception.Message)) : connexion classique." 'WARN'
        Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop
        return $false
    }
    # -Organization : domaine du compte connecté, sinon identifiant du tenant
    $candidats = @()
    if ($resultat.Account -and ([string]$resultat.Account.Username) -match '@') { $candidats += ([string]$resultat.Account.Username -split '@')[-1] }
    if ($resultat.TenantId) { $candidats += [string]$resultat.TenantId }
    foreach ($organisation in $candidats) {
        try {
            Connect-ExchangeOnline -AccessToken $resultat.AccessToken -Organization $organisation -ShowBanner:$false -ErrorAction Stop
            $script:SessionJeton = @{ Msal = $msal; Resultat = $resultat; Organisation = $organisation }
            return $true
        } catch {
            Write-Log "Connexion par jeton refusée pour « $organisation » : $($_.Exception.Message)" 'WARN'
        }
    }
    Write-Log 'Connexion par jeton impossible : connexion classique.' 'WARN'
    Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop
    return $false
}

# Jeton de la connexion unique, renouvelé sans fenêtre s'il expire dans moins de 10 minutes
function Get-JetonExchange {
    $session = $script:SessionJeton
    if ($session.Resultat.ExpiresOn.UtcDateTime -lt (Get-Date).ToUniversalTime().AddMinutes(10)) {
        $session.Resultat = Wait-Tache ($session.Msal.AcquireTokenSilent($PorteeExchange, $session.Resultat.Account).ExecuteAsync())
    }
    return $session.Resultat
}

# Code exécuté par chaque fil : sa propre session Exchange (par jeton), puis lecture des boîtes de la file
$script:TravailleurExchange = {
    param($Etat, $Index, $File, $Sorties, $Journal)
    $ErrorActionPreference = 'Stop'
    $motifLimite = '(?i)throttl|too many|\b429\b|server ?busy|budget|micro ?delay|concurren|limite'
    try {
        Import-Module -Name ExchangeOnlineManagement -ErrorAction Stop
    } catch {
        $Journal.Enqueue("Fil $($Index + 1) : module Exchange Online non chargé, fil arrêté.")
        return
    }
    $versionConnectee = 0
    $echecsConnexion = 0
    while ($true) {
        if ($Index -ge $Etat.Limite) { break }    # fil retiré par la dégradation
        if ($versionConnectee -ne $Etat.VersionJeton) {
            try {
                Connect-ExchangeOnline -AccessToken $Etat.Jeton -Organization $Etat.Organisation -ShowBanner:$false `
                    -CommandName Get-InboxRule -SkipLoadingFormatData -ErrorAction Stop | Out-Null
                $versionConnectee = $Etat.VersionJeton
                $echecsConnexion = 0
            } catch {
                $echecsConnexion++
                if ($_.Exception.Message -match $motifLimite) {
                    $Etat.Limitations = $Etat.Limitations + 1
                    Start-Sleep -Seconds 30
                    continue
                }
                if ($echecsConnexion -ge 3) {
                    $Journal.Enqueue("Fil $($Index + 1) : connexion impossible ($($_.Exception.Message)), fil arrêté.")
                    break
                }
                Start-Sleep -Seconds 5
                continue
            }
        }
        $boite = $null
        if (-not $File.TryDequeue([ref]$boite)) { break }
        try {
            $regles = $null
            if ($Etat.Masquees) {
                try {
                    $regles = @(Get-InboxRule -Mailbox $boite -IncludeHidden -ErrorAction Stop -WarningAction SilentlyContinue)
                } catch [System.Management.Automation.ParameterBindingException] {
                    $Etat.Masquees = $false
                }
            }
            if ($null -eq $regles) { $regles = @(Get-InboxRule -Mailbox $boite -ErrorAction Stop -WarningAction SilentlyContinue) }
            $Sorties.Enqueue([pscustomobject]@{ Boite = $boite; Regles = $regles; Erreur = $null })
        } catch {
            $message = $_.Exception.Message
            if ($message -match $motifLimite) {
                $File.Enqueue($boite)                 # remise dans la file
                $Etat.Limitations = $Etat.Limitations + 1
                Start-Sleep -Seconds 30
            } elseif ($message -match '(?i)\b401\b|unauthori|expired|expir') {
                $File.Enqueue($boite)
                $versionConnectee = 0                 # reconnexion avec le jeton courant
                Start-Sleep -Seconds 10
            } else {
                $Sorties.Enqueue([pscustomobject]@{ Boite = $boite; Regles = $null; Erreur = $message })
            }
        }
    }
}

# Renvoie les boîtes non lues (à traiter ensuite boîte par boîte). Appelée depuis Invoke-ControleTransferts.
function Invoke-LectureParallele {
    param([string[]]$Boites, [string]$Organisation, [hashtable]$EtatLecture, [hashtable]$Compteurs, [int]$Total)

    if (-not $Organisation) {
        Write-Log 'Domaine initial du tenant introuvable : lecture boîte par boîte.' 'WARN'
        return $Boites
    }
    try {
        Write-Log "Plus de $SeuilParallele boîtes : lecture en parallèle sur $NbFilsMax fils." 'WARN'
        if ($script:SessionJeton) {
            # Connexion unique : même jeton, aucune nouvelle fenêtre
            $msal = $script:SessionJeton.Msal
            $jeton = Get-JetonExchange
        } else {
        $msal = Get-ClientMsal
        Write-Log 'Une seconde fenêtre de connexion Microsoft va s''ouvrir : choisissez le même compte. Aucune autorisation n''est à cocher.' 'WARN'
        Set-Progression 15 'Plus de 300 boîtes : seconde connexion pour la lecture en parallèle (même compte)'
        Start-Sleep -Seconds 2
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized
        [System.Windows.Forms.Application]::DoEvents()
        try {
            $jeton = Wait-Tache ($msal.AcquireTokenInteractive($PorteeExchange).WithPrompt([Microsoft.Identity.Client.Prompt]::SelectAccount).ExecuteAsync())
        } finally {
            $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
            $form.Activate()
        }
        }
    } catch {
        Write-Log "Lecture en parallèle impossible ($($_.Exception.Message)) : lecture boîte par boîte." 'WARN'
        return $Boites
    }

    $etat = [hashtable]::Synchronized(@{
        Jeton = $jeton.AccessToken; VersionJeton = 1; Limite = $NbFilsMax; Limitations = 0
        Masquees = $EtatLecture.Masquees; Organisation = $Organisation
    })
    $file = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
    foreach ($b in $Boites) { $file.Enqueue($b) }
    $sorties = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    $journal = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()

    $vider = {
        $ligne = $null
        while ($journal.TryDequeue([ref]$ligne)) { Write-Log $ligne 'WARN' }
        $sortie = $null
        while ($sorties.TryDequeue([ref]$sortie)) {
            $Compteurs.Faites++
            if ($sortie.Erreur) {
                $Compteurs.Erreurs++
                Write-Log "$($sortie.Boite) : règles illisibles ($($sortie.Erreur))" 'WARN'
            } else {
                Add-ConstatsRegles -AdresseBoite $sortie.Boite -Regles $sortie.Regles
            }
        }
    }

    $pool = [runspacefactory]::CreateRunspacePool(1, $NbFilsMax)
    $pool.Open()
    $travailleurs = @()
    try {
        for ($i = 0; $i -lt $NbFilsMax; $i++) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($script:TravailleurExchange).AddArgument($etat).AddArgument($i).AddArgument($file).AddArgument($sorties).AddArgument($journal)
            $travailleurs += [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke() }
        }
        Write-Log "$NbFilsMax fils de lecture démarrés."

        $expiration = $jeton.ExpiresOn.UtcDateTime
        $limitationsVues = 0
        $derniereBaisse = [datetime]::MinValue
        while (@($travailleurs | Where-Object { -not $_.Handle.IsCompleted }).Count -gt 0) {
            & $vider
            Set-Progression ([int](15 + 80 * $Compteurs.Faites / [Math]::Max(1, $Total))) "Boîtes lues : $($Compteurs.Faites) / $Total  ·  $($etat.Limite) fil(s)"

            # Dégradation : -2 fils à chaque limitation Microsoft, 30 s minimum entre deux baisses, jusqu'à 1
            if ($etat.Limitations -gt $limitationsVues) {
                $limitationsVues = $etat.Limitations
                if ($etat.Limite -gt 1 -and ((Get-Date) - $derniereBaisse).TotalSeconds -ge 30) {
                    $etat.Limite = [Math]::Max(1, $etat.Limite - 2)
                    $derniereBaisse = Get-Date
                    Write-Log "Limite Microsoft atteinte : passage à $($etat.Limite) fil(s)." 'WARN'
                }
            }

            # Renouvellement du jeton 10 min avant expiration (les fils se reconnectent d'eux-mêmes)
            if ($expiration -lt (Get-Date).ToUniversalTime().AddMinutes(10)) {
                try {
                    $jeton = Wait-Tache ($msal.AcquireTokenSilent($PorteeExchange, $jeton.Account).ExecuteAsync())
                    if ($script:SessionJeton) { $script:SessionJeton.Resultat = $jeton }
                    $etat.Jeton = $jeton.AccessToken
                    $etat.VersionJeton = $etat.VersionJeton + 1
                    $expiration = $jeton.ExpiresOn.UtcDateTime
                    Write-Log 'Jeton Exchange renouvelé.'
                } catch {
                    Write-Log "Renouvellement du jeton impossible : $($_.Exception.Message)" 'WARN'
                    $expiration = (Get-Date).ToUniversalTime().AddMinutes(30)
                }
            }
            Start-Sleep -Milliseconds 300
        }
        & $vider
    } finally {
        foreach ($t in $travailleurs) {
            try { [void]$t.PS.EndInvoke($t.Handle) } catch { }
            $t.PS.Dispose()
        }
        $pool.Close()
        $pool.Dispose()
    }

    $EtatLecture.Masquees = $etat.Masquees
    if (-not $etat.Masquees) { Write-Log 'Le module ne permet pas de lister les règles masquées : seules les règles visibles sont contrôlées.' 'WARN' }
    $restantes = [System.Collections.Generic.List[string]]::new()
    $b = $null
    while ($file.TryDequeue([ref]$b)) { $restantes.Add($b) }
    if ($restantes.Count -gt 0) { Write-Log "$($restantes.Count) boîte(s) non lue(s) en parallèle : lecture boîte par boîte." 'WARN' }
    return , $restantes.ToArray()
}

# ---------------------------------------------------------------------------------------------
# Contrôle complet (appelé par le bouton de l'interface)
# ---------------------------------------------------------------------------------------------
function Invoke-ControleTransferts {
    param([string]$Dossier)

    $constats = [System.Collections.Generic.List[object]]::new()
    $ajouter = {
        param($Gravite, $Boite, $Type, $Regle, $Activee, $Action, $Destinataires, $Externe, $DossierCible, $MotsCles, $Raison, $Identite)
        $constats.Add([pscustomobject][ordered]@{
            'Gravité'          = $Gravite
            'Boîte'            = $Boite
            'Type'             = $Type
            'Règle'            = $Regle
            'Activée'          = $Activee
            'Action'           = $Action
            'Destinataires'    = $Destinataires
            'Externe'          = $Externe
            'Dossier cible'    = $DossierCible
            'Mots-clés'        = $MotsCles
            'Raison'           = $Raison
            'Identifiant'      = $Identite
        })
    }

    Set-Progression 8 'Lecture de l''organisation'
    $organisation = Get-OrganizationConfig
    $nomTenant = if ($organisation.DisplayName) { [string]$organisation.DisplayName } else { [string]$organisation.Name }
    Write-Log "Organisation : $nomTenant"
    Set-StatutConnexion -Libelle $nomTenant

    $domaines = @(Get-AcceptedDomain | ForEach-Object { ([string]$_.DomainName).ToLowerInvariant() })
    Write-Log "Domaines acceptés : $($domaines -join ', ')"
    $initiaux = @(Get-AcceptedDomain | Where-Object { $_.InitialDomain } | ForEach-Object { [string]$_.DomainName })
    $domaineInitial = if ($initiaux.Count -gt 0) { $initiaux[0] } else { @($domaines | Where-Object { $_ -match '\.onmicrosoft\.com$' -and $_ -notmatch '\.mail\.onmicrosoft\.com$' })[0] }

    # Stratégies anti-spam sortantes : le transfert externe automatique doit rester bloqué
    Set-Progression 12 'Stratégies anti-spam sortantes'
    $transfertAutorise = $false
    try {
        foreach ($strategie in @(Get-HostedOutboundSpamFilterPolicy)) {
            $mode = [string]$strategie.AutoForwardingMode
            if ($mode -eq 'On') {
                $transfertAutorise = $true
                & $ajouter 'Info' '(tenant)' 'Stratégie anti-spam sortante' ([string]$strategie.Name) '' 'Transfert externe automatique : On' '' '' '' '' 'Le transfert automatique vers l''extérieur est autorisé par cette stratégie (à appliquer seulement à des exceptions documentées).' ([string]$strategie.Identity)
                Write-Log "Stratégie « $($strategie.Name) » : transfert externe automatique AUTORISÉ." 'WARN'
            } else {
                Write-Log "Stratégie « $($strategie.Name) » : transfert externe automatique $mode (bloqué)."
            }
        }
    } catch {
        Write-Log "Stratégies anti-spam sortantes illisibles avec ce compte : $($_.Exception.Message)" 'WARN'
    }

    Set-Progression 15 'Liste des boîtes aux lettres'
    $etatComptesConnu = $true
    try {
        $boites = @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, SharedMailbox `
            -Properties AccountDisabled, RecipientTypeDetails -ErrorAction Stop)
    } catch {
        $etatComptesConnu = $false
        Write-Log "État des comptes (désactivé ou non) illisible : $($_.Exception.Message). Les transferts externes seront classés « Faible »." 'WARN'
        $boites = @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, SharedMailbox -Properties RecipientTypeDetails)
    }
    $comptesDesactives = @{}
    foreach ($boite in $boites) { $comptesDesactives[([string]$boite.PrimarySmtpAddress).ToLowerInvariant()] = [bool]$boite.AccountDisabled }
    Write-Log "$($boites.Count) boîte(s) à contrôler (environ une seconde par boîte ; lecture en parallèle au-delà de $SeuilParallele boîtes)."

    $etatLecture = @{ Masquees = $true }
    $compteurs = @{ Erreurs = 0; Faites = 0 }

    # Les transferts configurés sur la boîte elle-même (ForwardingSmtpAddress / ForwardingAddress) ne sont pas remontés.

    # --- Règles de boîte de réception (analyse commune aux lectures séquentielle et parallèle)
    function Add-ConstatsRegles {
        param([string]$AdresseBoite, [object[]]$Regles)
        foreach ($regle in $Regles) {
        $nomRegle = [string]$regle.Name
        $transferts = @(Get-Destinataires -Valeurs (@($regle.ForwardTo) + @($regle.RedirectTo) + @($regle.ForwardAsAttachmentTo)))
        $supprime = [bool]$regle.DeleteMessage -or [bool]$regle.SoftDeleteMessage
        $dossierCible = [string]$regle.MoveToFolder
        $nomDossier = if ($dossierCible) { ($dossierCible -split '\\')[-1].Trim() } else { '' }
        $dossierCache = [bool]$nomDossier -and ($DossiersCaches -contains $nomDossier)
        $conditions = (@($regle.SubjectContainsWords) + @($regle.BodyContainsWords) + @($regle.SubjectOrBodyContainsWords) + @($regle.FromAddressContainsWords) | Where-Object { $_ }) -join ', '
        $motsFinanciers = $conditions -and ($conditions -match $MotifMotsFinanciers)
        $nomSuspect = ($nomRegle.Trim().Length -le 2) -or ($nomRegle -notmatch '[\p{L}\p{N}]')
        $masquee = ($regle.PSObject.Properties.Name -contains 'Hidden' -and [bool]$regle.Hidden) -or
                   ($regle.PSObject.Properties.Name -contains 'IsHidden' -and [bool]$regle.IsHidden)

        $externes = @($transferts | Where-Object { $_.Interne -ne $true -and (Test-AdresseExterne -Adresse $_.Adresse -Domaines $domaines) })
        # Ne retenir que les règles qui suppriment, cachent, ou transfèrent vers l'extérieur
        # (les transferts internes ne sont pas remontés)
        if ($externes.Count -eq 0 -and -not $supprime -and -not $dossierCache) { continue }
        $compteDesactive = [bool]$comptesDesactives[$AdresseBoite.ToLowerInvariant()]

        $actions = @()
        if (@($regle.ForwardTo).Count -gt 0 -and $regle.ForwardTo) { $actions += 'Transfert' }
        if (@($regle.RedirectTo).Count -gt 0 -and $regle.RedirectTo) { $actions += 'Redirection' }
        if (@($regle.ForwardAsAttachmentTo).Count -gt 0 -and $regle.ForwardAsAttachmentTo) { $actions += 'Transfert en pièce jointe' }
        if ($supprime) { $actions += 'Suppression' }
        if ($dossierCible) { $actions += 'Déplacement' }
        if ([bool]$regle.MarkAsRead) { $actions += 'Marqué comme lu' }

        $raisons = @()
        if ($externes.Count -gt 0) { $raisons += $(if ($compteDesactive) { 'transfert vers l''extérieur sur un compte désactivé' } else { 'transfert vers l''extérieur' }) }
        elseif ($transferts.Count -gt 0) { $raisons += 'transfert interne' }
        if ($supprime) { $raisons += 'supprime des mails' }
        $dossierRss = [bool]$nomDossier -and ($DossiersRss -contains $nomDossier)
        if ($dossierRss) { $raisons += "cache des mails dans le dossier « $nomDossier »" }
        elseif ($dossierCache) { $raisons += 'cache des mails dans un dossier peu consulté' }
        if ($motsFinanciers) { $raisons += 'cible des mots-clés financiers' }
        if ($nomSuspect) { $raisons += 'nom vide ou réduit à un signe' }
        if ($masquee) { $raisons += 'règle masquée' }
        if (-not $regle.Enabled) { $raisons += 'règle désactivée' }

        # Gravité : la règle désactivée garde la gravité de ce qu'elle ferait si elle était activée
        $gravite = if ($dossierRss) {
            'Critique'     # déplacement vers les flux RSS
        } elseif ($supprime -or $dossierCache) {
            'Grave'        # supprime ou cache des mails, mots-clés financiers ou non
        } elseif ($compteDesactive) {
            'Moyen'        # transfert externe sur un compte désactivé
        } else {
            'Faible'       # transfert externe sur un compte actif
        }

        & $ajouter $gravite $AdresseBoite 'Règle de boîte de réception' $nomRegle $(if ($regle.Enabled) { 'Oui' } else { 'Non' }) `
            ($actions -join ', ') (($transferts | ForEach-Object { $_.Adresse }) -join ', ') $(if ($externes.Count -gt 0) { 'Oui' } elseif ($transferts.Count -gt 0) { 'Non' } else { '' }) `
            $dossierCible $conditions (($raisons -join ', ').Substring(0, 1).ToUpper() + ($raisons -join ', ').Substring(1)) ([string]$regle.Identity)
        $niveau = if ($gravite -in @('Critique', 'Grave')) { 'ERROR' } else { 'WARN' }
        Write-Log "$AdresseBoite : règle « $nomRegle » ($gravite) : $($raisons -join ', ')" $niveau
    }
    }

    $restantes = @($boites | ForEach-Object { [string]$_.PrimarySmtpAddress })
    if ($restantes.Count -gt $SeuilParallele) {
        $restantes = @(Invoke-LectureParallele -Boites $restantes -Organisation $domaineInitial -EtatLecture $etatLecture -Compteurs $compteurs -Total $boites.Count)
        if ($script:SessionJeton -and $restantes.Count -gt 0) {
            # La lecture parallèle a pu durer plus d'une heure : session principale rafraîchie avec le jeton courant
            try {
                Connect-ExchangeOnline -AccessToken (Get-JetonExchange).AccessToken -Organization $script:SessionJeton.Organisation -ShowBanner:$false -ErrorAction Stop
            } catch {
                Write-Log "Reconnexion de la session principale impossible : $($_.Exception.Message)" 'WARN'
            }
        }
    }

    # Lecture boîte par boîte (cas général, et boîtes restantes après la lecture parallèle)
    foreach ($adresseBoite in $restantes) {
        $compteurs.Faites++
        Set-Progression ([int](15 + 80 * $compteurs.Faites / [Math]::Max(1, $boites.Count))) "Boîte $($compteurs.Faites) / $($boites.Count) : $adresseBoite"
        $regles = $null
        try {
            if ($etatLecture.Masquees) {
                try {
                    $regles = @(Get-InboxRule -Mailbox $adresseBoite -IncludeHidden -ErrorAction Stop -WarningAction SilentlyContinue)
                } catch [System.Management.Automation.ParameterBindingException] {
                    $etatLecture.Masquees = $false
                    Write-Log 'Le module ne permet pas de lister les règles masquées : seules les règles visibles sont contrôlées.' 'WARN'
                }
            }
            if ($null -eq $regles) {
                $regles = @(Get-InboxRule -Mailbox $adresseBoite -ErrorAction Stop -WarningAction SilentlyContinue)
            }
        } catch {
            $compteurs.Erreurs++
            Write-Log "$adresseBoite : règles illisibles ($($_.Exception.Message))" 'WARN'
            continue
        }
        Add-ConstatsRegles -AdresseBoite $adresseBoite -Regles $regles
    }
    $erreurs = $compteurs.Erreurs
    $masqueesDisponibles = $etatLecture.Masquees

    # --- Rapport HTML daté (preuve de contrôle)
    Set-Progression 97 'Écriture du rapport'
    if (-not (Test-Path -LiteralPath $Dossier)) { New-Item -Path $Dossier -ItemType Directory -Force | Out-Null }
    $ordre = @{ 'Critique' = 0; 'Grave' = 1; 'Moyen' = 2; 'Faible' = 3; 'Info' = 4 }
    $tries = @($constats | Sort-Object -Property @{ Expression = { $ordre[$_.'Gravité'] } }, 'Boîte')
    $nbCritiques = @($tries | Where-Object { $_.'Gravité' -eq 'Critique' }).Count
    $nbGraves = @($tries | Where-Object { $_.'Gravité' -eq 'Grave' }).Count
    $nbMoyens = @($tries | Where-Object { $_.'Gravité' -eq 'Moyen' }).Count
    $nbFaibles = @($tries | Where-Object { $_.'Gravité' -eq 'Faible' }).Count
    $nomFichierTenant = ($nomTenant -replace '[^\w\-]', '_')
    $chemin = Join-Path -Path $Dossier -ChildPath ('Controle-transferts_{0}_{1}.html' -f $nomFichierTenant, (Get-Date).ToString('yyyyMMdd-HHmm'))

    $titre = 'Contrôle des règles de transfert'
    $dateRapport = (Get-Date).ToString('dd/MM/yyyy à HH:mm', [System.Globalization.CultureInfo]::GetCultureInfo('fr-FR'))
    $css = $script:css + @'
.g-critique { color: var(--alerte); font-weight: bold; }
.g-grave { color: var(--accent); font-weight: bold; }
.g-moyen { font-weight: bold; }
.kpi.orange { border-left-color: var(--accent); }
table.constats { table-layout: fixed; }
/* Adaptation à la largeur de l'écran : pas de défilement horizontal, les textes longs passent à la ligne */
.jesto-header .in, .jesto-footer .in, main { max-width: 1600px; }
th { white-space: normal; }
td { overflow-wrap: anywhere; }
@media (max-width: 700px) {
  main { padding-left: .75rem; padding-right: .75rem; }
  table { font-size: .82rem; }
  td, th { padding: .4rem .45rem; }
  /* Petit écran : chaque constat devient une fiche */
  table.constats, table.constats tbody, table.constats tr, table.constats td { display: block; width: 100%; }
  table.constats thead, table.constats colgroup { display: none; }
  table.constats tr { border: 1px solid var(--border); border-radius: 6px; margin-bottom: .6rem; }
  table.constats td { border-bottom: none; padding: .25rem .6rem; }
  table.constats td:empty { display: none; }
  table.constats td::before { content: attr(data-label) " : "; font-weight: bold; color: var(--text-muted); }
}

.kpi.rouge { border-left-color: var(--alerte); }
'@
    $html = [System.Text.StringBuilder]::new()
    [void]$html.Append("<!DOCTYPE html>`n<html lang=`"fr`">`n<head>`n<meta charset=`"utf-8`">`n<meta name=`"viewport`" content=`"width=device-width, initial-scale=1`">`n")
    [void]$html.Append("<title>$(Get-TexteHtml $titre) – $(Get-TexteHtml $nomTenant)</title>`n<style>$css</style>`n</head>`n<body>`n")
    [void]$html.Append("<header class=`"jesto-header`"><div class=`"in`"><img class=`"jesto-logo`" src=`"$($script:LogoRapport)`" alt=`"Jesto Informatique`"><span class=`"jesto-brand`">Jesto Informatique</span><span class=`"jesto-doc-title`">$(Get-TexteHtml $nomTenant)</span></div></header>`n<main>`n")
    [void]$html.Append("<h1>$(Get-TexteHtml $titre)</h1>`n<p class=`"jesto-version`">$(Get-TexteHtml $nomTenant) – contrôle du $dateRapport – $($boites.Count) boîte(s) contrôlée(s) – script version $VersionScript</p>`n")

    [void]$html.Append("<div class=`"kpis`">")
    [void]$html.Append("<div class=`"kpi rouge`"><div class=`"val`">$nbCritiques</div><div class=`"lib`">critique(s) : mails cachés dans les flux RSS</div></div>")
    [void]$html.Append("<div class=`"kpi orange`"><div class=`"val`">$nbGraves</div><div class=`"lib`">grave(s) : règle qui supprime ou cache des mails</div></div>")
    [void]$html.Append("<div class=`"kpi`"><div class=`"val`">$nbMoyens</div><div class=`"lib`">moyen(s) : transfert externe sur un compte désactivé</div></div>")
    [void]$html.Append("<div class=`"kpi`"><div class=`"val`">$nbFaibles</div><div class=`"lib`">faible(s) : transfert externe sur un compte actif</div></div>")
    [void]$html.Append("<div class=`"kpi`"><div class=`"val`">$($boites.Count)</div><div class=`"lib`">boîte(s) contrôlée(s)</div></div>")
    [void]$html.Append("</div>`n")
    if ($transfertAutorise) {
        [void]$html.Append("<div class=`"card alerte`"><strong>Transfert externe automatique autorisé :</strong> au moins une stratégie anti-spam sortante laisse partir les transferts automatiques vers l’extérieur. Microsoft les bloque par défaut ; ne gardez cette autorisation que pour des exceptions documentées.</div>`n")
    }
    if (-not $etatComptesConnu) {
        [void]$html.Append("<div class=`"card alerte`">L’état des comptes (désactivé ou non) n’a pas pu être lu : tous les transferts externes sont classés « Faible ».</div>`n")
    }
    if ($erreurs -gt 0) {
        [void]$html.Append("<div class=`"card alerte`">$erreurs boîte(s) n’ont pas pu être lues avec ce compte : elles ne sont pas contrôlées.</div>`n")
    }

    [void]$html.Append("<h2>Constats ($($tries.Count))</h2>`n")
    if ($tries.Count -eq 0) {
        [void]$html.Append("<p>Aucun transfert ni règle suspecte trouvé.</p>`n")
    } else {
        [void]$html.Append("<div class=`"table-wrap`"><table class=`"constats`"><colgroup><col style=`"width:9%`"><col style=`"width:17%`"><col style=`"width:15%`"><col style=`"width:13%`"><col style=`"width:18%`"><col style=`"width:28%`"></colgroup><thead><tr><th>Gravité</th><th>Boîte</th><th>Règle</th><th>Action</th><th>Destination</th><th>Raison</th></tr></thead><tbody>`n")
        foreach ($constat in $tries) {
            $classe = switch ($constat.'Gravité') { 'Critique' { 'g-critique' } 'Grave' { 'g-grave' } 'Moyen' { 'g-moyen' } default { '' } }
            $motsHtml = if ($constat.'Mots-clés') { '<br><span class="muted">Mots-clés : ' + (Get-TexteHtml $constat.'Mots-clés') + '</span>' } else { '' }
            if ($constat.'Type' -eq 'Règle de boîte de réception') {
                $regleTexte = if ($constat.'Règle') { Get-TexteHtml $constat.'Règle' } else { '<em>(sans nom)</em>' }
                if ($constat.'Activée' -eq 'Non') { $regleTexte += '<br><span class="muted">désactivée</span>' }
            } else {
                $regleTexte = '<em>' + (Get-TexteHtml $constat.'Type') + '</em>' + $(if ($constat.'Règle') { '<br>' + (Get-TexteHtml $constat.'Règle') } else { '' })
            }
            $destination = @()
            if ($constat.'Destinataires') { $destination += Get-TexteHtml $constat.'Destinataires' }
            if ($constat.'Dossier cible') { $destination += 'Dossier : ' + (Get-TexteHtml ($constat.'Dossier cible' -replace '^[^\\]*\\', '')) }
            [void]$html.Append("<tr><td data-label=`"Gravité`" class=`"$classe`">$(Get-TexteHtml $constat.'Gravité')</td><td data-label=`"Boîte`">$(Get-TexteHtml $constat.'Boîte')</td><td data-label=`"Règle`">$regleTexte</td><td data-label=`"Action`">$(Get-TexteHtml $constat.'Action')</td><td data-label=`"Destination`">$($destination -join '<br>')</td><td data-label=`"Raison`">$(Get-TexteHtml $constat.'Raison')$motsHtml</td></tr>`n")
        }
        [void]$html.Append("</tbody></table></div>`n")
    }

    [void]$html.Append("<h2>Si vous trouvez une règle suspecte</h2>`n<ul>`n")
    [void]$html.Append("<li>Ne la supprimez pas tout de suite : elle fait partie des preuves.</li>`n")
    [void]$html.Append("<li>Traitez le compte : révocation des sessions, changement de mot de passe, vérification de la double authentification, analyse des journaux de connexion et des mails envoyés.</li>`n")
    [void]$html.Append("<li>Prévenez votre banque si un virement est en cours, et déposez plainte : c’est aussi une condition de nombreuses garanties d’assurance.</li>`n")
    [void]$html.Append("<li>Une règle qui range des mails dans « Archive » peut être légitime : vérifiez avec l’utilisateur avant de conclure.</li>`n")
    if (-not $masqueesDisponibles) { [void]$html.Append("<li>Les règles masquées n’ont pas pu être contrôlées avec cette version du module Exchange Online.</li>`n") }
    [void]$html.Append("<li>Script en lecture seule : rien n’a été modifié ni supprimé.</li>`n</ul>`n")
    [void]$html.Append("</main>`n<footer class=`"jesto-footer`"><div class=`"in`"><img src=`"$($script:LogoRapport)`" alt=`"`"><span class=`"brand`">Jesto Informatique</span><span class=`"right`">www.jesto.fr – version $VersionScript</span></div></footer>`n</body>`n</html>`n")
    Set-Content -LiteralPath $chemin -Value $html.ToString() -Encoding utf8

    # Lignes de l'export CSV (une ligne « Aucune » si rien n'est trouvé : le fichier reste une preuve de contrôle)
    $lignesCsv = if ($tries.Count -gt 0) { $tries } else {
        @([pscustomobject][ordered]@{ 'Gravité' = 'Aucune'; 'Boîte' = "$($boites.Count) boîte(s) contrôlée(s)"; 'Type' = ''; 'Règle' = ''; 'Activée' = ''; 'Action' = ''; 'Destinataires' = ''; 'Externe' = ''; 'Dossier cible' = ''; 'Mots-clés' = ''; 'Raison' = 'Aucun transfert ni règle suspecte trouvé'; 'Identifiant' = '' })
    }

    return [pscustomobject]@{
        LignesCsv         = @($lignesCsv)
        Tenant            = $nomTenant
        Chemin            = $chemin
        NbBoites          = $boites.Count
        Erreurs           = $erreurs
        Constats          = $tries
        Critiques         = $nbCritiques
        Graves            = $nbGraves
        Moyens            = $nbMoyens
        Faibles           = $nbFaibles
        TransfertAutorise = $transfertAutorise
        Masquees          = $masqueesDisponibles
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
    Subtitle = "Règles de transfert · Exchange Online"
    Title    = "Règles de transfert et fraude au virement"
    Version  = "V2.0"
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
    -PageTitle "Règles de transfert et fraude au virement" `
    -PageSub "Repérez les boîtes mail qui transfèrent ou cachent des messages, signe fréquent d'un compte espionné."
$p2 = Add-Step -Index 2 -NavTitle "Résultat" -NavSub "Constats et fichier" `
    -PageTitle "Résultat du contrôle" -PageSub "Constats classés par gravité ; le détail complet est dans le rapport HTML, exportable en CSV."

# --- Page 1 : réglages
$cardFichier = New-Card -Parent $p1.Scroll -X 24 -Y 20 -W $CW -H 118 `
    -Title "Rapport" -Subtitle "Un rapport HTML daté sera enregistré dans ce dossier : c'est votre preuve de contrôle."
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

$cardInfo = New-Card -Parent $p1.Scroll -X 24 -Y 154 -W $CW -H 176 `
    -Title "Avant de commencer" -Subtitle "Lecture seule : rien n'est modifié ni supprimé dans vos boîtes mail."
New-Texte -Parent $cardInfo -X $CL -Y 66 -W 690 -H 104 -Font $F.Base -Color $C.TextDark -Text (
    "•  Connectez-vous avec un compte administrateur Microsoft 365, ou au moins « Lecteur général ».`r`n" +
    "•  Une fenêtre de connexion Microsoft va s'ouvrir. Aucune demande d'autorisation n'est attendue : " +
    "si l'une s'affiche, ne cochez pas « Consentir au nom de votre organisation ».`r`n" +
    "•  Comptez environ une seconde par boîte ; au-delà de 300 boîtes, lecture en parallèle.`r`n" +
    "•  Si une règle suspecte est trouvée, ne la supprimez pas tout de suite : c'est une preuve.") | Out-Null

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

$btnControler = New-Pill -Parent $p1.Bar -Text "Se connecter et contrôler" -X 552 -Y 11 -W 224 -H 38 -Kind 'primary'

# --- Page 2 : résultat
$cardSynthese = New-Card -Parent $p2.Scroll -X 24 -Y 20 -W $CW -H 150 `
    -Title "Synthèse" -Subtitle ""
$lblVerdict = New-Texte -Parent $cardSynthese -X $CL -Y 48 -W 690 -H 30 -Font $F.PageTitle -Text ""
$lblCompteurs = New-Texte -Parent $cardSynthese -X $CL -Y 82 -W 690 -H 22 -Font $F.Input -Text ""
$lblDetails = New-Texte -Parent $cardSynthese -X $CL -Y 106 -W 690 -H 40 -Font $F.CardSub -Color $C.TextMuted -Text ""

$cardListe = New-Card -Parent $p2.Scroll -X 24 -Y 186 -W $CW -H 262 `
    -Title "Constats" -Subtitle "Critique : vers Flux RSS. Grave : supprime ou cache. Moyen / Faible : transfert externe, compte désactivé / actif."
$grille = [System.Windows.Forms.DataGridView]::new()
$grille.Location = [System.Drawing.Point]::new($CL, 66)
$grille.Size = [System.Drawing.Size]::new(688, 182)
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
foreach ($colonne in @(@('Gravité', 12), @('Boîte', 26), @('Règle', 16), @('Raison', 46))) {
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
    if ($R.Critiques -gt 0) {
        $lblVerdict.Text = "$($R.Critiques) règle(s) qui cachent des mails dans les flux RSS"
        $lblVerdict.ForeColor = $C.Error
    } elseif ($R.Graves -gt 0) {
        $lblVerdict.Text = "$($R.Graves) règle(s) qui suppriment ou cachent des mails"
        $lblVerdict.ForeColor = $C.Error
    } elseif ($R.Moyens -gt 0) {
        $lblVerdict.Text = "$($R.Moyens) transfert(s) externe(s) sur des comptes désactivés"
        $lblVerdict.ForeColor = $C.Warn
    } elseif ($R.Faibles -gt 0) {
        $lblVerdict.Text = "$($R.Faibles) transfert(s) vers l'extérieur à vérifier"
        $lblVerdict.ForeColor = $C.TextDark
    } else {
        $lblVerdict.Text = "Aucune règle suspecte"
        $lblVerdict.ForeColor = $C.Success
    }
    $lblCompteurs.Text = "$($R.NbBoites) boîte(s) contrôlée(s)  ·  Critique : $($R.Critiques)  ·  Grave : $($R.Graves)  ·  Moyen : $($R.Moyens)  ·  Faible : $($R.Faibles)"
    $details = @()
    if ($R.TransfertAutorise) { $details += "Une stratégie anti-spam sortante AUTORISE le transfert externe automatique." }
    else { $details += "Transfert externe automatique bloqué par les stratégies anti-spam sortantes lues." }
    if ($R.Erreurs -gt 0) { $details += "$($R.Erreurs) boîte(s) n'ont pas pu être lues (voir le journal)." }
    if (-not $R.Masquees) { $details += "Règles masquées non contrôlées (option non disponible dans le module)." }
    $lblDetails.Text = $details -join '  '
    $lblDetails.ForeColor = if ($R.TransfertAutorise -or $R.Erreurs -gt 0) { $C.Warn } else { $C.TextMuted }

    $grille.Rows.Clear()
    foreach ($constat in $R.Constats) {
        $index = $grille.Rows.Add($constat.'Gravité', $constat.'Boîte', $constat.'Règle', $constat.'Raison')
        $couleur = switch ($constat.'Gravité') { 'Critique' { $C.Error } 'Grave' { $C.Warn } default { $C.TextDark } }
        $grille.Rows[$index].Cells[0].Style.ForeColor = $couleur
    }
}

$btnControler.Add_Click({
    $btnControler.Enabled = $false
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        $dossier = $txtDossier.Text.Trim()
        if (-not $dossier) { $dossier = [Environment]::GetFolderPath('MyDocuments'); $txtDossier.Text = $dossier }

        Set-Progression 3 'Connexion à Exchange Online'
        Write-Log "Connexion à Exchange Online : cette fenêtre se réduit le temps de la connexion Microsoft, puis revient."
        Write-Log "Aucune demande d'autorisation n'est attendue ; si l'une s'affiche, ne cochez pas « Consentir au nom de votre organisation »." "WARN"
        if (Get-ConnectionInformation -ErrorAction SilentlyContinue) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized   # la fenêtre Microsoft passe au premier plan
        [System.Windows.Forms.Application]::DoEvents()
        try {
            if (Connect-ExchangeUnique) { Write-Log 'Connexion unique par jeton.' 'OK' }
        } finally {
            $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
            $form.Activate()
        }
        Write-Log "Connecté." "OK"
        $infoConnexion = @(Get-ConnectionInformation -ErrorAction SilentlyContinue)[0]
        Set-StatutConnexion -Libelle $(if ($infoConnexion -and $infoConnexion.UserPrincipalName) { [string]$infoConnexion.UserPrincipalName } else { 'Exchange Online' })

        $script:Resultat = Invoke-ControleTransferts -Dossier $dossier
        Set-Progression 100 'Contrôle terminé'
        Write-Log "Rapport enregistré : $($script:Resultat.Chemin)" "OK"
        Set-ConnectionState -Connected $true -Tenant $script:Resultat.Tenant
        Show-Resultat -R $script:Resultat
        Select-Page 2
    } catch {
        Set-Progression 0 'Échec'
        Write-Log "Échec : $($_.Exception.Message)" "ERROR"
        Show-Erreur "Le contrôle n'a pas pu aboutir :`r`n`r`n$($_.Exception.Message)"
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        $btnControler.Enabled = $true
    }
})

# ============================================================================
#  DEMARRAGE
# ============================================================================
$form.Add_Shown({
    $form.Activate()
    Write-Log "Prêt. Cliquez sur « Se connecter et contrôler »."
})

$form.Add_FormClosing({
    if (Get-ConnectionInformation -ErrorAction SilentlyContinue) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
})

Show-PageCore 1
[void]$form.ShowDialog()
