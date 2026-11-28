<# :
@echo off
rem ==========================================================================
rem  Lanceur des scripts publics JESTO - version 1.2 - 2026-11-28
rem  https://github.com/JESTO-IT/Scripts_Publics
rem  Double-cliquez sur ce fichier : un menu liste les scripts disponibles,
rem  telecharge la derniere version de celui choisi et le lance.
rem
rem  IMPORTANT : cette partie batch doit rester en ASCII pur (aucun accent) et
rem  sans "chcp" : cmd lit le fichier par position d'octets, et un accent ou un
rem  changement de page de code decale la lecture des lignes suivantes.
rem ==========================================================================
setlocal
title Scripts JESTO
set "LAUNCHER=%~f0"
set "PWSH="

rem --- Recherche de PowerShell 7
if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "PWSH=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not defined PWSH for /f "delims=" %%P in ('where pwsh 2^>nul') do if not defined PWSH set "PWSH=%%P"
if defined PWSH goto :lancer

echo.
echo  PowerShell 7 n'est pas installe sur cet ordinateur.
echo  Il est necessaire pour lancer les scripts JESTO.
echo.
where winget >nul 2>&1
if errorlevel 1 goto :sanswinget

choice /C ON /N /M " Voulez-vous l'installer maintenant ? Tapez O pour oui, N pour non : "
if errorlevel 2 goto :refus

echo.
echo  Installation en cours. Si Windows demande une autorisation, acceptez-la.
echo.
winget install --id Microsoft.PowerShell --exact --source winget --accept-package-agreements --accept-source-agreements
if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "PWSH=%ProgramFiles%\PowerShell\7\pwsh.exe"
if defined PWSH goto :lancer
echo.
echo  L'installation n'a pas abouti.
echo  Installez PowerShell 7 depuis cette page, puis relancez ce fichier :
echo  https://aka.ms/install-powershell
goto :fin

:sanswinget
echo  L'installation automatique n'est pas possible sur cet ordinateur.
echo  Installez PowerShell 7 depuis cette page, puis relancez ce fichier :
echo  https://aka.ms/install-powershell
goto :fin

:refus
echo.
echo  Installation annulee. Les scripts ne peuvent pas etre lances sans PowerShell 7.
goto :fin

:lancer
"%PWSH%" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Get-Content -LiteralPath $env:LAUNCHER -Raw -Encoding UTF8)))"

:fin
echo.
pause
exit /b
#>

# ============================================================================
#  Partie PowerShell 7 : menu des scripts du dépôt GitHub
# ============================================================================
$ErrorActionPreference = 'Stop'
$Proprietaire = 'JESTO-IT'
$Depot        = 'Scripts_Publics'
$Branche      = 'main'
$DossierTemp  = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath 'JESTO-Scripts'
$Entetes      = @{ 'User-Agent' = 'JESTO-Lanceur'; 'Accept' = 'application/vnd.github+json' }

function Show-Bandeau {
    Clear-Host
    Write-Host ''
    Write-Host '  =====================================================' -ForegroundColor Cyan
    Write-Host '                 Scripts JESTO Informatique' -ForegroundColor Cyan
    Write-Host '                         www.jesto.fr' -ForegroundColor DarkCyan
    Write-Host '  =====================================================' -ForegroundColor Cyan
    Write-Host ''
}

Show-Bandeau
Write-Host '  Recherche des scripts disponibles...' -ForegroundColor Gray
try {
    # Arborescence complète du dépôt : les scripts peuvent être rangés dans des dossiers (365, Réseau...)
    $arbre = Invoke-RestMethod -Uri "https://api.github.com/repos/$Proprietaire/$Depot/git/trees/$($Branche)?recursive=1" -Headers $Entetes -TimeoutSec 30
} catch {
    Write-Host ''
    Write-Host '  Impossible de récupérer la liste des scripts.' -ForegroundColor Red
    Write-Host '  Vérifiez votre connexion Internet, puis relancez ce fichier.' -ForegroundColor Red
    Write-Host "  Détail : $($_.Exception.Message)" -ForegroundColor DarkGray
    return
}

$scripts = @($arbre.tree | Where-Object { $_.type -eq 'blob' -and $_.path -like '*.ps1' } | ForEach-Object {
    $segments = $_.path -split '/'
    $nomFichier = $segments[-1]
    [pscustomobject]@{
        Dossier = if ($segments.Count -gt 1) { ($segments[0..($segments.Count - 2)] -join ' / ') } else { 'Général' }
        Fichier = $nomFichier
        Libelle = $nomFichier -replace '\.ps1$', '' -replace '_v\d+(\.\d+)*$', '' -replace '[-_]', ' '
        Url     = 'https://raw.githubusercontent.com/{0}/{1}/{2}/{3}' -f $Proprietaire, $Depot, $Branche, (($segments | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/')
    }
} | Sort-Object -Property Dossier, Libelle)
if ($scripts.Count -eq 0) {
    Write-Host ''
    Write-Host '  Aucun script disponible pour le moment.' -ForegroundColor Yellow
    return
}

while ($true) {
    Show-Bandeau
    Write-Host '  Choisissez un script :' -ForegroundColor White
    Write-Host ''
    $dossierCourant = $null
    for ($i = 0; $i -lt $scripts.Count; $i++) {
        if ($scripts[$i].Dossier -ne $dossierCourant) {
            $dossierCourant = $scripts[$i].Dossier
            Write-Host ''
            Write-Host "  $dossierCourant" -ForegroundColor DarkCyan
        }
        Write-Host ('   {0,2}. {1}' -f ($i + 1), $scripts[$i].Libelle)
    }
    Write-Host ''
    Write-Host '    0. Quitter'
    Write-Host ''
    $saisie = Read-Host '  Votre choix'

    $numero = 0
    if (-not [int]::TryParse($saisie, [ref]$numero) -or $numero -lt 0 -or $numero -gt $scripts.Count) {
        Write-Host '  Choix invalide. Tapez un des numéros affichés.' -ForegroundColor Yellow
        Start-Sleep -Seconds 2
        continue
    }
    if ($numero -eq 0) { break }

    $script = $scripts[$numero - 1]
    if (-not (Test-Path -LiteralPath $DossierTemp)) { New-Item -Path $DossierTemp -ItemType Directory -Force | Out-Null }
    $chemin = Join-Path -Path $DossierTemp -ChildPath $script.Fichier

    try {
        Write-Host ''
        Write-Host "  Téléchargement de la dernière version de $($script.Fichier)..." -ForegroundColor Gray
        Invoke-WebRequest -Uri $script.Url -OutFile $chemin -Headers $Entetes -TimeoutSec 60
        Write-Host '  Lancement du script.' -ForegroundColor Gray
        Write-Host ''
        & (Join-Path -Path $PSHOME -ChildPath 'pwsh.exe') -NoLogo -NoProfile -ExecutionPolicy Bypass -File $chemin
    } catch {
        Write-Host "  Le script n'a pas pu être téléchargé ou lancé : $($_.Exception.Message)" -ForegroundColor Red
    } finally {
        if (Test-Path -LiteralPath $chemin) { Remove-Item -LiteralPath $chemin -Force -ErrorAction SilentlyContinue }
    }

    Write-Host ''
    Read-Host '  Script terminé. Appuyez sur Entrée pour revenir au menu' | Out-Null
}
