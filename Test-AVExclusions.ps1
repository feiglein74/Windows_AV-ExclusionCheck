# AV-Ausnahmen Prüfer
# Prüft Antivirus-Ausnahmen für verschiedene AV-Programme

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("Defender", "Sophos", "ESET", "Alle")]
    [string]$AVProgram = "Alle",
    
    [Parameter(Mandatory=$false)]
    [switch]$ExportToCSV,
    
    [Parameter(Mandatory=$false)]
    [string]$ExportPath = ".\AV_Ausnahmen_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
)

function Get-ActiveAVProducts {
    Write-Host "`n=== Installierte Antivirus-Programme ===" -ForegroundColor Cyan
    
    try {
        # Abfrage über Windows Security Center
        $avProducts = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue
        
        if ($avProducts) {
            foreach ($av in $avProducts) {
                $state = $av.productState
                # Status-Decode: Bit 12-15 = Enabled Status, Bit 16-19 = Update Status
                $hex = [Convert]::ToString($state, 16).PadLeft(6, '0')
                $enabled = ($hex.Substring(2, 2) -eq "10" -or $hex.Substring(2, 2) -eq "11")
                $updated = ($hex.Substring(0, 2) -eq "00" -or $hex.Substring(0, 2) -eq "10")
                
                $statusColor = if ($enabled) { "Green" } else { "Red" }
                $statusText = if ($enabled) { "AKTIV" } else { "INAKTIV" }
                
                Write-Host "`n  Produkt: " -NoNewline
                Write-Host $av.displayName -ForegroundColor White
                Write-Host "  Status:  " -NoNewline
                Write-Host $statusText -ForegroundColor $statusColor
                Write-Host "  Pfad:    $($av.pathToSignedProductExe)" -ForegroundColor Gray
            }
        } else {
            Write-Host "  Keine AV-Programme über Security Center gefunden" -ForegroundColor Yellow
        }
        
        # Zusätzlich: Windows Defender Status
        try {
            $defenderStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
            if ($defenderStatus) {
                Write-Host "`n  Windows Defender:" -ForegroundColor White
                Write-Host "  Echtzeitschutz: " -NoNewline
                if ($defenderStatus.RealTimeProtectionEnabled) {
                    Write-Host "AKTIV" -ForegroundColor Green
                } else {
                    Write-Host "INAKTIV" -ForegroundColor Red
                }
                Write-Host "  AntiSpyware:    " -NoNewline
                if ($defenderStatus.AntiSpywareEnabled) {
                    Write-Host "AKTIV" -ForegroundColor Green
                } else {
                    Write-Host "INAKTIV" -ForegroundColor Red
                }
                Write-Host "  AntiVirus:      " -NoNewline
                if ($defenderStatus.AntivirusEnabled) {
                    Write-Host "AKTIV" -ForegroundColor Green
                } else {
                    Write-Host "INAKTIV" -ForegroundColor Red
                }
            }
        } catch {
            # Defender nicht verfügbar
        }
        
    } catch {
        Write-Host "  Fehler beim Abrufen der AV-Produkte: $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Get-DefenderExclusions {
    Write-Host "`n=== Windows Defender Ausnahmen ===" -ForegroundColor Cyan
    
    try {
        $preferences = Get-MpPreference -ErrorAction Stop
        
        # Pfad-Ausnahmen
        Write-Host "`n[Pfad-Ausnahmen]" -ForegroundColor Yellow
        if ($preferences.ExclusionPath) {
            $preferences.ExclusionPath | ForEach-Object { Write-Host "  $_" -ForegroundColor Green }
        } else {
            Write-Host "  Keine Pfad-Ausnahmen konfiguriert" -ForegroundColor Gray
        }
        
        # Prozess-Ausnahmen
        Write-Host "`n[Prozess-Ausnahmen]" -ForegroundColor Yellow
        if ($preferences.ExclusionProcess) {
            $preferences.ExclusionProcess | ForEach-Object { Write-Host "  $_" -ForegroundColor Green }
        } else {
            Write-Host "  Keine Prozess-Ausnahmen konfiguriert" -ForegroundColor Gray
        }
        
        # Dateierweiterungs-Ausnahmen
        Write-Host "`n[Dateierweiterungs-Ausnahmen]" -ForegroundColor Yellow
        if ($preferences.ExclusionExtension) {
            $preferences.ExclusionExtension | ForEach-Object { Write-Host "  $_" -ForegroundColor Green }
        } else {
            Write-Host "  Keine Dateierweiterungs-Ausnahmen konfiguriert" -ForegroundColor Gray
        }
        
        # IP-Adress-Ausnahmen
        Write-Host "`n[IP-Adress-Ausnahmen]" -ForegroundColor Yellow
        if ($preferences.ExclusionIpAddress) {
            $preferences.ExclusionIpAddress | ForEach-Object { Write-Host "  $_" -ForegroundColor Green }
        } else {
            Write-Host "  Keine IP-Adress-Ausnahmen konfiguriert" -ForegroundColor Gray
        }
        
        # Rückgabe für Export
        $exclusions = @()
        
        if ($preferences.ExclusionPath) {
            $preferences.ExclusionPath | ForEach-Object {
                $exclusions += [PSCustomObject]@{
                    AVProgram = "Windows Defender"
                    Typ = "Pfad"
                    Wert = $_
                }
            }
        }
        
        if ($preferences.ExclusionProcess) {
            $preferences.ExclusionProcess | ForEach-Object {
                $exclusions += [PSCustomObject]@{
                    AVProgram = "Windows Defender"
                    Typ = "Prozess"
                    Wert = $_
                }
            }
        }
        
        if ($preferences.ExclusionExtension) {
            $preferences.ExclusionExtension | ForEach-Object {
                $exclusions += [PSCustomObject]@{
                    AVProgram = "Windows Defender"
                    Typ = "Dateierweiterung"
                    Wert = $_
                }
            }
        }
        
        if ($preferences.ExclusionIpAddress) {
            $preferences.ExclusionIpAddress | ForEach-Object {
                $exclusions += [PSCustomObject]@{
                    AVProgram = "Windows Defender"
                    Typ = "IP-Adresse"
                    Wert = $_
                }
            }
        }
        
        return $exclusions
        
    } catch {
        Write-Host "`nFehler beim Abrufen der Defender-Ausnahmen: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Hinweis: Dieses Skript benötigt Administratorrechte!" -ForegroundColor Yellow
        return @()
    }
}

function Get-SophosExclusions {
    Write-Host "`n=== Sophos Endpoint Ausnahmen ===" -ForegroundColor Cyan

    $exclusions = @()

    try {
        # Sophos speichert Exclusions in Management\State\Namespaces\CORE\<timestamp>\exclusions
        $coreBasePath = "HKLM:\SOFTWARE\Sophos\Management\State\Namespaces\CORE"

        $foundSophos = $false

        # Prüfe ob Sophos installiert ist
        if (Test-Path $coreBasePath) {
            $foundSophos = $true

            # Finde den aktuellen Timestamp-Ordner (neuesten nehmen)
            $timestampFolders = Get-ChildItem -Path $coreBasePath -ErrorAction SilentlyContinue |
                                Where-Object { $_.PSChildName -match '^\d+$' } |
                                Sort-Object PSChildName -Descending

            if ($timestampFolders) {
                $latestFolder = $timestampFolders[0]
                $exclusionsPath = Join-Path $latestFolder.PSPath "exclusions"

                if (Test-Path $exclusionsPath) {
                    Write-Host "  [Exclusions gefunden in: $($latestFolder.PSChildName)]" -ForegroundColor Gray

                    # Alle exclusion_XXXXXX Einträge durchgehen
                    Get-ChildItem -Path $exclusionsPath -ErrorAction SilentlyContinue |
                        Where-Object { $_.PSChildName -like "exclusion_*" } |
                        Sort-Object PSChildName | ForEach-Object {

                        $properties = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue

                        if ($properties -and $properties.path) {
                            # Typ bestimmen (on-access Pfad vs. Prozess)
                            $type = if ($properties.type -eq "process") {
                                "Prozess"
                            } elseif ($properties.type -eq "on-access") {
                                # Prüfe ob es eine Dateierweiterung ist (*.ext)
                                if ($properties.path -match '^\*\.\w+$') {
                                    "Dateierweiterung"
                                } else {
                                    "Pfad"
                                }
                            } else {
                                "Allgemein"
                            }

                            $source = if ($properties.source) { " ($($properties.source))" } else { "" }

                            Write-Host "  [$type]$source $($properties.path)" -ForegroundColor Green

                            $exclusions += [PSCustomObject]@{
                                AVProgram = "Sophos Endpoint"
                                Typ = $type
                                Wert = $properties.path
                                Quelle = $properties.source
                            }
                        }
                    }
                } else {
                    Write-Host "  Keine Exclusions-Daten gefunden" -ForegroundColor Gray
                }
            }
        }

        # Legacy-Pfade für ältere Sophos-Versionen (optional)
        $legacyPaths = @(
            "HKLM:\SOFTWARE\Sophos\SavService\ThreatDetection\Exclusions",
            "HKLM:\SOFTWARE\Sophos\SavService\Application\Exclusions"
        )

        foreach ($legacyPath in $legacyPaths) {
            if (Test-Path $legacyPath) {
                $foundSophos = $true
                Write-Host "`n  [Legacy-Pfad gefunden: $legacyPath]" -ForegroundColor Yellow

                Get-ChildItem -Path $legacyPath -ErrorAction SilentlyContinue | ForEach-Object {
                    $properties = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue

                    if ($properties) {
                        $type = if ($properties.PSObject.Properties.Name -contains "Type") {
                            switch ($properties.Type) {
                                1 { "Pfad" }
                                2 { "Dateierweiterung" }
                                3 { "Prozess" }
                                default { "Unbekannt" }
                            }
                        } else { "Pfad" }

                        $value = if ($properties.PSObject.Properties.Name -contains "Path") {
                            $properties.Path
                        } elseif ($properties.PSObject.Properties.Name -contains "Item") {
                            $properties.Item
                        } else {
                            $_.PSChildName
                        }

                        if ($value) {
                            Write-Host "  [$type] $value" -ForegroundColor Green

                            $exclusions += [PSCustomObject]@{
                                AVProgram = "Sophos Endpoint"
                                Typ = $type
                                Wert = $value
                                Quelle = "legacy"
                            }
                        }
                    }
                }
            }
        }

        # Exploit Prevention Exclusions (separate Liste)
        $exploitPreventionPath = "HKLM:\SOFTWARE\Sophos\Management\Policy\ExploitPreventionEx"
        if (Test-Path $exploitPreventionPath) {
            $exploitFolders = Get-ChildItem -Path $exploitPreventionPath -ErrorAction SilentlyContinue |
                              Where-Object { $_.PSChildName -match '^\d+$' } |
                              Sort-Object PSChildName -Descending

            if ($exploitFolders) {
                $latestExploitFolder = $exploitFolders[0]
                $mitigationPath = Join-Path $latestExploitFolder.PSPath "mitigation_exclusions"

                if (Test-Path $mitigationPath) {
                    Write-Host "`n  [Exploit Prevention Exclusions:]" -ForegroundColor Yellow

                    Get-ChildItem -Path $mitigationPath -ErrorAction SilentlyContinue |
                        Where-Object { $_.PSChildName -like "exclusion_*" } | ForEach-Object {

                        $properties = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue

                        if ($properties -and $properties.value) {
                            $mitigation = if ($properties.mitigation) { " [$($properties.mitigation)]" } else { "" }
                            Write-Host "  [Exploit Prevention]$mitigation $($properties.value)" -ForegroundColor Cyan

                            $exclusions += [PSCustomObject]@{
                                AVProgram = "Sophos Endpoint"
                                Typ = "Exploit Prevention"
                                Wert = $properties.value
                                Quelle = "exploit-prevention"
                            }
                        }
                    }
                }
            }
        }

        # Sophos CLI-Info
        $sophosCLI = "C:\Program Files\Sophos\Endpoint Defense\SEDcli.exe"
        if (Test-Path $sophosCLI) {
            $foundSophos = $true
            # SEDcli hat keine exclusions list Funktion, nur Tamper Protection Management
        }

        if (-not $foundSophos) {
            Write-Host "  Sophos Endpoint wurde nicht gefunden oder ist nicht installiert" -ForegroundColor Yellow
        } elseif ($exclusions.Count -eq 0) {
            Write-Host "  Keine Ausnahmen konfiguriert oder keine Leserechte" -ForegroundColor Gray
        } else {
            Write-Host "`n  [Gesamt: $($exclusions.Count) Ausnahmen gefunden]" -ForegroundColor Green
        }

        return $exclusions

    } catch {
        Write-Host "`n  Fehler beim Abrufen der Sophos-Ausnahmen: $($_.Exception.Message)" -ForegroundColor Red
        return @()
    }
}

function Get-ESETExclusions {
    Write-Host "`n=== ESET NOD32 / Endpoint Ausnahmen ===" -ForegroundColor Cyan
    
    $exclusions = @()
    
    try {
        # ESET Registry-Pfade
        $esetRegPaths = @(
            "HKLM:\SOFTWARE\ESET\ESET Security\CurrentVersion\Plugins\01000400\Profiles\@My profile",
            "HKLM:\SOFTWARE\ESET\ESET Security\CurrentVersion\Plugins\01000400\Profiles",
            "HKLM:\SOFTWARE\WOW6432Node\ESET\ESET Security\CurrentVersion\Plugins\01000400\Profiles",
            "HKLM:\SOFTWARE\ESET\ESET Endpoint Security\CurrentVersion\Plugins\01000400\Profiles",
            "HKLM:\SOFTWARE\ESET\ESET NOD32 Antivirus\CurrentVersion\Plugins\01000400\Profiles"
        )
        
        $foundESET = $false
        
        # Registry-Methode
        foreach ($regPath in $esetRegPaths) {
            if (Test-Path $regPath) {
                $foundESET = $true
                Write-Host "  [Registry-Pfad gefunden: $regPath]" -ForegroundColor Gray
                
                # Exclusions auslesen
                $properties = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
                
                if ($properties) {
                    # ESET speichert Exclusions oft als Strings mit Trennzeichen
                    $properties.PSObject.Properties | Where-Object { 
                        $_.Name -like "*exclusion*" -or $_.Name -like "*exception*" 
                    } | ForEach-Object {
                        Write-Host "  [$($_.Name)] $($_.Value)" -ForegroundColor Green
                        
                        $exclusions += [PSCustomObject]@{
                            AVProgram = "ESET"
                            Typ = $_.Name
                            Wert = $_.Value
                        }
                    }
                }
            }
        }
        
        # XML-Konfigurationsdateien prüfen
        $esetConfigPaths = @(
            "C:\ProgramData\ESET\ESET Security\Configuration\current.xml",
            "C:\ProgramData\ESET\ESET Endpoint Security\Configuration\current.xml",
            "C:\ProgramData\ESET\RemoteAdministrator\Agent\EraAgentApplicationData\Configuration\current.xml"
        )
        
        foreach ($configPath in $esetConfigPaths) {
            if (Test-Path $configPath) {
                $foundESET = $true
                Write-Host "`n  [Konfigurationsdatei gefunden: $configPath]" -ForegroundColor Yellow
                
                try {
                    [xml]$config = Get-Content $configPath -ErrorAction Stop
                    
                    # Exclusions aus XML extrahieren
                    $xmlExclusions = $config.SelectNodes("//*[contains(local-name(), 'exclusion') or contains(local-name(), 'exception')]")
                    
                    if ($xmlExclusions.Count -gt 0) {
                        Write-Host "  Gefundene Ausnahmen in XML:" -ForegroundColor Green
                        
                        foreach ($exclusion in $xmlExclusions) {
                            $path = $exclusion.InnerText
                            if ($path) {
                                # Typ bestimmen
                                $type = if ($exclusion.LocalName -like "*path*") { "Pfad" }
                                        elseif ($exclusion.LocalName -like "*process*") { "Prozess" }
                                        elseif ($exclusion.LocalName -like "*extension*") { "Dateierweiterung" }
                                        else { "Allgemein" }
                                
                                Write-Host "    [$type] $path" -ForegroundColor Green
                                
                                $exclusions += [PSCustomObject]@{
                                    AVProgram = "ESET"
                                    Typ = $type
                                    Wert = $path
                                }
                            }
                        }
                    }
                    
                    # Spezifische ESET-Exclusion-Nodes
                    $specificNodes = @(
                        "//MAIN//SCANNER//EXCLUSIONS//ITEM",
                        "//REALTIME//EXCLUSIONS//ITEM",
                        "//SCANNER_EXCLUSIONS//ITEM"
                    )
                    
                    foreach ($xpath in $specificNodes) {
                        $nodes = $config.SelectNodes($xpath)
                        if ($nodes.Count -gt 0) {
                            foreach ($node in $nodes) {
                                $path = if ($node.PATH) { $node.PATH } 
                                       elseif ($node.InnerText) { $node.InnerText }
                                       else { $null }
                                
                                if ($path) {
                                    Write-Host "    [Pfad] $path" -ForegroundColor Green
                                    
                                    $exclusions += [PSCustomObject]@{
                                        AVProgram = "ESET"
                                        Typ = "Pfad"
                                        Wert = $path
                                    }
                                }
                            }
                        }
                    }
                    
                } catch {
                    Write-Host "    Fehler beim Parsen der XML: $($_.Exception.Message)" -ForegroundColor Red
                }
            }
        }
        
        # ESET CLI prüfen
        $esetCLIPaths = @(
            "C:\Program Files\ESET\ESET Security\ecls.exe",
            "C:\Program Files\ESET\ESET Endpoint Security\ecls.exe",
            "C:\Program Files (x86)\ESET\ESET Security\ecls.exe"
        )
        
        foreach ($cliPath in $esetCLIPaths) {
            if (Test-Path $cliPath) {
                $foundESET = $true
                Write-Host "`n  [ESET CLI gefunden]" -ForegroundColor Yellow
                Write-Host "  Pfad: $cliPath" -ForegroundColor Gray
                Write-Host "  Hinweis: Manuelle Prüfung über CLI möglich" -ForegroundColor Gray
                break
            }
        }
        
        if (-not $foundESET) {
            Write-Host "  ESET wurde nicht gefunden oder ist nicht installiert" -ForegroundColor Yellow
        } elseif ($exclusions.Count -eq 0) {
            Write-Host "  Keine Ausnahmen konfiguriert oder keine Leserechte" -ForegroundColor Gray
            Write-Host "  Tipp: ESET-Ausnahmen sind oft in der GUI unter 'Erweiterte Einstellungen > Ausschlüsse' zu finden" -ForegroundColor Yellow
        }
        
        return $exclusions
        
    } catch {
        Write-Host "`n  Fehler beim Abrufen der ESET-Ausnahmen: $($_.Exception.Message)" -ForegroundColor Red
        return @()
    }
}

function Get-OtherAVExclusions {
    # Platzhalter für zukünftige AV-Programme
    Write-Host "`n=== Weitere AV-Programme ===" -ForegroundColor Cyan
    Write-Host "  Noch nicht implementiert. Hier können zukünftig folgende Programme hinzugefügt werden:" -ForegroundColor Yellow
    Write-Host "  - Kaspersky" -ForegroundColor Gray
    Write-Host "  - Norton" -ForegroundColor Gray
    Write-Host "  - McAfee" -ForegroundColor Gray
    Write-Host "  - Bitdefender" -ForegroundColor Gray
    Write-Host "  - Avast/AVG" -ForegroundColor Gray
    Write-Host "  - Trend Micro" -ForegroundColor Gray
    Write-Host "  - F-Secure" -ForegroundColor Gray
}

# Hauptausführung
Write-Host "AV-Ausnahmen Prüfer" -ForegroundColor Magenta
Write-Host "===================" -ForegroundColor Magenta

# Admin-Rechte prüfen
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "`nWARNUNG: Skript läuft nicht mit Administratorrechten!" -ForegroundColor Red
    Write-Host "Einige Funktionen sind möglicherweise eingeschränkt.`n" -ForegroundColor Yellow
}

# Zuerst: Aktive AV-Programme anzeigen
Get-ActiveAVProducts

$allExclusions = @()

switch ($AVProgram) {
    "Defender" {
        $allExclusions = Get-DefenderExclusions
    }
    "Sophos" {
        $allExclusions = Get-SophosExclusions
    }
    "ESET" {
        $allExclusions = Get-ESETExclusions
    }
    "Alle" {
        $allExclusions = Get-DefenderExclusions
        $allExclusions += Get-SophosExclusions
        $allExclusions += Get-ESETExclusions
        Get-OtherAVExclusions
    }
}

# Export zu CSV wenn gewünscht
if ($ExportToCSV -and $allExclusions.Count -gt 0) {
    try {
        $allExclusions | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
        Write-Host "`n[Export erfolgreich]" -ForegroundColor Green
        Write-Host "Datei gespeichert: $ExportPath" -ForegroundColor Green
    } catch {
        Write-Host "`n[Export fehlgeschlagen]" -ForegroundColor Red
        Write-Host "Fehler: $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Host "`n=== Fertig ===" -ForegroundColor Magenta