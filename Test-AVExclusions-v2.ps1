
<#
.SYNOPSIS
    Prüft Antivirus-Ausnahmen (Exclusions) für Windows Defender, Sophos Endpoint und ESET
.DESCRIPTION
    Ermittelt aktive AV-Produkte und sammelt Exclusions aus Registry, Konfiguration und APIs.
    Liefert strukturierte, normalisierte Objekte und optionalen CSV-/JSON-Export.
.PARAMETER AVProgram
    "Defender", "Sophos", "ESET", "Alle" (Standard: Alle)
.PARAMETER ExportToCSV
    Schaltet den CSV-Export der ermittelten Exclusions ein.
.PARAMETER ExportPath
    Zielpfad für den CSV-/JSON-Export. Ordner wird bei Bedarf erstellt.
.PARAMETER LogPath
    Optionaler Pfad für File-Logging (UTF-8).
.PARAMETER LogLevel
    Info | Warn | Error | Debug (Standard: Info)
.EXAMPLE
    .\Test-AVExclusions.ps1 -AVProgram Defender -ExportToCSV
.NOTES
    Benötigt Administratorrechte für vollständige Abdeckung.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Defender","Sophos","ESET","Alle")]
    [string]$AVProgram = "Alle",

    [Parameter(Mandatory = $false)]
    [switch]$ExportToCSV,

    [Parameter(Mandatory = $false)]
    [string]$ExportPath = ".\AV_Ausnahmen_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss'),

    [Parameter(Mandatory = $false)]
    [string]$LogPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet("Info","Warn","Error","Debug")]
    [string]$LogLevel = "Info"
)

# region Logging
$script:LogLevelOrder = @{ "Debug"=0; "Info"=1; "Warn"=2; "Error"=3 }
function Write-Log {
    param(
        [Parameter(Mandatory)]
        [ValidateSet("Info","Warn","Error","Debug")]
        [string]$Level,
        [Parameter(Mandatory)]
        [string]$Message,
        [ConsoleColor]$Color = [ConsoleColor]::
    )
    if ($LogLevelOrder[$Level] -lt $LogLevelOrder[$LogLevel]) { return }
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[{0}] [{1}] {2}" -f $ts, $Level, $Message
    Write-Host $line -ForegroundColor $Color
    if ($LogPath) {
        try {
            Add-Content -Path $LogPath -Value $line -Encoding UTF8
        } catch {
            Write-Host "[{0}] [Error] File-Logging fehlgeschlagen: {1}" -f $ts, $_.Exception.Message -ForegroundColor Red
        }
    }
}
# endregion

# region Helper
function Ensure-Directory {
    param([string]$Path)
    try {
        $dir = Split-Path -Path $Path -Parent
        if ($dir -and -not (Test-Path -Path $dir)) {
            New-Item -ItemType Directory -Path $dir | Out-Null
        }
    } catch { Write-Log -Level Error -Message "Ordnererstellung fehlgeschlagen: $($_.Exception.Message)" -Color Red }
}
function New-ExclusionObject {
    param(
        [string]$AVProgram,
        [string]$Typ,
        [string]$Wert,
        [string]$Quelle = "",
        [string]$Pfad = ""
    )
    [PSCustomObject]@{
        AVProgram = $AVProgram
        Typ       = $Typ
        Wert      = $Wert
        Quelle    = $Quelle
        Pfad      = $Pfad
    }
}
# endregion

# region Admin-Check
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Write-Log -Level Warn -Message "Skript läuft ohne Administratorrechte. Einige Daten sind ggf. unvollständig." -Color Yellow
}
# endregion

# region Active AV Products
function Get-ActiveAVProducts {
    Write-Log -Level Info -Message "Ermittle installierte AV-Produkte..." -Color Cyan
    try {
        $avProducts = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop
        foreach ($av in $avProducts) {
            $name = $av.displayName
            Write-Log -Level Info -Message "Gefunden: $name" -Color White
        }
    } catch {
        Write-Log -Level Warn -Message "SecurityCenter2 nicht verfügbar: $($_.Exception.Message)" -Color Yellow
    }
    try {
        $def = Get-MpComputerStatus -ErrorAction Stop
        $rtp = $def.RealTimeProtectionEnabled ? "aktiv" : "inaktiv"
        Write-Log -Level Info -Message "Defender Echtzeitschutz: $rtp" -Color White
    } catch {
        Write-Log -Level Debug -Message "Defender-Status nicht abrufbar: $($_.Exception.Message)" -Color Gray
    }
}
# endregion

# region Defender
function Get-DefenderExclusions {
    Write-Log -Level Info -Message "Lese Windows Defender Ausnahmen..." -Color Cyan
    $list = New-Object System.Collections.Generic.List[object]
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        foreach ($p in ($pref.ExclusionPath   ?? @())) { $null = $list.Add((New-ExclusionObject -AVProgram "Windows Defender" -Typ "Pfad"             -Wert $p)) }
        foreach ($p in ($pref.ExclusionProcess?? @())) { $null = $list.Add((New-ExclusionObject -AVProgram "Windows Defender" -Typ "Prozess"          -Wert $p)) }
        foreach ($p in ($pref.ExclusionExtension??@())){ $null = $list.Add((New-ExclusionObject -AVProgram "Windows Defender" -Typ "Dateierweiterung" -Wert $p)) }
        foreach ($p in ($pref.ExclusionIpAddress??@())){ $null = $list.Add((New-ExclusionObject -AVProgram "Windows Defender" -Typ "IP-Adresse"       -Wert $p)) }
    } catch {
        Write-Log -Level Error -Message "Defender-Ausnahmen nicht abrufbar: $($_.Exception.Message)" -Color Red
    }
    return $list
}
# endregion

# region Sophos
function Get-SophosExclusions {
    Write-Log -Level Info -Message "Lese Sophos Endpoint Ausnahmen..." -Color Cyan
    $list = New-Object System.Collections.Generic.List[object]
    try {
        $core = "HKLM:\SOFTWARE\Sophos\Management\State\Namespaces\CORE"
        if (Test-Path $core) {
            $latest = Get-ChildItem -Path $core -ErrorAction SilentlyContinue |
                      Where-Object { $_.PSChildName -match '^\d+$' } |
                      Sort-Object PSChildName -Descending |
                      Select-Object -First 1
            if ($latest) {
                $exPath = Join-Path $latest.PSPath "exclusions"
                if (Test-Path $exPath) {
                    foreach ($item in (Get-ChildItem -Path $exPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'exclusion_*' })) {
                        $prop = Get-ItemProperty -Path $item.PSPath -ErrorAction SilentlyContinue
                        if ($prop -and $prop.path) {
                            $type =
                                if ($prop.type -eq "process") { "Prozess" }
                                elseif ($prop.type -eq "on-access") {
                                    if ($prop.path -match '^\*\.\w+$') { "Dateierweiterung" } else { "Pfad" }
                                } else { "Allgemein" }
                            $null = $list.Add((New-ExclusionObject -AVProgram "Sophos Endpoint" -Typ $type -Wert $prop.path -Quelle ($prop.source)))
                        }
                    }
                }
            }
        }
        foreach ($legacy in @(
            "HKLM:\SOFTWARE\Sophos\SavService\ThreatDetection\Exclusions",
            "HKLM:\SOFTWARE\Sophos\SavService\Application\Exclusions"
        )) {
            if (Test-Path $legacy) {
                foreach ($item in Get-ChildItem -Path $legacy -ErrorAction SilentlyContinue) {
                    $prop = Get-ItemProperty -Path $item.PSPath -ErrorAction SilentlyContinue
                    if ($prop) {
                        $type = if ($prop.PSObject.Properties.Name -contains "Type") {
                            switch ($prop.Type) { 1 { "Pfad" } 2 { "Dateierweiterung" } 3 { "Prozess" } default { "Unbekannt" } }
                        } else { "Pfad" }
                        $value = if ($prop.PSObject.Properties.Name -contains "Path") { $prop.Path }
                                 elseif ($prop.PSObject.Properties.Name -contains "Item") { $prop.Item }
                                 else { $item.PSChildName }
                        if ($value) { $null = $list.Add((New-ExclusionObject -AVProgram "Sophos Endpoint" -Typ $type -Wert $value -Quelle "legacy")) }
                    }
                }
            }
        }
        $ep = "HKLM:\SOFTWARE\Sophos\Management\Policy\ExploitPreventionEx"
        if (Test-Path $ep) {
            $latest = Get-ChildItem -Path $ep -ErrorAction SilentlyContinue |
                      Where-Object { $_.PSChildName -match '^\d+$' } |
                      Sort-Object PSChildName -Descending |
                      Select-Object -First 1
            if ($latest) {
                $mit = Join-Path $latest.PSPath "mitigation_exclusions"
                if (Test-Path $mit) {
                    foreach ($item in Get-ChildItem -Path $mit -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'exclusion_*' }) {
                        $prop = Get-ItemProperty -Path $item.PSPath -ErrorAction SilentlyContinue
                        if ($prop -and $prop.value) {
                            $null = $list.Add((New-ExclusionObject -AVProgram "Sophos Endpoint" -Typ "Exploit Prevention" -Wert $prop.value -Quelle "exploit-prevention"))
                        }
                    }
                }
            }
        }
    } catch {
        Write-Log -Level Error -Message "Sophos-Ausnahmen nicht abrufbar: $($_.Exception.Message)" -Color Red
    }
    return $list
}
# endregion

# region ESET
function Get-ESETExclusions {
    Write-Log -Level Info -Message "Lese ESET Ausnahmen..." -Color Cyan
    $list = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($reg in @(
            "HKLM:\SOFTWARE\ESET\ESET Security\CurrentVersion\Plugins\01000400\Profiles\@My profile",
            "HKLM:\SOFTWARE\ESET\ESET Security\CurrentVersion\Plugins\01000400\Profiles",
            "HKLM:\SOFTWARE\WOW6432Node\ESET\ESET Security\CurrentVersion\Plugins\01000400\Profiles",
            "HKLM:\SOFTWARE\ESET\ESET Endpoint Security\CurrentVersion\Plugins\01000400\Profiles",
            "HKLM:\SOFTWARE\ESET\ESET NOD32 Antivirus\CurrentVersion\Plugins\01000400\Profiles"
        )) {
            if (Test-Path $reg) {
                $props = Get-ItemProperty -Path $reg -ErrorAction SilentlyContinue
                if ($props) {
                    $props.PSObject.Properties |
                        Where-Object { $_.Name -like "*exclusion*" -or $_.Name -like "*exception*" } |
                        ForEach-Object {
                            if ($_.Value) { $null = $list.Add((New-ExclusionObject -AVProgram "ESET" -Typ $_.Name -Wert ($_.Value))) }
                        }
                }
            }
        }
        foreach ($cfg in @(
            "C:\ProgramData\ESET\ESET Security\Configuration\current.xml",
            "C:\ProgramData\ESET\ESET Endpoint Security\Configuration\current.xml",
            "C:\ProgramData\ESET\RemoteAdministrator\Agent\EraAgentApplicationData\Configuration\current.xml"
        )) {
            if (Test-Path $cfg) {
                try {
                    [xml]$xml = Get-Content -Path $cfg -Raw -Encoding UTF8 -ErrorAction Stop
                    $nodes = $xml.SelectNodes("//*[
                        contains(local-name(),'exclusion')
                        or contains(local-name(),'exception')
                        or local-name()='ITEM'
                    ]")
                    foreach ($n in $nodes) {
                        $path = $n.PSObject.Properties.Name -contains 'PATH' ? $n.PATH : $n.InnerText
                        if ([string]:: { continue }
                        $type = if ($n.LocalName -like "*process*") { "Prozess" }
                                elseif ($n.LocalName -like "*extension*") { "Dateierweiterung" }
                                else { "Pfad" }
                        $null = $list.Add((New-ExclusionObject -AVProgram "ESET" -Typ $type -Wert $path -Quelle "xml" -Pfad $cfg))
                    }
                } catch {
                    Write-Log -Level Warn -Message "XML konnte nicht gelesen werden ($cfg): $($_.Exception.Message)" -Color Yellow
                }
            }
        }
    } catch {
        Write-Log -Level Error -Message "ESET-Ausnahmen nicht abrufbar: $($_.Exception.Message)" -Color Red
    }
    return $list
}
# endregion

# region Main
Write-Log -Level Info -Message "AV-Ausnahmen Prüfer gestartet" -Color Magenta
Get-ActiveAVProducts

$exclusions = switch ($AVProgram) {
    "Defender" { Get-DefenderExclusions }
    "Sophos"   { Get-SophosExclusions }
    "ESET"     { Get-ESETExclusions }
    "Alle"     { (Get-DefenderExclusions + Get-SophosExclusions + Get-ESETExclusions) }
    default    { Write-Log -Level Error -Message "Unbekanntes AVProgram: $AVProgram" -Color Red; @() }
}

if ($exclusions.Count -eq 0) {
    Write-Log -Level Warn -Message "Keine Ausnahmen gefunden (oder fehlende Rechte/Produkte nicht installiert)." -Color Yellow
} else {
    Write-Log -Level Info -Message ("Gefundene Ausnahmen: {0}" -f $exclusions.Count) -Color Green
    $exclusions | Sort-Object AVProgram, Typ, Wert | Format-Table -AutoSize
}

if ($ExportToCSV -and $exclusions.Count -gt 0) {
    Ensure-Directory -Path $ExportPath
    try {
        $exclusions | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
        Write-Log -Level Info -Message "Export erfolgreich: $ExportPath" -Color Green
    } catch {
        Write-Log -Level Error -Message "Export fehlgeschlagen: $($_.Exception.Message)" -Color Red
    }
}
Write-Log -Level Info -Message "Fertig." -Color Magenta
# endregion
