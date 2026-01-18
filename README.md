# Test-AVExclusions.ps1

PowerShell-Skript zur Überprüfung von Antivirus-Ausnahmen gegen Best-Practice-Empfehlungen in Windows-Umgebungen.

## Unterstützte AV-Programme
- Windows Defender
- Sophos Endpoint
- ESET NOD32 / Endpoint Security

## Verwendung
```powershell
# Alle AV-Programme prüfen
.\Test-AVExclusions.ps1

# Nur spezifisches AV-Programm
.\Test-AVExclusions.ps1 -AVProgram Defender

# Mit CSV-Export
.\Test-AVExclusions.ps1 -ExportToCSV
```

## Voraussetzungen
- PowerShell 5.1 oder höher
- Administratorrechte (empfohlen)

## Version
1.0 - Initial Release