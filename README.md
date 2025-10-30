# test-citrixavexclusions.ps1

PowerShell-Skript zur Überprüfung von Antivirus-Ausnahmen in Windows-Umgebungen.

## Unterstützte AV-Programme
- Windows Defender
- Sophos Endpoint
- ESET NOD32 / Endpoint Security

## Verwendung
```powershell
# Alle AV-Programme prüfen
.\test-citrixavexclusions.ps1

# Nur spezifisches AV-Programm
.\test-citrixavexclusions.ps1 -AVProgram Defender

# Mit CSV-Export
.\test-citrixavexclusions.ps1 -ExportToCSV
```

## Voraussetzungen
- PowerShell 5.1 oder höher
- Administratorrechte (empfohlen)

## Version
1.0 - Initial Release