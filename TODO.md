# TODO

## Set-CitrixAVExclusions.ps1 - Wichtige Aufgaben

### Nach Ausführung des Scripts

- [ ] **Überprüfen Sie die hinzugefügten Ausnahmen in der Windows Defender Console**
  - Windows Security öffnen
  - Virus & Bedrohungsschutz > Einstellungen für Viren- & Bedrohungsschutz verwalten
  - Ausschlüsse > Ausschlüsse hinzufügen oder entfernen
  - Alle hinzugefügten Pfade, Prozesse und Dateierweiterungen verifizieren

- [ ] **Testen Sie die Umgebung gründlich nach der Konfiguration**
  - Funktionstest aller Citrix-Komponenten durchführen
  - Performance-Monitoring für verbesserte Leistung
  - Überprüfung auf unerwartete AV-Scans in Logs
  - User-Acceptance-Testing in Testumgebung

- [ ] **Dokumentieren Sie alle Änderungen**
  - Liste der hinzugefügten Ausnahmen exportieren (CSV)
  - Change-Management-Prozess befolgen
  - Datum, Grund und durchgeführte Person dokumentieren
  - Rollback-Plan erstellen

- [ ] **Planen Sie regelmäßige Scans während Off-Peak-Zeiten**
  - Scheduled Scans in Windows Defender konfigurieren
  - Zeitfenster außerhalb der Geschäftszeiten wählen
  - Balance zwischen Sicherheit und Performance finden
  - Scan-Berichte regelmäßig überprüfen

- [ ] **Erwägen Sie File Integrity Monitoring für ausgeschlossene Dateien**
  - Zusätzliche Sicherheitsmaßnahmen für ausgeschlossene Pfade
  - Tools: Windows Security Baseline, OSSEC, Tripwire, etc.
  - Alarm bei unerwarteten Änderungen an kritischen Citrix-Dateien
  - Kompensation für reduzierte AV-Überwachung

## Test-AVExclusions.ps1 - Entwicklungsaufgaben

### Validierungslogik implementieren

- [ ] **Referenzdaten-Struktur erstellen**
  - Citrix-Empfehlungen aus Set-CitrixAVExclusions.ps1 extrahieren
  - Datenstruktur für andere Produkte vorbereiten (Exchange, SQL Server, etc.)
  - Shared Module oder JSON/CSV-Datei für Empfehlungen erstellen

- [ ] **Compare-RecommendedExclusions Funktion entwickeln**
  - Abgleich zwischen konfigurierten und empfohlenen Ausnahmen
  - Wildcards und Pfadvariationen berücksichtigen (C:\ vs D:\)
  - Case-insensitive Vergleiche für Windows-Pfade
  - Rückgabe: Fehlende, zusätzliche und übereinstimmende Ausnahmen

- [ ] **Reporting-Funktionen hinzufügen**
  - Farbcodierte Ausgabe (Rot=fehlend, Grün=vorhanden)
  - Statistiken pro Produkt (X von Y Empfehlungen implementiert)
  - Aggregierte Reports über alle Produkte
  - Optionale Export-Funktion für Compliance-Berichte

- [ ] **Parameter hinzufügen**
  - `-CheckCompliance` Switch für Validierungsmodus
  - `-Product` Parameter für Produktauswahl (Citrix, Exchange, SQLServer, All)
  - Integration in bestehenden `-AVProgram` Parameter

## Sophos & ESET Support

### Set-CitrixAVExclusions.ps1 erweitern

- [ ] **Sophos-Unterstützung hinzufügen**
  - Sophos CLI Integration (`SEDcli.exe`)
  - Registry-basierte Alternative
  - Testing mit Sophos Endpoint

- [ ] **ESET-Unterstützung hinzufügen**
  - ESET CLI Integration (`ecls.exe`)
  - XML-Konfigurationsänderungen
  - Service-Restart-Logik
  - Testing mit ESET Endpoint Security

- [ ] **AV-agnostische Architektur**
  - Refactoring: `Add-AVPathExclusion -AVProduct Defender|Sophos|ESET`
  - Zentrale Parameter `-AVProduct` hinzufügen
  - Helper-Funktionen generalisieren

## Referenzen

- **Citrix Best Practices**: https://docs.citrix.com/en-us/tech-zone/build/tech-papers/antivirus-best-practices.htm
- **Citrix CTX127030**: Antivirus Exclusions for Citrix Products
- **Citrix CTX214434**: Antivirus Best Practices for VDI
