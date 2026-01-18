#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Setzt Antivirus-Ausnahmen für Citrix CVAD gemäß Citrix Best Practices

.DESCRIPTION
    Dieses Skript konfiguriert Windows Defender Ausnahmen basierend auf den offiziellen
    Citrix Empfehlungen für Virtual Apps and Desktops Umgebungen.
    Quelle: https://docs.citrix.com/en-us/tech-zone/build/tech-papers/antivirus-best-practices.htm

.PARAMETER ComponentType
    Gibt an, welche Citrix-Komponente konfiguriert werden soll:
    - VDA (Virtual Delivery Agent)
    - DeliveryController
    - PVS (Provisioning Services)
    - PVSTarget
    - StoreFront
    - CloudConnector
    - WEM (Workspace Environment Management)
    - SessionRecordingServer
    - SessionRecordingAgent
    - WorkspaceApp
    - All (alle erkannten Komponenten)

.PARAMETER VDAVersion
    Bei VDA: Version angeben (z.B. "1912LTSR", "2112", "2203" etc.)
    Standard: "2112"

.PARAMETER VDAType
    Bei VDA: "SingleSession" oder "MultiSession"
    Standard: "MultiSession"

.EXAMPLE
    .\Set-CitrixAVExclusions.ps1 -ComponentType VDA -VDAVersion "2112" -VDAType MultiSession

.EXAMPLE
    .\Set-CitrixAVExclusions.ps1 -ComponentType DeliveryController

.EXAMPLE
    .\Set-CitrixAVExclusions.ps1 -ComponentType All

.NOTES
    Author: Erstellt basierend auf Citrix Tech Paper
    Version: 1.0
    Datum: 2025
    
    WICHTIG: 
    - Vor Produktiveinsatz in Testumgebung validieren
    - Mit Security-Team abstimmen
    - Regelmäßig auf Updates prüfen
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("VDA", "DeliveryController", "PVS", "PVSTarget", "StoreFront", 
                 "CloudConnector", "WEM", "SessionRecordingServer", "SessionRecordingAgent", 
                 "WorkspaceApp", "All")]
    [string]$ComponentType,
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("1912LTSR", "2112", "2203", "2303", "2402", "Latest")]
    [string]$VDAVersion = "2112",
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("SingleSession", "MultiSession")]
    [string]$VDAType = "MultiSession"
)

# Funktion zum Hinzufügen von Pfad-Ausnahmen
function Add-DefenderPathExclusion {
    param(
        [string]$Path,
        [string]$Description
    )
    
    # Erweitere Umgebungsvariablen
    $ExpandedPath = [System.Environment]::ExpandEnvironmentVariables($Path)
    
    # Prüfe ob Pfad/Datei existiert
    if (Test-Path $ExpandedPath -PathType Any) {
        try {
            Add-MpPreference -ExclusionPath $ExpandedPath -ErrorAction Stop
            Write-Host "[✓] Ausnahme hinzugefügt: $Path" -ForegroundColor Green
            if ($Description) {
                Write-Host "    Info: $Description" -ForegroundColor Gray
            }
        }
        catch {
            Write-Warning "Fehler beim Hinzufügen von $Path : $_"
        }
    }
    else {
        Write-Host "[i] Übersprungen (nicht gefunden): $Path" -ForegroundColor Yellow
    }
}

# Funktion zum Hinzufügen von Prozess-Ausnahmen
function Add-DefenderProcessExclusion {
    param(
        [string]$Process,
        [string]$Description
    )
    
    $ExpandedProcess = [System.Environment]::ExpandEnvironmentVariables($Process)
    
    if (Test-Path $ExpandedProcess) {
        try {
            Add-MpPreference -ExclusionProcess $ExpandedProcess -ErrorAction Stop
            Write-Host "[✓] Prozessausnahme hinzugefügt: $Process" -ForegroundColor Green
            if ($Description) {
                Write-Host "    Info: $Description" -ForegroundColor Gray
            }
        }
        catch {
            Write-Warning "Fehler beim Hinzufügen von Prozess $Process : $_"
        }
    }
    else {
        Write-Host "[i] Übersprungen (nicht gefunden): $Process" -ForegroundColor Yellow
    }
}

# Funktion zum Hinzufügen von Dateiendungs-Ausnahmen
function Add-DefenderExtensionExclusion {
    param(
        [string]$Extension,
        [string]$Description
    )
    
    try {
        Add-MpPreference -ExclusionExtension $Extension -ErrorAction Stop
        Write-Host "[✓] Dateiendung ausgeschlossen: $Extension" -ForegroundColor Green
        if ($Description) {
            Write-Host "    Info: $Description" -ForegroundColor Gray
        }
    }
    catch {
        Write-Warning "Fehler beim Hinzufügen von Extension $Extension : $_"
    }
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Citrix CVAD Antivirus-Ausnahmen Setup" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

# ==========================================
# DELIVERY CONTROLLER AUSNAHMEN
# ==========================================
function Set-DeliveryControllerExclusions {
    Write-Host "`n--- Delivery Controller Ausnahmen ---" -ForegroundColor Cyan
    
    # Dateien (v1912+)
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaDatabaseName.mdf" -Description "HA Database"
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaImportDatabaseName.mdf" -Description "HA Import Database"
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaDatabaseName_log.ldf" -Description "HA Database Log"
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaImportDatabaseName_log.ldf" -Description "HA Import Database Log"
    
    # Ordner (v1912+)
    Add-DefenderPathExclusion -Path "%ProgramData%\Citrix\Broker\Cache" -Description "Broker Cache"
    
    # Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Broker\Service\BrokerService.exe" -Description "Broker Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Microsoft SQL Server\150\LocalDB\Binn\sqlservr.exe" -Description "SQL Server LocalDB"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Broker\Service\HighAvailabilityService.exe" -Description "HA Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\ConfigSync\ConfigSyncService.exe" -Description "Config Sync Service"
}

# ==========================================
# VIRTUAL DELIVERY AGENT (VDA) AUSNAHMEN
# ==========================================
function Set-VDAExclusions {
    param(
        [string]$Version = "2112",
        [string]$Type = "MultiSession"
    )
    
    Write-Host "`n--- Virtual Delivery Agent Ausnahmen ($Version - $Type) ---" -ForegroundColor Cyan
    
    # Allgemeine VDA Dateien
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\CtxUvi.sys" -Description "Citrix UVI Driver"
    Add-DefenderPathExclusion -Path "%ProgramFiles%\Citrix\HDX\bin\CitrixLogonCsp.dll" -Description "Citrix Logon CSP"
    Add-DefenderPathExclusion -Path "mcsdif.vhdx" -Description "MCS I/O Disk (wenn MCS I/O verwendet wird)"
    
    # Allgemeine VDA Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\User Profile Manager\UserProfileManager.exe" -Description "User Profile Manager"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Virtual Desktop Agent\BrokerAgent.exe" -Description "Broker Agent"
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\CVhdFilter.sys" -Description "MCS I/O Filter Driver"
    
    # Version-spezifische Ausnahmen
    if ($Version -eq "1912LTSR") {
        Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICAService\CtxSvcHost.exe" -Description "Citrix Service Host (1912)"
        Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\System32\ctxgfx.exe" -Description "Citrix Graphics (1912)"
        
        if ($Type -eq "SingleSession") {
            Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\ICAService\picaSvc2.exe" -Description "Pica Service 2"
            Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\ICAService\CpSvc.exe" -Description "CP Service"
            Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\HDX\bin\ctxgfx.exe" -Description "HDX Graphics"
        }
    }
    elseif ($Version -in @("2112", "2203", "2303", "2402", "Latest")) {
        Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\HDX\bin\CtxSvcHost.exe" -Description "Citrix Service Host (2112+)"
        Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\HDX\bin\ctxgfx.exe" -Description "HDX Graphics (2112+)"
        
        if ($Type -eq "SingleSession") {
            Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\HDX\bin\picaSvc2.exe" -Description "Pica Service 2"
            Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\HDX\bin\CpSvc.exe" -Description "CP Service"
        }
    }
    
    # WebSocket Service (verschiedene Pfade je nach Version)
    Write-Host "`nHinweis: WebSocketService.exe kann je nach CVAD-Version an verschiedenen Orten sein:" -ForegroundColor Yellow
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\HTML5 Video Redirection\WebSocketService.exe" -Description "WebSocket (7.15 LTSR)"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\System32\WebSocketService.exe" -Description "WebSocket (1912 Multi)"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\ICAService\WebSocketService.exe" -Description "WebSocket (1912 Single)"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\HDX\bin\WebSocketService.exe" -Description "WebSocket (2003+)"
}

# ==========================================
# HDX REALTIME OPTIMIZATION PACK
# ==========================================
function Set-HDXRTExclusions {
    Write-Host "`n--- HDX RealTime Optimization Pack ---" -ForegroundColor Cyan
    
    # VDA-seitige Ausnahmen
    Add-DefenderPathExclusion -Path "%Temp%\Citrix\RTMediaEngineSRV\MediaEngineSRVDebugLogs**.txt" -Description "Media Engine Debug Logs"
    Add-DefenderPathExclusion -Path "%Temp%\Citrix\HDXRTConnector**.txt" -Description "HDX RT Connector Logs"
    
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\HDX RealTime Connector\AudioTranscoder.exe" -Description "Audio Transcoder"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\HDX RealTime Connector\MediaEngine.Net.Service.exe" -Description "Media Engine .NET Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\HDX RealTime Connector\MediaEngineService.exe" -Description "Media Engine Service"
}

# ==========================================
# WORKSPACE APP AUSNAHMEN
# ==========================================
function Set-WorkspaceAppExclusions {
    Write-Host "`n--- Workspace App Ausnahmen ---" -ForegroundColor Cyan
    Write-Host "Hinweis: Ausnahmen für Workspace App sind normalerweise nicht erforderlich," -ForegroundColor Yellow
    Write-Host "außer bei sehr strikten AV-Richtlinien oder mehreren Security-Agents." -ForegroundColor Yellow
    
    # Dateien
    Add-DefenderPathExclusion -Path "%UserProfile%\AppData\Local\Temp\Citrix\RTMediaEngineSRV\MediaEngineSRVDebugLogs**.txt" -Description "Media Engine Logs"
    Add-DefenderPathExclusion -Path "%ProgramFiles(x86)%\Citrix\ICA Client\ctxapclient32.dll" -Description "App Protection 32-bit"
    Add-DefenderPathExclusion -Path "%ProgramFiles(x86)%\Citrix\ICA Client\ctxapclient64.dll" -Description "App Protection 64-bit"
    Add-DefenderPathExclusion -Path "%ProgramFiles(x86)%\Citrix\ICA Client\ctxapinject.sys" -Description "App Protection Driver"
    Add-DefenderPathExclusion -Path "%ProgramFiles(x86)%\Citrix\ICA Client\ctxapdotnet.dll" -Description "App Protection .NET"
    
    # Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\MediaEngineService.exe" -Description "Media Engine"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\CDViewer.exe" -Description "CD Viewer"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\concentr.exe" -Description "Connection Center"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\wfica32.exe" -Description "ICA Client"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\bgblursvc.exe" -Description "Background Blur Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\AuthManager\AuthManSvr.exe" -Description "Auth Manager"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\SelfServicePlugin\SelfService.exe" -Description "Self Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\SelfServicePlugin\SelfServicePlugin.exe" -Description "Self Service Plugin"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\HdxTeams.exe" -Description "Teams Optimization (≤2009.5)"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\ICA Client\HdxRtcEngine.exe" -Description "Teams Optimization (≥2009.6)"
}

# ==========================================
# PROVISIONING SERVICES (PVS) SERVER
# ==========================================
function Set-PVSExclusions {
    Write-Host "`n--- Provisioning Services Server ---" -ForegroundColor Cyan
    
    # Dateiendungen
    Add-DefenderExtensionExclusion -Extension ".vhd" -Description "Virtual Hard Disk"
    Add-DefenderExtensionExclusion -Extension ".avhd" -Description "Differencing VHD"
    Add-DefenderExtensionExclusion -Extension ".vhdx" -Description "Virtual Hard Disk (Gen2)"
    Add-DefenderExtensionExclusion -Extension ".avhdx" -Description "Differencing VHDX"
    Add-DefenderExtensionExclusion -Extension ".pvp" -Description "PVS Properties"
    Add-DefenderExtensionExclusion -Extension ".lok" -Description "Lock File"
    
    # Dateien
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\CVhdMp.sys" -Description "PVS vDisk Driver"
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\CfsDep2.sys" -Description "PVS Cache Driver"
    Add-DefenderPathExclusion -Path "%ProgramData%\Citrix\Provisioning Services\Tftpboot\ARDBP32.BIN" -Description "Bootstrap File"
    Add-DefenderPathExclusion -Path "%ProgramFiles%\Citrix\Provisioning Services\Pvsnbpn64.efi" -Description "UEFI PXE Boot"
    
    # Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\BNTFTP.EXE" -Description "TFTP Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\PVSTSB.EXE" -Description "Two-Stage Boot"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\StreamService.exe" -Description "Stream Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\StreamProcess.exe" -Description "Stream Process"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\soapserver.exe" -Description "SOAP Server"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\Inventory.exe" -Description "Inventory"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\Notifier.exe" -Description "Notifier"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\MgmtDaemon.exe" -Description "Management Daemon"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\BNPXE.exe" -Description "PXE Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\CdfSvc.exe" -Description "CDF Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\BNAbsService.exe" -Description "ABS Service"
}

# ==========================================
# PROVISIONING TARGET DEVICE
# ==========================================
function Set-PVSTargetExclusions {
    Write-Host "`n--- Provisioning Target Device ---" -ForegroundColor Cyan
    
    # Dateien
    Add-DefenderExtensionExclusion -Extension ".vdiskcache" -Description "vDisk Cache"
    Add-DefenderPathExclusion -Path "vdiskdif.vhdx" -Description "RAM Cache with Overflow"
    
    # Treiber und Prozesse
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\bnistack6.sys" -Description "NIC Stack Driver"
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\CfsDep2.sys" -Description "Cache Driver"
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\cnicteam.sys" -Description "NIC Teaming"
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\CVhdMp.sys" -Description "vDisk Driver"
    
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\BNDevice.exe" -Description "Device Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\drivers\BNIstack6.sys" -Description "NIC Stack"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\drivers\CNicTeam.sys" -Description "NIC Team"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\drivers\CFsDep2.sys" -Description "Cache"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Provisioning Services\drivers\CVhdMp.sys" -Description "vDisk"
}

# ==========================================
# STOREFRONT AUSNAHMEN
# ==========================================
function Set-StoreFrontExclusions {
    Write-Host "`n--- StoreFront Ausnahmen ---" -ForegroundColor Cyan
    
    # Dateien
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\AppData\Roaming\Citrix\SubscriptionsStore\**\PersistentDictionary.edb" -Description "Subscriptions Database"
    
    # Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Receiver StoreFront\Services\SubscriptionsStoreService\Citrix.DeliveryServices.SubscriptionsStore.ServiceHost.exe" -Description "Subscriptions Store"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Receiver StoreFront\Services\CredentialWallet\Citrix.DeliveryServices.CredentialWallet.ServiceHost.exe" -Description "Credential Wallet"
}

# ==========================================
# CLOUD CONNECTOR AUSNAHMEN
# ==========================================
function Set-CloudConnectorExclusions {
    Write-Host "`n--- Cloud Connector Ausnahmen ---" -ForegroundColor Cyan
    
    # Dateien
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaDatabaseName.mdf" -Description "HA Database"
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaImportDatabaseName.mdf" -Description "HA Import Database"
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaDatabaseName_log.ldf" -Description "HA Database Log"
    Add-DefenderPathExclusion -Path "%SystemRoot%\ServiceProfiles\NetworkService\HaImportDatabaseName_log.ldf" -Description "HA Import Log"
    
    # Ordner
    Add-DefenderPathExclusion -Path "%SystemDrive%\Logs\CDF" -Description "CDF Logs"
    Add-DefenderPathExclusion -Path "%ProgramData%\Citrix\WorkspaceCloud\Logs" -Description "Workspace Cloud Logs"
    
    # Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\XaXdCloudProxy\XaXdCloudProxy.exe" -Description "Cloud Proxy"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\Broker\Service\HighAvailabilityService.exe" -Description "HA Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\ConfigSync\ConfigSyncService.exe" -Description "Config Sync Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\ConfigSync\ConfigSyncRun.exe" -Description "Config Sync Run"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Microsoft SQL Server\150\LocalDB\Binn\sqlservr.exe" -Description "SQL LocalDB"
    Add-DefenderProcessExclusion -Process "%ProgramFiles(x86)%\Citrix\NetScaler Cloud Gateway\MetricsService.exe" -Description "Metrics Service"
}

# ==========================================
# WORKSPACE ENVIRONMENT MANAGEMENT (WEM)
# ==========================================
function Set-WEMExclusions {
    Write-Host "`n--- Workspace Environment Management ---" -ForegroundColor Cyan
    
    # Ordner (unterschiedlich je nach OS-Architektur)
    Add-DefenderPathExclusion -Path "%ProgramFiles(x86)%\Citrix\Workspace Environment Management Agent" -Description "WEM Agent (64-bit OS)"
    Add-DefenderPathExclusion -Path "%ProgramFiles%\Citrix\Workspace Environment Management Agent" -Description "WEM Agent (32-bit OS)"
    
    # Prozesse
    $WEMPath = "%ProgramFiles%\Citrix\Workspace Environment Management Agent"
    Add-DefenderProcessExclusion -Process "$WEMPath\AgentCacheUtility.exe" -Description "Cache Utility"
    Add-DefenderProcessExclusion -Process "$WEMPath\AgentGroupPolicyUtility.exe" -Description "GP Utility"
    Add-DefenderProcessExclusion -Process "$WEMPath\AppInfoViewer.exe" -Description "App Info Viewer"
    Add-DefenderProcessExclusion -Process "$WEMPath\Agent Log Parser.exe" -Description "Log Parser"
    Add-DefenderProcessExclusion -Process "$WEMPath\AppsMgmtUtil.exe" -Description "Apps Management"
    Add-DefenderProcessExclusion -Process "$WEMPath\Citrix.Wem.Agent.EnrollmentUtility.exe" -Description "Enrollment"
    Add-DefenderProcessExclusion -Process "$WEMPath\Citrix.Wem.Agent.Service.exe" -Description "Agent Service"
    Add-DefenderProcessExclusion -Process "$WEMPath\Citrix.Wem.Agent.LogonService.exe" -Description "Logon Service"
    Add-DefenderProcessExclusion -Process "$WEMPath\PrnsMgmtUtil.exe" -Description "Printer Management"
    Add-DefenderProcessExclusion -Process "$WEMPath\VUEMAppCmd.exe" -Description "App Command"
    Add-DefenderProcessExclusion -Process "$WEMPath\VUEMAppCmdDbg.exe" -Description "App Command Debug"
    Add-DefenderProcessExclusion -Process "$WEMPath\VUEMAppHide.exe" -Description "App Hide"
    Add-DefenderProcessExclusion -Process "$WEMPath\VUEMCmdAgent.exe" -Description "CMD Agent"
    Add-DefenderProcessExclusion -Process "$WEMPath\VUEMMaintMsg.exe" -Description "Maintenance Message"
    Add-DefenderProcessExclusion -Process "$WEMPath\VUEMRSAV.exe" -Description "RSAV"
    Add-DefenderProcessExclusion -Process "$WEMPath\VUEMUIAgent.exe" -Description "UI Agent"
}

# ==========================================
# SESSION RECORDING SERVER
# ==========================================
function Set-SessionRecordingServerExclusions {
    Write-Host "`n--- Session Recording Server ---" -ForegroundColor Cyan
    
    # Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\SsRecStorageManager.exe" -Description "Storage Manager"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\SsRecAnalyticsService.exe" -Description "Analytics Service"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\SsRecWebSocketServer.exe" -Description "WebSocket Server"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\icldb.exe" -Description "Database"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\iclstat.exe" -Description "Statistics"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\SsRecServerConsole.exe" -Description "Server Console"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\SsRecUtils.exe" -Description "Utilities"
    
    # Dateien
    Add-DefenderPathExclusion -Path "%ProgramFiles%\Citrix\SessionRecording\Server\App_Data*.xml" -Description "Config XML"
    
    # Ordner
    Add-DefenderPathExclusion -Path "C:\SessionRecordings" -Description "Recording Storage"
    Add-DefenderPathExclusion -Path "C:\SessionRecordingsRestored" -Description "Restored Recordings"
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\msmq" -Description "MSMQ"
    Add-DefenderPathExclusion -Path "%ProgramFiles%\Citrix\SessionRecording\Server\Bin\log" -Description "Server Logs"
}

# ==========================================
# SESSION RECORDING AGENT
# ==========================================
function Set-SessionRecordingAgentExclusions {
    Write-Host "`n--- Session Recording Agent ---" -ForegroundColor Cyan
    
    # Prozesse
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Agent\Bin\SsRecAgent.exe" -Description "Recording Agent"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Agent\Bin\SsRecAgentWrapper.exe" -Description "Agent Wrapper"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Agent\Bin\SsRecEventMonitorService.exe" -Description "Event Monitor"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Agent\Bin\SsRecSRGraphics.exe" -Description "Graphics"
    Add-DefenderProcessExclusion -Process "%ProgramFiles%\Citrix\SessionRecording\Agent\Bin\SsRecSessionHelper.exe" -Description "Session Helper"
    
    # Dateien
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\ssrecdrv.sys" -Description "Recording Driver"
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\drivers\srminifilterdrv.sys" -Description "Minifilter Driver"
    
    # Ordner
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\msmq" -Description "MSMQ"
}

# ==========================================
# ZUSÄTZLICHE ALLGEMEINE EMPFEHLUNGEN
# ==========================================
function Set-GeneralExclusions {
    Write-Host "`n--- Allgemeine Windows-Ausnahmen für VDI ---" -ForegroundColor Cyan
    
    # Pagefile
    $PageFiles = Get-WmiObject Win32_PageFileSetting | Select-Object -ExpandProperty Name
    foreach ($PageFile in $PageFiles) {
        Add-DefenderPathExclusion -Path $PageFile -Description "Windows Pagefile"
    }
    
    # Event Logs
    Add-DefenderPathExclusion -Path "%SystemRoot%\System32\winevt\Logs\*.evtx" -Description "Windows Event Logs"
    
    # IIS Logs (falls IIS installiert)
    if (Test-Path "$env:SystemRoot\System32\LogFiles\W3SVC*") {
        Add-DefenderPathExclusion -Path "%SystemRoot%\System32\LogFiles\W3SVC*" -Description "IIS Logs"
    }
}

# ==========================================
# HAUPTLOGIK
# ==========================================

# Prüfe ob Windows Defender läuft
try {
    $DefenderStatus = Get-MpComputerStatus -ErrorAction Stop
    if (-not $DefenderStatus.AMServiceEnabled) {
        Write-Warning "Windows Defender ist nicht aktiv. Skript wird trotzdem ausgeführt."
    }
}
catch {
    Write-Warning "Konnte Windows Defender Status nicht prüfen: $_"
}

# Führe entsprechende Funktion(en) aus
switch ($ComponentType) {
    "VDA" {
        Set-VDAExclusions -Version $VDAVersion -Type $VDAType
        Set-HDXRTExclusions
        Set-GeneralExclusions
    }
    "DeliveryController" {
        Set-DeliveryControllerExclusions
    }
    "PVS" {
        Set-PVSExclusions
    }
    "PVSTarget" {
        Set-PVSTargetExclusions
    }
    "StoreFront" {
        Set-StoreFrontExclusions
    }
    "CloudConnector" {
        Set-CloudConnectorExclusions
    }
    "WEM" {
        Set-WEMExclusions
    }
    "SessionRecordingServer" {
        Set-SessionRecordingServerExclusions
    }
    "SessionRecordingAgent" {
        Set-SessionRecordingAgentExclusions
    }
    "WorkspaceApp" {
        Set-WorkspaceAppExclusions
        Set-HDXRTExclusions
    }
    "All" {
        Write-Host "`nSetze Ausnahmen für alle erkannten Komponenten..." -ForegroundColor Yellow
        
        # Prüfe welche Komponenten installiert sind
        if (Test-Path "%ProgramFiles%\Citrix\Virtual Desktop Agent") {
            Set-VDAExclusions -Version $VDAVersion -Type $VDAType
            Set-HDXRTExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\Broker\Service") {
            Set-DeliveryControllerExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\Provisioning Services\StreamService.exe") {
            Set-PVSExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\Provisioning Services\BNDevice.exe") {
            Set-PVSTargetExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\Receiver StoreFront") {
            Set-StoreFrontExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\XaXdCloudProxy") {
            Set-CloudConnectorExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\Workspace Environment Management Agent") {
            Set-WEMExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\SessionRecording\Server") {
            Set-SessionRecordingServerExclusions
        }
        if (Test-Path "%ProgramFiles%\Citrix\SessionRecording\Agent") {
            Set-SessionRecordingAgentExclusions
        }
        if (Test-Path "%ProgramFiles(x86)%\Citrix\ICA Client") {
            Set-WorkspaceAppExclusions
        }
        
        Set-GeneralExclusions
    }
}

Write-Host "`n========================================" -ForegroundColor Green
Write-Host "Konfiguration abgeschlossen!" -ForegroundColor Green
Write-Host "========================================`n" -ForegroundColor Green

Write-Host "Wichtige Hinweise:" -ForegroundColor Yellow
Write-Host "1. Überprüfen Sie die hinzugefügten Ausnahmen in der Windows Defender Console" -ForegroundColor Gray
Write-Host "2. Testen Sie die Umgebung gründlich nach der Konfiguration" -ForegroundColor Gray
Write-Host "3. Dokumentieren Sie alle Änderungen" -ForegroundColor Gray
Write-Host "4. Planen Sie regelmäßige Scans während Off-Peak-Zeiten" -ForegroundColor Gray
Write-Host "5. Erwägen Sie File Integrity Monitoring für ausgeschlossene Dateien" -ForegroundColor Gray
Write-Host "`nOffizielle Citrix Dokumentation:" -ForegroundColor Cyan
Write-Host "https://docs.citrix.com/en-us/tech-zone/build/tech-papers/antivirus-best-practices.htm" -ForegroundColor Cyan