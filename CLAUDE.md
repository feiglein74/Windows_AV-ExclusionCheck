# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This repository contains two complementary PowerShell scripts for managing antivirus exclusions in Windows environments:

### 1. Test-AVExclusions.ps1 (Audit/Read)
Queries various antivirus products to retrieve and display configured exclusions. Supports:
- Windows Defender
- Sophos Endpoint
- ESET NOD32/Endpoint Security

**Current Status**: Retrieves and displays exclusions. The validation logic to compare against best-practice recommendation lists needs to be implemented.

### 2. Set-CitrixAVExclusions.ps1 (Configure/Write)
**Status**: Experimental/Proof-of-Concept - Ein Versuch, die Citrix Best Practices praktisch umzusetzen.

Configures Windows Defender exclusions based on official Citrix CVAD best practices. Supports multiple Citrix components:
- VDA (Virtual Delivery Agent)
- Delivery Controller
- Provisioning Services (PVS Server & Target)
- StoreFront
- Cloud Connector
- Workspace Environment Management (WEM)
- Session Recording (Server & Agent)
- Workspace App
- HDX RealTime Optimization Pack

**Important**: Validate thoroughly in test environment before production use. Coordinate with security team before applying AV exclusions.

**Purpose**: Various enterprise applications and infrastructure components (such as Citrix, Microsoft Exchange, SQL Server, etc.) recommend specific antivirus exclusions to prevent performance issues and ensure proper operation. These scripts help administrators configure and verify compliance with those recommendations.

**Origin**: Citrix best-practice requirements were the initial trigger for creating these scripts, but Test-AVExclusions.ps1 is designed to be extensible for validating exclusions from multiple vendors and products.

## Running the Scripts

### Test-AVExclusions.ps1 (Audit)

```powershell
# Check all AV programs
.\Test-AVExclusions.ps1

# Check specific AV program
.\Test-AVExclusions.ps1 -AVProgram Defender
.\Test-AVExclusions.ps1 -AVProgram Sophos
.\Test-AVExclusions.ps1 -AVProgram ESET

# Export results to CSV
.\Test-AVExclusions.ps1 -ExportToCSV
.\Test-AVExclusions.ps1 -ExportToCSV -ExportPath "C:\path\to\output.csv"
```

**Requirements:**
- PowerShell 5.1 or higher
- Administrator rights recommended (script warns if not running as admin)

### Set-CitrixAVExclusions.ps1 (Configure)

```powershell
# Configure VDA exclusions
.\Set-CitrixAVExclusions.ps1 -ComponentType VDA -VDAVersion "2112" -VDAType MultiSession

# Configure Delivery Controller exclusions
.\Set-CitrixAVExclusions.ps1 -ComponentType DeliveryController

# Configure all detected Citrix components
.\Set-CitrixAVExclusions.ps1 -ComponentType All

# Other component types
.\Set-CitrixAVExclusions.ps1 -ComponentType PVS
.\Set-CitrixAVExclusions.ps1 -ComponentType StoreFront
.\Set-CitrixAVExclusions.ps1 -ComponentType CloudConnector
.\Set-CitrixAVExclusions.ps1 -ComponentType WEM
```

**Requirements:**
- PowerShell 5.1 or higher
- **Administrator rights required** (#Requires -RunAsAdministrator)
- Windows Defender (currently only Defender is supported; Sophos/ESET to be added)

## Architecture

### Test-AVExclusions.ps1 Architecture

Structured around individual functions for each supported AV product, with a main execution flow that coordinates them:

#### Core Functions

- `Get-ActiveAVProducts`: Queries Windows Security Center (root/SecurityCenter2) to detect installed and active AV products. Also checks Windows Defender status via `Get-MpComputerStatus`.

- `Get-DefenderExclusions`: Retrieves Windows Defender exclusions using `Get-MpPreference`:
  - Path exclusions (`ExclusionPath`)
  - Process exclusions (`ExclusionProcess`)
  - File extension exclusions (`ExclusionExtension`)
  - IP address exclusions (`ExclusionIpAddress`)

- `Get-SophosExclusions`: Reads Sophos exclusions from registry paths:
  - `HKLM:\SOFTWARE\Sophos\SavService\ThreatDetection\Exclusions`
  - `HKLM:\SOFTWARE\Sophos\SavService\Application\Exclusions`
  - Checks for Sophos CLI at `C:\Program Files\Sophos\Endpoint Defense\SEDcli.exe`

- `Get-ESETExclusions`: Retrieves ESET exclusions from multiple sources:
  - Registry paths under `HKLM:\SOFTWARE\ESET\*`
  - XML configuration files in `C:\ProgramData\ESET\*\Configuration\current.xml`
  - Uses XPath queries to parse exclusion nodes from XML

### Data Structure

All exclusion functions return an array of PSCustomObjects with this schema:
```powershell
[PSCustomObject]@{
    AVProgram = "Product Name"  # e.g., "Windows Defender", "Sophos Endpoint", "ESET"
    Typ = "Type"                # e.g., "Pfad", "Prozess", "Dateierweiterung", "IP-Adresse"
    Wert = "Value"              # The actual exclusion value
}
```

### Main Execution Flow

1. Check admin privileges and display warning if not running as admin
2. Call `Get-ActiveAVProducts` to show installed AV software
3. Execute appropriate function(s) based on `-AVProgram` parameter
4. Aggregate results into `$allExclusions` array
5. Export to CSV if `-ExportToCSV` flag is set

## Key Implementation Details

- **ESET XML Parsing**: Uses multiple XPath queries to handle different ESET configuration formats. Looks for nodes containing "exclusion" or "exception" in name, and specific paths like `//MAIN//SCANNER//EXCLUSIONS//ITEM`.

- **Sophos Registry Structure**: Sophos stores exclusions as child items under registry paths. The script enumerates child items and reads `Type` property (1=Path, 2=Extension, 3=Process) and `Path`/`Item` properties for values.

- **Status Decoding**: AV product state from Security Center is a hex value where bits 12-15 indicate enabled status and bits 16-19 indicate update status.

- **Error Handling**: All functions use try-catch blocks with `SilentlyContinue` to gracefully handle missing AV products or permission issues.

### Set-CitrixAVExclusions.ps1 Architecture

Component-based architecture where each Citrix component has a dedicated function that applies Windows Defender exclusions:

#### Component Functions

Each function follows the pattern `Set-[ComponentName]Exclusions` and configures exclusions for a specific Citrix component:

- `Set-VDAExclusions`: VDA-specific exclusions with version and session type awareness
  - Handles version differences (1912LTSR vs. 2112+)
  - Differentiates between SingleSession and MultiSession VDA types
  - Includes common VDA files (CtxUvi.sys, CitrixLogonCsp.dll, mcsdif.vhdx)
  - Covers all VDA processes including version-specific paths for CtxSvcHost.exe, WebSocketService.exe

- `Set-DeliveryControllerExclusions`: Broker service, HA databases, ConfigSync
- `Set-PVSExclusions`: PVS server-side (.vhd/.vhdx files, stream services, TFTP)
- `Set-PVSTargetExclusions`: PVS target device (.vdiskcache, BNDevice.exe, drivers)
- `Set-StoreFrontExclusions`: Subscriptions database, credential wallet
- `Set-CloudConnectorExclusions`: Cloud proxy, HA services, metrics
- `Set-WEMExclusions`: WEM Agent and all related utilities
- `Set-SessionRecordingServerExclusions`: Recording storage, MSMQ
- `Set-SessionRecordingAgentExclusions`: Recording agent and drivers
- `Set-WorkspaceAppExclusions`: Client-side HDX components, Teams optimization
- `Set-HDXRTExclusions`: HDX RealTime Optimization Pack (MediaEngine, AudioTranscoder)
- `Set-GeneralExclusions`: General Windows/VDI exclusions (pagefiles, event logs, IIS logs)

#### Helper Functions

- `Add-DefenderPathExclusion`: Validates path existence, expands environment variables, adds path exclusion to Defender
- `Add-DefenderProcessExclusion`: Same as above for process exclusions
- `Add-DefenderExtensionExclusion`: Adds file extension exclusions

#### Main Execution Logic (Lines 471-543)

1. Check Windows Defender status via `Get-MpComputerStatus`
2. Switch statement on `-ComponentType` parameter to execute appropriate function(s)
3. When `-ComponentType All` is used:
   - Checks filesystem for installed Citrix components using `Test-Path`
   - Calls corresponding Set-* functions for detected components
   - Always calls `Set-GeneralExclusions` at the end

#### Key Implementation Details

- **Path Validation**: Only adds exclusions if paths/files exist (prevents errors for uninstalled components)
- **Environment Variable Expansion**: All paths use environment variables (%ProgramFiles%, %SystemRoot%) and are expanded before validation
- **Version Awareness**: VDA function adapts exclusions based on CVAD version (1912LTSR has different paths than 2112+)
- **Color-Coded Output**: Green for added, Yellow for skipped (not found), Red for errors
- **Component Detection**: In "All" mode, uses `Test-Path` to detect installed components before applying exclusions
- **Based on Official Docs**: References Citrix Tech Paper (https://docs.citrix.com/en-us/tech-zone/build/tech-papers/antivirus-best-practices.htm)

## Implementing Best-Practice Validation

**Current State**: Set-CitrixAVExclusions.ps1 already contains the complete reference data for Citrix best practices (embedded in each Set-*Exclusions function). Test-AVExclusions.ps1 needs validation logic to compare configured exclusions against these recommendations.

To implement the validation logic in Test-AVExclusions.ps1:

1. **Extract reference data from Set-CitrixAVExclusions.ps1**:
   - Option A: Create a shared module/data file with Citrix exclusion definitions
   - Option B: Parse Set-CitrixAVExclusions.ps1 functions to extract `Add-Defender*Exclusion` calls
   - Option C: Manually create parallel data structure in Test-AVExclusions.ps1
   - Define arrays of recommended paths, processes, and extensions for each product/vendor
   - Support multiple vendors (Citrix, Microsoft Exchange, SQL Server, Veeam, etc.)
   - Reference official documentation (e.g., Citrix CTX127030/CTX214434, Microsoft KB articles)
   - Organize by product and component for flexible selection

2. **Add a comparison function** `Compare-RecommendedExclusions`:
   - Accept retrieved exclusions and reference exclusions as parameters
   - Compare actual vs. recommended exclusions
   - Return missing exclusions, extra exclusions, and matches
   - Account for wildcards and path variations (e.g., `C:\Program Files\` vs. `D:\Program Files\`)
   - Handle case-insensitive comparisons for Windows paths

3. **Add reporting**:
   - Display missing recommended exclusions in red
   - Display configured exclusions that match recommendations in green
   - Optionally show additional exclusions not in recommendations
   - Add summary statistics per product (X of Y recommendations implemented)
   - Support aggregated reporting across all products

4. **Add parameters**:
   - `-CheckCompliance` to enable validation mode
   - `-Product` to select which product's recommendations to validate (Citrix, Exchange, SQLServer, All, etc.)

## Extending AV Product Support

### Extending Test-AVExclusions.ps1 (Read/Audit)

The `Get-OtherAVExclusions` function is a placeholder for future AV products. To add support for a new AV program:

1. Create a new function following the pattern `Get-[ProductName]Exclusions`
2. Query the product's exclusion storage (registry, config files, or CLI)
3. Return array of PSCustomObject with AVProgram, Typ, and Wert properties
4. Add function call to the switch statement in main execution (lines 432-448)
5. Update ValidateSet on `-AVProgram` parameter (line 6)

### Extending Set-CitrixAVExclusions.ps1 (Configure/Write)

Currently only supports Windows Defender. To add Sophos or ESET support:

1. **Create AV-agnostic helper functions**:
   - Refactor `Add-DefenderPathExclusion`, `Add-DefenderProcessExclusion`, `Add-DefenderExtensionExclusion`
   - Create generic versions: `Add-AVPathExclusion -AVProduct Defender|Sophos|ESET -Path ...`
   - Implement AV-specific logic inside generic functions

2. **Sophos Implementation**:
   - Use Sophos CLI: `C:\Program Files\Sophos\Endpoint Defense\SEDcli.exe`
   - Command pattern: `SEDcli.exe -ExcludeFilesAndFolders "path"`
   - Or use registry writes to `HKLM:\SOFTWARE\Sophos\SavService\ThreatDetection\Exclusions`

3. **ESET Implementation**:
   - Use ESET CLI: `C:\Program Files\ESET\ESET Security\ecls.exe`
   - Or modify XML config files in `C:\ProgramData\ESET\*\Configuration\current.xml`
   - Requires service restart to apply changes

4. **Add parameter**: `-AVProduct` with ValidateSet("Defender", "Sophos", "ESET", "All")
