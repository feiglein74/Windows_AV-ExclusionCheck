BeforeAll {
    # Script-Pfad
    $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
}

Describe "Set-CitrixAVExclusions.ps1 - Script Structure" {

    Context "Script File" {
        It "Should exist" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            Test-Path $scriptPath | Should -Be $true
        }

        It "Should have valid PowerShell syntax" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $errors = $null
            $null = [System.Management.Automation.PSParser]::Tokenize((Get-Content $scriptPath -Raw), [ref]$errors)
            $errors.Count | Should -Be 0
        }

        It "Should require administrator privileges" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $scriptContent = Get-Content $scriptPath -Raw
            $scriptContent | Should -Match '#Requires -RunAsAdministrator'
        }

        It "Should have synopsis documentation" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $scriptContent = Get-Content $scriptPath -Raw
            $scriptContent | Should -Match '\.SYNOPSIS'
        }

        It "Should have description documentation" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $scriptContent = Get-Content $scriptPath -Raw
            $scriptContent | Should -Match '\.DESCRIPTION'
        }

        It "Should reference Citrix documentation" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $scriptContent = Get-Content $scriptPath -Raw
            $scriptContent | Should -Match 'docs\.citrix\.com'
        }
    }

    Context "Parameters" {
        It "Should accept ComponentType parameter" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $command = Get-Command $scriptPath
            $command.Parameters.Keys | Should -Contain 'ComponentType'
        }

        It "Should have ComponentType as mandatory parameter" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $command = Get-Command $scriptPath
            $componentParam = $command.Parameters['ComponentType']
            $mandatory = $componentParam.Attributes | Where-Object { $_.Mandatory -eq $true }
            $mandatory | Should -Not -BeNullOrEmpty
        }

        It "Should have correct ValidateSet for ComponentType" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $command = Get-Command $scriptPath
            $componentParam = $command.Parameters['ComponentType']
            $validateSet = $componentParam.Attributes | Where-Object { $_.TypeId.Name -eq 'ValidateSetAttribute' }

            $expectedValues = @('VDA', 'DeliveryController', 'PVS', 'PVSTarget', 'StoreFront',
                               'CloudConnector', 'WEM', 'SessionRecordingServer', 'SessionRecordingAgent',
                               'WorkspaceApp', 'All')

            foreach ($value in $expectedValues) {
                $validateSet.ValidValues | Should -Contain $value
            }
        }

        It "Should accept VDAVersion parameter" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $command = Get-Command $scriptPath
            $command.Parameters.Keys | Should -Contain 'VDAVersion'
        }

        It "Should have correct ValidateSet for VDAVersion" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $command = Get-Command $scriptPath
            $versionParam = $command.Parameters['VDAVersion']
            $validateSet = $versionParam.Attributes | Where-Object { $_.TypeId.Name -eq 'ValidateSetAttribute' }
            $validateSet.ValidValues | Should -Contain '1912LTSR'
            $validateSet.ValidValues | Should -Contain '2112'
            $validateSet.ValidValues | Should -Contain 'Latest'
        }

        It "Should accept VDAType parameter" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $command = Get-Command $scriptPath
            $command.Parameters.Keys | Should -Contain 'VDAType'
        }

        It "Should have correct ValidateSet for VDAType" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $command = Get-Command $scriptPath
            $typeParam = $command.Parameters['VDAType']
            $validateSet = $typeParam.Attributes | Where-Object { $_.TypeId.Name -eq 'ValidateSetAttribute' }
            $validateSet.ValidValues | Should -Contain 'SingleSession'
            $validateSet.ValidValues | Should -Contain 'MultiSession'
        }

        It "Should have default value '2112' for VDAVersion" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $scriptContent = Get-Content $scriptPath -Raw
            $scriptContent | Should -Match '\[string\]\$VDAVersion\s*=\s*"2112"'
        }

        It "Should have default value 'MultiSession' for VDAType" {
            $scriptPath = Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1"
            $scriptContent = Get-Content $scriptPath -Raw
            $scriptContent | Should -Match '\[string\]\$VDAType\s*=\s*"MultiSession"'
        }
    }
}

Describe "Set-CitrixAVExclusions.ps1 - Function Definitions" {

    BeforeAll {
        # Lade Script-Inhalt aber führe es nicht aus (würde Admin-Rechte brauchen)
        $scriptContent = Get-Content (Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1") -Raw
    }

    Context "Helper Functions" {
        It "Should define Add-DefenderPathExclusion function" {
            $scriptContent | Should -Match 'function Add-DefenderPathExclusion'
        }

        It "Should define Add-DefenderProcessExclusion function" {
            $scriptContent | Should -Match 'function Add-DefenderProcessExclusion'
        }

        It "Should define Add-DefenderExtensionExclusion function" {
            $scriptContent | Should -Match 'function Add-DefenderExtensionExclusion'
        }

        It "Add-DefenderPathExclusion should check if path exists" {
            $scriptContent | Should -Match 'Test-Path.*ExpandedPath'
        }

        It "Add-DefenderPathExclusion should expand environment variables" {
            $scriptContent | Should -Match 'ExpandEnvironmentVariables'
        }

        It "Add-DefenderProcessExclusion should check if process exists" {
            $scriptContent | Should -Match 'Test-Path.*ExpandedProcess'
        }
    }

    Context "Component Functions" {
        It "Should define Set-DeliveryControllerExclusions function" {
            $scriptContent | Should -Match 'function Set-DeliveryControllerExclusions'
        }

        It "Should define Set-VDAExclusions function" {
            $scriptContent | Should -Match 'function Set-VDAExclusions'
        }

        It "Should define Set-PVSExclusions function" {
            $scriptContent | Should -Match 'function Set-PVSExclusions'
        }

        It "Should define Set-PVSTargetExclusions function" {
            $scriptContent | Should -Match 'function Set-PVSTargetExclusions'
        }

        It "Should define Set-StoreFrontExclusions function" {
            $scriptContent | Should -Match 'function Set-StoreFrontExclusions'
        }

        It "Should define Set-CloudConnectorExclusions function" {
            $scriptContent | Should -Match 'function Set-CloudConnectorExclusions'
        }

        It "Should define Set-WEMExclusions function" {
            $scriptContent | Should -Match 'function Set-WEMExclusions'
        }

        It "Should define Set-SessionRecordingServerExclusions function" {
            $scriptContent | Should -Match 'function Set-SessionRecordingServerExclusions'
        }

        It "Should define Set-SessionRecordingAgentExclusions function" {
            $scriptContent | Should -Match 'function Set-SessionRecordingAgentExclusions'
        }

        It "Should define Set-WorkspaceAppExclusions function" {
            $scriptContent | Should -Match 'function Set-WorkspaceAppExclusions'
        }

        It "Should define Set-HDXRTExclusions function" {
            $scriptContent | Should -Match 'function Set-HDXRTExclusions'
        }

        It "Should define Set-GeneralExclusions function" {
            $scriptContent | Should -Match 'function Set-GeneralExclusions'
        }
    }
}

Describe "Set-CitrixAVExclusions.ps1 - Component Coverage" {

    BeforeAll {
        $scriptContent = Get-Content (Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1") -Raw
    }

    Context "VDA Component" {
        It "Should include version-specific logic for 1912LTSR" {
            $scriptContent | Should -Match '1912LTSR'
        }

        It "Should include type-specific logic for SingleSession" {
            $scriptContent | Should -Match 'SingleSession'
        }

        It "Should include type-specific logic for MultiSession" {
            $scriptContent | Should -Match 'MultiSession'
        }

        It "Should exclude CtxUvi.sys driver" {
            $scriptContent | Should -Match 'CtxUvi\.sys'
        }

        It "Should exclude CitrixLogonCsp.dll" {
            $scriptContent | Should -Match 'CitrixLogonCsp\.dll'
        }

        It "Should exclude BrokerAgent.exe" {
            $scriptContent | Should -Match 'BrokerAgent\.exe'
        }
    }

    Context "Delivery Controller Component" {
        It "Should exclude HA database files" {
            $scriptContent | Should -Match 'HaDatabaseName'
        }

        It "Should exclude BrokerService.exe" {
            $scriptContent | Should -Match 'BrokerService\.exe'
        }

        It "Should exclude ConfigSyncService.exe" {
            $scriptContent | Should -Match 'ConfigSyncService\.exe'
        }
    }

    Context "PVS Component" {
        It "Should exclude .vhd and .vhdx files" {
            $scriptContent | Should -Match '\.vhdx?'
        }

        It "Should exclude StreamService.exe" {
            $scriptContent | Should -Match 'StreamService\.exe|StreamProcess\.exe'
        }

        It "Should exclude BNDevice.exe for PVS Target" {
            $scriptContent | Should -Match 'BNDevice\.exe'
        }
    }

    Context "General Windows/VDI Exclusions" {
        It "Should have Set-GeneralExclusions function" {
            $scriptContent | Should -Match 'function Set-GeneralExclusions'
        }

        It "Should query pagefiles dynamically" {
            $scriptContent | Should -Match 'Win32_PageFileSetting'
        }

        It "Should exclude event logs" {
            $scriptContent | Should -Match 'winevt.*Logs.*evtx'
        }
    }
}

Describe "Set-CitrixAVExclusions.ps1 - Defender Integration" {

    BeforeAll {
        $scriptContent = Get-Content (Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1") -Raw
    }

    Context "Windows Defender Commands" {
        It "Should use Add-MpPreference for path exclusions" {
            $scriptContent | Should -Match 'Add-MpPreference -ExclusionPath'
        }

        It "Should use Add-MpPreference for process exclusions" {
            $scriptContent | Should -Match 'Add-MpPreference -ExclusionProcess'
        }

        It "Should use Add-MpPreference for extension exclusions" {
            $scriptContent | Should -Match 'Add-MpPreference -ExclusionExtension'
        }

        It "Should check Defender status with Get-MpComputerStatus" {
            $scriptContent | Should -Match 'Get-MpComputerStatus'
        }
    }

    Context "Error Handling" {
        It "Should use try-catch blocks for error handling" {
            $scriptContent | Should -Match 'try\s*\{'
            $scriptContent | Should -Match 'catch\s*\{'
        }

        It "Should use ErrorAction Stop for critical operations" {
            $scriptContent | Should -Match 'ErrorAction Stop'
        }

        It "Should provide warning messages on errors" {
            $scriptContent | Should -Match 'Write-Warning'
        }
    }
}

Describe "Set-CitrixAVExclusions.ps1 - Output and Feedback" {

    BeforeAll {
        $scriptContent = Get-Content (Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1") -Raw
    }

    Context "User Feedback" {
        It "Should provide success messages" {
            $scriptContent | Should -Match 'Write-Host.*✓|Write-Host.*hinzugefügt'
        }

        It "Should provide skip messages for missing components" {
            $scriptContent | Should -Match 'Write-Host.*Übersprungen'
        }

        It "Should use color-coded output" {
            $scriptContent | Should -Match '-ForegroundColor Green'
            $scriptContent | Should -Match '-ForegroundColor Yellow'
        }

        It "Should provide component headers" {
            $scriptContent | Should -Match 'Write-Host.*---.*Ausnahmen.*---'
        }
    }
}

Describe "Set-CitrixAVExclusions.ps1 - Safety and Best Practices" {

    BeforeAll {
        $scriptContent = Get-Content (Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1") -Raw
    }

    Context "Safety Checks" {
        It "Should validate paths before adding exclusions" {
            $scriptContent | Should -Match 'Test-Path'
        }

        It "Should include warning about testing in production" {
            $scriptContent | Should -Match 'Testumgebung|WICHTIG'
        }

        It "Should mention coordination with security team" {
            $scriptContent | Should -Match 'Security-Team|Security Team'
        }
    }

    Context "Component Detection" {
        It "Should detect installed components when using 'All' parameter" {
            $scriptContent | Should -Match 'Test-Path.*Citrix'
        }

        It "Should use switch statement for component selection" {
            $scriptContent | Should -Match 'switch.*ComponentType'
        }
    }
}

Describe "Set-CitrixAVExclusions.ps1 - Documentation Quality" {

    BeforeAll {
        $scriptContent = Get-Content (Join-Path $PSScriptRoot "Set-CitrixAVExclusions.ps1") -Raw
    }

    Context "Inline Documentation" {
        It "Should document helper functions with param descriptions" {
            $scriptContent | Should -Match 'param\s*\(\s*\[string\]\$Path'
            $scriptContent | Should -Match 'param\s*\(\s*\[string\]\$Process'
        }

        It "Should include descriptive comments for exclusions" {
            $scriptContent | Should -Match '-Description'
        }

        It "Should have section headers for each component type" {
            $scriptContent | Should -Match '# ={40}'
        }
    }

    Context "Examples" {
        It "Should provide usage examples" {
            $scriptContent | Should -Match '\.EXAMPLE'
        }

        It "Should show VDA configuration example" {
            $scriptContent | Should -Match '(?s)\.EXAMPLE.*?VDA'
        }

        It "Should show DeliveryController configuration example" {
            $scriptContent | Should -Match '(?s)\.EXAMPLE.*?DeliveryController'
        }

        It "Should show 'All' configuration example" {
            $scriptContent | Should -Match '(?s)\.EXAMPLE.*?-ComponentType All'
        }
    }
}
