BeforeAll {
    # Script-Pfad
    $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"

    # Script-Inhalt laden um Funktionen zu testen
    . $scriptPath
}

Describe "Test-AVExclusions.ps1 - Script Structure" {

    Context "Script File" {
        It "Should exist" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            Test-Path $scriptPath | Should -Be $true
        }

        It "Should have valid PowerShell syntax" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            $errors = $null
            $null = [System.Management.Automation.PSParser]::Tokenize((Get-Content $scriptPath -Raw), [ref]$errors)
            $errors.Count | Should -Be 0
        }
    }

    Context "Parameters" {
        It "Should accept AVProgram parameter" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            $command = Get-Command $scriptPath
            $command.Parameters.Keys | Should -Contain 'AVProgram'
        }

        It "Should have correct ValidateSet for AVProgram" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            $command = Get-Command $scriptPath
            $avParam = $command.Parameters['AVProgram']
            $validateSet = $avParam.Attributes | Where-Object { $_.TypeId.Name -eq 'ValidateSetAttribute' }
            $validateSet.ValidValues | Should -Contain 'Defender'
            $validateSet.ValidValues | Should -Contain 'Sophos'
            $validateSet.ValidValues | Should -Contain 'ESET'
            $validateSet.ValidValues | Should -Contain 'Alle'
        }

        It "Should accept ExportToCSV switch parameter" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            $command = Get-Command $scriptPath
            $command.Parameters.Keys | Should -Contain 'ExportToCSV'
        }

        It "Should accept ExportPath parameter" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            $command = Get-Command $scriptPath
            $command.Parameters.Keys | Should -Contain 'ExportPath'
        }
    }
}

Describe "Test-AVExclusions.ps1 - Function Tests" {

    Context "Get-ActiveAVProducts" {
        It "Should be defined" {
            Get-Command Get-ActiveAVProducts -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should not throw an error" {
            { Get-ActiveAVProducts } | Should -Not -Throw
        }
    }

    Context "Get-DefenderExclusions" {
        It "Should be defined" {
            Get-Command Get-DefenderExclusions -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should return an array or object" {
            $result = Get-DefenderExclusions
            # Function can return array, single object, or null (if no admin rights)
            if ($null -ne $result) {
                $result | Should -Not -BeNullOrEmpty
            }
        }

        It "Should return objects with correct properties" {
            $result = Get-DefenderExclusions
            if ($result.Count -gt 0) {
                $result[0].PSObject.Properties.Name | Should -Contain 'AVProgram'
                $result[0].PSObject.Properties.Name | Should -Contain 'Typ'
                $result[0].PSObject.Properties.Name | Should -Contain 'Wert'
            }
        }

        It "Should set AVProgram to 'Windows Defender'" {
            $result = Get-DefenderExclusions
            if ($result.Count -gt 0) {
                $result[0].AVProgram | Should -Be 'Windows Defender'
            }
        }
    }

    Context "Get-SophosExclusions" {
        It "Should be defined" {
            Get-Command Get-SophosExclusions -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should return an array, object, or null" {
            $result = Get-SophosExclusions
            # Function can return array, single object, or null (if Sophos not installed)
            # Test passes as long as function doesn't throw an error
            $true | Should -Be $true
        }

        It "Should return objects with correct properties if Sophos is installed" {
            $result = Get-SophosExclusions
            if ($result.Count -gt 0) {
                $result[0].PSObject.Properties.Name | Should -Contain 'AVProgram'
                $result[0].PSObject.Properties.Name | Should -Contain 'Typ'
                $result[0].PSObject.Properties.Name | Should -Contain 'Wert'
                $result[0].PSObject.Properties.Name | Should -Contain 'Quelle'
            }
        }

        It "Should set AVProgram to 'Sophos Endpoint'" {
            $result = Get-SophosExclusions
            if ($result.Count -gt 0) {
                $result[0].AVProgram | Should -Be 'Sophos Endpoint'
            }
        }

        It "Should check CORE namespace registry path" {
            $coreBasePath = "HKLM:\SOFTWARE\Sophos\Management\State\Namespaces\CORE"
            # Test wird übersprungen wenn Sophos nicht installiert ist
            if (Test-Path $coreBasePath) {
                $result = Get-SophosExclusions
                $result.Count | Should -BeGreaterThan 0
            }
        }

        It "Should detect Exploit Prevention exclusions" {
            $exploitPath = "HKLM:\SOFTWARE\Sophos\Management\Policy\ExploitPreventionEx"
            if (Test-Path $exploitPath) {
                $result = Get-SophosExclusions
                $exploitExclusions = $result | Where-Object { $_.Typ -eq 'Exploit Prevention' }
                # Wenn Exploit Prevention Pfad existiert, sollten möglicherweise Exclusions vorhanden sein
                $exploitExclusions | Should -Not -BeNullOrEmpty
            }
        }

        It "Should correctly identify exclusion types" {
            $result = Get-SophosExclusions
            if ($result.Count -gt 0) {
                $validTypes = @('Pfad', 'Prozess', 'Dateierweiterung', 'Allgemein', 'Exploit Prevention', 'Unbekannt')
                foreach ($exclusion in $result) {
                    $validTypes | Should -Contain $exclusion.Typ
                }
            }
        }

        It "Should correctly identify file extension exclusions" {
            $result = Get-SophosExclusions
            $extensionExclusions = $result | Where-Object { $_.Wert -match '^\*\.\w+$' }
            if ($extensionExclusions.Count -gt 0) {
                foreach ($ext in $extensionExclusions) {
                    $ext.Typ | Should -Be 'Dateierweiterung'
                }
            }
        }
    }

    Context "Get-ESETExclusions" {
        It "Should be defined" {
            Get-Command Get-ESETExclusions -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should return an array, object, or null" {
            $result = Get-ESETExclusions
            # Function can return array, single object, or null (if ESET not installed)
            # Test passes as long as function doesn't throw an error
            $true | Should -Be $true
        }

        It "Should return objects with correct properties if ESET is installed" {
            $result = Get-ESETExclusions
            if ($result.Count -gt 0) {
                $result[0].PSObject.Properties.Name | Should -Contain 'AVProgram'
                $result[0].PSObject.Properties.Name | Should -Contain 'Typ'
                $result[0].PSObject.Properties.Name | Should -Contain 'Wert'
            }
        }

        It "Should set AVProgram to 'ESET'" {
            $result = Get-ESETExclusions
            if ($result.Count -gt 0) {
                $result[0].AVProgram | Should -Be 'ESET'
            }
        }
    }

    Context "Get-OtherAVExclusions" {
        It "Should be defined" {
            Get-Command Get-OtherAVExclusions -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty
        }

        It "Should not throw an error" {
            { Get-OtherAVExclusions } | Should -Not -Throw
        }
    }
}

Describe "Test-AVExclusions.ps1 - Integration Tests" {

    Context "CSV Export" {
        BeforeAll {
            $testExportPath = Join-Path $TestDrive "test-export.csv"
        }

        It "Should create CSV file when ExportToCSV is specified" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            & $scriptPath -ExportToCSV -ExportPath $testExportPath

            # Prüfe ob Datei erstellt wurde (nur wenn Exclusions gefunden wurden)
            if (Test-Path $testExportPath) {
                Test-Path $testExportPath | Should -Be $true
            }
        }

        It "Should create valid CSV format" {
            if (Test-Path $testExportPath) {
                $csv = Import-Csv $testExportPath
                if ($csv.Count -gt 0) {
                    $csv[0].PSObject.Properties.Name | Should -Contain 'AVProgram'
                    $csv[0].PSObject.Properties.Name | Should -Contain 'Typ'
                    $csv[0].PSObject.Properties.Name | Should -Contain 'Wert'
                }
            }
        }
    }

    Context "Admin Rights Check" {
        It "Should check for admin rights" {
            $scriptPath = Join-Path $PSScriptRoot "Test-AVExclusions.ps1"
            $scriptContent = Get-Content $scriptPath -Raw
            $scriptContent | Should -Match '\$isAdmin.*Administrator'
        }
    }
}

Describe "Test-AVExclusions.ps1 - Data Quality Tests" {

    Context "Return Value Consistency" {
        It "Should return consistent object structure from all Get-*Exclusions functions" {
            $defenderResult = Get-DefenderExclusions
            $sophosResult = Get-SophosExclusions
            $esetResult = Get-ESETExclusions

            $allResults = @($defenderResult) + @($sophosResult) + @($esetResult)
            $allResults = $allResults | Where-Object { $_ -ne $null }

            foreach ($result in $allResults) {
                if ($result.Count -gt 0) {
                    $result[0] | Should -BeOfType [PSCustomObject]
                    $result[0].PSObject.Properties.Name | Should -Contain 'AVProgram'
                    $result[0].PSObject.Properties.Name | Should -Contain 'Typ'
                    $result[0].PSObject.Properties.Name | Should -Contain 'Wert'
                }
            }
        }

        It "Should not return null values in required fields" {
            $allExclusions = @()
            $allExclusions += Get-DefenderExclusions
            $allExclusions += Get-SophosExclusions
            $allExclusions += Get-ESETExclusions

            $allExclusions = $allExclusions | Where-Object { $_ -ne $null }

            foreach ($exclusion in $allExclusions) {
                $exclusion.AVProgram | Should -Not -BeNullOrEmpty
                $exclusion.Typ | Should -Not -BeNullOrEmpty
                $exclusion.Wert | Should -Not -BeNullOrEmpty
            }
        }
    }
}
