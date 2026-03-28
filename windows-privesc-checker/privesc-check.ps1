# Output file
$outputFile = Join-Path -Path $env:TEMP -ChildPath "PE_Findings.txt"

# Ensure file exists and is empty
$dir = Split-Path $outputFile
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
Set-Content -Path $outputFile -Value ""  # clear or create

# Define severity enum
$global:SeverityLevels = @{
    High = "High"
    Medium = "Medium"
    Low = "Low"
}

# Initialize findings array
$global:Findings = @()

# Function to output findings
function Write-Finding {
    param(
        [string]$Title,
        [string]$Issue,
        [string]$Explanation,
        [string]$AttackScenario,
        [string]$Remediation,
        [string]$Severity = "Medium"
    )

    $global:Findings += [PSCustomObject]@{
        Title = $Title
        Issue = $Issue
        Explanation = $Explanation
        AttackScenario = $AttackScenario
        Remediation = $Remediation
        Severity = $Severity
    }
}

# --- Example check ---
function Check-UnquotedServicePaths {
    $services = Get-CimInstance Win32_Service | Where-Object {
        $_.PathName -and $_.PathName -notmatch '"' -and $_.PathName -match ' '
    }

    foreach ($svc in $services) {
        Write-Finding -Title "Unquoted Service Path: $($svc.Name)" `
                      -Issue "Service path contains spaces but is unquoted" `
                      -Explanation "Windows may misinterpret the path and execute unintended binaries located in intermediate directories." `
                      -AttackScenario "Attackers often place malicious executables in directories that are parsed before the legitimate service binary, leading to elevated execution." `
                      -Remediation "Quote the full service path in the registry or service configuration; ensure intermediate directories are not writable by non-admin users." `
                      -Severity "High"
    }
}

# --- Interactive selection ---
# Verbosity
Write-Host "Select output verbosity:"
Write-Host "1. Summary (Title + Severity)"
Write-Host "2. Detailed (include explanations + remediation)"
Write-Host "3. Full (include attack scenarios)"
do {
    $verbosity = Read-Host "Enter choice (1-3)"
} until ($verbosity -in 1..3)

# Severity filter
Write-Host "`nSelect severity filter:"
Write-Host "1. High only"
Write-Host "2. High + Medium"
Write-Host "3. All (High, Medium, Low)"
do {
    $severityChoice = Read-Host "Enter choice (1-3)"
} until ($severityChoice -in 1..3)

switch ($severityChoice) {
    1 { $severityFilter = @("High") }
    2 { $severityFilter = @("High","Medium") }
    3 { $severityFilter = @("High","Medium","Low") }
}

# Run checks
Check-UnquotedServicePaths
# Add other checks here: Check-WritableDirectoriesInPath, Check-AlwaysInstallElevated

# Filter by severity
$FilteredFindings = $Findings | Where-Object { $severityFilter -contains $_.Severity }

# Display output
Write-Host "`n=== Findings ===`n"
foreach ($f in $FilteredFindings) {
    Write-Host "Title: $($f.Title)"
    Write-Host "Severity: $($f.Severity)"
    if ($verbosity -ge 2) { 
        Write-Host "Explanation: $($f.Explanation)" 
        Write-Host "Remediation: $($f.Remediation)" 
    }
    if ($verbosity -eq 3) { Write-Host "Attack Scenario: $($f.AttackScenario)" }
    Write-Host "---------------------------"

    # Output to file
    $fileContent = "Title: $($f.Title)`nSeverity: $($f.Severity)"
    if ($verbosity -ge 2) { 
        $fileContent += "`nExplanation: $($f.Explanation)`nRemediation: $($f.Remediation)" 
    }
    if ($verbosity -eq 3) { $fileContent += "`nAttack Scenario: $($f.AttackScenario)" }
    $fileContent += "`n---------------------------`n"
    Add-Content -Path $outputFile -Value $fileContent
}

Write-Host "`nAll findings saved to $outputFile"