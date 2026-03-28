# windows-privesc-checker

PowerShell script to identify Windows misconfigurations that could allow privilege escalation.

## Features

- Detects common issues such as:
  - Unquoted service paths  
  - Writable directories in PATH  
- Provides:
  - Severity classification  
  - Clear explanations  
  - Realistic attack context  
  - Actionable remediation guidance  
- Interactive menu for:
  - Output verbosity  
  - Severity filtering  
- Outputs results to console and a text file  

## Usage

```powershell
.\privesc-check.ps1
