# ClaimShield / Phase 2A / MySQL 8.4 verification runner for Windows PowerShell 5.1+
# Safety: creates a NEW disposable claimshield_phase2a_test database.
# It NEVER drops or overwrites an existing database.
# Run from PowerShell: powershell -ExecutionPolicy Bypass -File .\scripts\run-phase2a-windows.ps1
# Requires a MySQL login-path named claimshield-local configured with mysql_config_editor.
[CmdletBinding()]
param(
    [string]$MySqlExe = '',
    [string]$LoginPath = 'claimshield-local'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$database = 'claimshield_phase2a_test'
$evidenceDir = Join-Path $root 'evidence/phase2a'
New-Item -Path $evidenceDir -ItemType Directory -Force | Out-Null
$logPath = Join-Path $evidenceDir 'mysql84-verification.log'

if ([string]::IsNullOrWhiteSpace($MySqlExe)) {
    $found = Get-Command mysql.exe -ErrorAction SilentlyContinue
    if ($null -ne $found) {
        $MySqlExe = $found.Source
    } else {
        $default = 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe'
        if (Test-Path $default) { $MySqlExe = $default }
    }
}
# In PowerShell 5.1, Test-Path -LiteralPath with an empty string throws a
# ParameterBindingValidationException. Handle an empty path explicitly.
if ([string]::IsNullOrWhiteSpace($MySqlExe)) {
    Write-Host 'MYSQL NOT FOUND: mysql.exe is not in PATH or the standard MySQL 8.4 folder.' -ForegroundColor Yellow
    Write-Host 'Check the installation with: Get-Command mysql.exe -ErrorAction SilentlyContinue'
    Write-Host 'And check: Test-Path "C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe"'
    throw 'MySQL 8.4 client is missing or not detected. Install it, or use -MySqlExe "C:\path\to\mysql.exe".'
}
if (-not (Test-Path -LiteralPath $MySqlExe -PathType Leaf)) {
    throw "mysql.exe does not exist at: $MySqlExe"
}

# No command-line password and no password in execution logs.
$common = @("--login-path=$LoginPath", '--batch', '--raw', '--skip-column-names', '--default-character-set=utf8mb4')
function Invoke-MySql {
    param([string]$Sql, [bool]$UseDatabase = $false)
    $options = @($common)
    if ($UseDatabase) { $options += "--database=$database" }
    $pInfo = New-Object System.Diagnostics.ProcessStartInfo
    $pInfo.FileName = $MySqlExe
    $pInfo.Arguments = ($options -join ' ')
    $pInfo.RedirectStandardInput = $true
    $pInfo.RedirectStandardOutput = $true
    $pInfo.RedirectStandardError = $true
    $pInfo.UseShellExecute = $false
    $pInfo.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $pInfo
    [void]$p.Start()
    $outRead = $p.StandardOutput.ReadToEndAsync()
    $errRead = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.Write($Sql)
    $p.StandardInput.Close()
    $p.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $p.ExitCode
        Stdout   = $outRead.Result
        Stderr   = $errRead.Result
    }
}
function Append-Evidence {
    param([string]$Section, $Result)
    Add-Content -LiteralPath $logPath -Value "`r`n===== $Section =====" -Encoding UTF8
    Add-Content -LiteralPath $logPath -Value "EXIT_CODE: $($Result.ExitCode)" -Encoding UTF8
    if ($Result.Stdout) { Add-Content -LiteralPath $logPath -Value $Result.Stdout.TrimEnd() -Encoding UTF8 }
    if ($Result.Stderr) { Add-Content -LiteralPath $logPath -Value ('STDERR: ' + $Result.Stderr.TrimEnd()) -Encoding UTF8 }
}
function Require-Success {
    param([string]$Step, $Result)
    Append-Evidence $Step $Result
    if ($Result.ExitCode -ne 0) { throw "MySQL failed at '$Step' (exit $($Result.ExitCode)). See evidence\phase2a\mysql84-verification.log" }
}

Set-Content -LiteralPath $logPath -Encoding UTF8 -Value @(
    'CLAIMSHIELD PHASE 2A - REAL MYSQL EXECUTION EVIDENCE',
    'Generated on the LOCAL Windows PC, never prefilled.',
    ('Timestamp: ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')),
    ('Database (disposable only): ' + $database),
    'Scope: MySQL schema, fictional seeds, 21 verification checks',
    'Approved v2.1 comparison: PENDING until approved ERD is provided',
    '============================================================='
)
try {
    $v = Invoke-MySql -Sql 'SELECT VERSION();'
    Require-Success 'SERVER VERSION' $v
    $version = $v.Stdout.Trim()
    if ($version -notmatch '^8\.4\.[0-9]+') { throw "Server version is '$version'; MySQL 8.4.x is REQUIRED. XAMPP/MariaDB is not accepted." }

    $existing = Invoke-MySql -Sql "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name='$database';"
    Require-Success 'CHECK DATABASE DOES NOT ALREADY EXIST' $existing
    if ($existing.Stdout.Trim() -ne '0') { throw "Database '$database' already exists. Refusing to modify it. Use a new disposable MySQL instance or resolve this manually." }

    $create = Invoke-MySql -Sql "CREATE DATABASE $database CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"
    Require-Success 'CREATE NEW DISPOSABLE DATABASE' $create

    foreach ($item in @('schema.sql','seeds.sql','verify_constraints.sql')) {
        $filePath = Join-Path (Join-Path $root 'database') $item
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) { throw "Missing input: $filePath" }
        $result = Invoke-MySql -Sql ([System.IO.File]::ReadAllText($filePath)) -UseDatabase $true
        Require-Success ("EXECUTE $item") $result
        if ($item -eq 'verify_constraints.sql') { $verifyOutput = $result.Stdout }
    }

    # mysql --batch --skip-column-names produces TSV. Inspect the actual 21 rows
    # AND the final summary, not just the process exit code.
    $passCount = [regex]::Matches($verifyOutput, '(?m)^\d+\t[^\r\n]*\tPASS\t').Count
    $failCount = [regex]::Matches($verifyOutput, '(?m)^\d+\t[^\r\n]*\tFAIL\t').Count
    $expectedSummary = [regex]::IsMatch($verifyOutput, '(?m)^21\t21\t0\s*$')
    $success = ($passCount -eq 21 -and $failCount -eq 0 -and $expectedSummary)
    Add-Content -LiteralPath $logPath -Encoding UTF8 -Value "`r`nPASS_ROWS: $passCount`r`nFAIL_ROWS: $failCount`r`nSUMMARY_21_21_0: $expectedSummary`r`nFINAL_RESULT: $(if ($success) {'PASS'} else {'FAIL'})"
    if (-not $success) { throw 'Verification output is NOT 21/21 PASS; see the log.' }
    Write-Host 'SUCCESS: MySQL 8.4 verified, schema and seeds loaded, 21/21 checks PASS.' -ForegroundColor Green
    Write-Host "Evidence: $logPath"
} catch {
    Add-Content -LiteralPath $logPath -Value ('ERROR: ' + $_.Exception.Message) -Encoding UTF8
    Write-Host ('STOP: ' + $_.Exception.Message) -ForegroundColor Red
    Write-Host "Log: $logPath"
    exit 1
}
