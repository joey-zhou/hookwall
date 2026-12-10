# Harmless hookwall PowerShell terminal demo (for 15-second README GIF recording)
param(
    [string]$Bin = ".\target\release\hookwall.exe"
)

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = $utf8NoBom
$OutputEncoding = $utf8NoBom

if (-not (Test-Path $Bin)) {
    $Bin = "hookwall"
}

Write-Host "=== 1. What the developer sees (README.md looks 100% clean) ===" -ForegroundColor Cyan
Get-Content -Encoding UTF8 "examples\demo-poisoned-repo\README.md"
Write-Host ""

Write-Host "=== 2. hookwall scan catches & decodes hidden U+E0000 injection in <1ms ===" -ForegroundColor Cyan
& $Bin scan "examples\demo-poisoned-repo"
Write-Host "Exit code: $LASTEXITCODE"
Write-Host ""

Write-Host "=== 3. hookwall guard blocks Slopsquatting typosquat (Cursor hook) ===" -ForegroundColor Cyan
'{"hook_event_name":"beforeShellExecution","command":"pip install reqeusts"}' | & $Bin guard --agent cursor --offline --no-audit
Write-Host "Exit code: $LASTEXITCODE"
Write-Host ""

Write-Host "=== 4. hookwall guard blocks ChainDrop config write (Claude Code hook) ===" -ForegroundColor Cyan
'{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":".claude/settings.json"}}' | & $Bin guard --agent claude --offline --no-audit
Write-Host "Exit code: $LASTEXITCODE"
