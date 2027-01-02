#Requires -Version 7.2
[CmdletBinding()]
param([switch] $BootstrapRust, [switch] $TestCodex)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$script = Join-Path (Split-Path $PSScriptRoot) 'install.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('test-mcp-' + [guid]::NewGuid().ToString('N'))
$dest = Join-Path $root 'MCP Проверка'
$mode = @{ Destination=$dest; BootstrapRust=$BootstrapRust }
$original = @{}
foreach ($name in 'PATH','CARGO_HOME','RUSTUP_HOME','RUSTC','CODEX_HOME','TEMP','TMP') {
    $original[$name] = [Environment]::GetEnvironmentVariable($name)
}
function Confirm-Result([bool] $Ok, [string] $Label) {
    if (!$Ok) { throw "INSTALL_TEST_FAILED $Label" }
}
function Confirm-Refusal([scriptblock] $Run, [string] $Code) {
    try { $null = & $Run }
    catch {
        if ($_.Exception.Message.StartsWith($Code)) { return }
        throw
    }
    throw "UNEXPECTED_SUCCESS $Code"
}

$null = [IO.Directory]::CreateDirectory($root)
$env:CODEX_HOME = [IO.Directory]::CreateDirectory((Join-Path $root 'codex')).FullName
$env:TMP = $env:TEMP = [IO.Directory]::CreateDirectory((Join-Path $root 'tmp')).FullName
try {
    $first = & $script @mode | ConvertFrom-Json
    Confirm-Result ($first.mcp -eq 'verified' -and !$first.liveWriteVerified -and
        $first.editor -eq 'not-connected' -and !$first.saved -and !$first.databaseUpdated) 'honest status'
    Confirm-Result ($first.registration -eq 'json-only' -and $first.profile -eq 'managed-form-read-only') 'profile'
    $entry = (Get-Content -LiteralPath $first.config -Raw | ConvertFrom-Json).mcpServers.'designer-rust'
    Confirm-Result ((Get-FileHash -LiteralPath $entry.command).Hash -eq $entry.args[1]) 'copied EXE'
    Confirm-Result ((Get-FileHash -LiteralPath $entry.args[3]).Hash -eq $entry.args[5]) 'pinned profile'
    $second = & $script @mode | ConvertFrom-Json
    Confirm-Result ($second.config -ceq $first.config) 'idempotence'
    foreach ($name in 'PATH','CARGO_HOME','RUSTUP_HOME','RUSTC') {
        Confirm-Result ([Environment]::GetEnvironmentVariable($name) -ceq $original[$name]) "restored $name"
    }
    Confirm-Refusal { & $script @mode -RequireEditor -Client Codex } 'EDITOR_UNAVAILABLE'
    Confirm-Result (!(Test-Path -LiteralPath "$env:CODEX_HOME\config.toml")) 'no fallback registration'
    $other = Join-Path $root 'Form.xml'
    Copy-Item -LiteralPath $first.source -Destination $other
    $own = & $script @mode -FormXml $other | ConvertFrom-Json
    Confirm-Result ($own.source -eq $other -and $own.config -ne $first.config) 'selected XML'
    if ($TestCodex) {
        $added = & $script @mode -Client Codex | ConvertFrom-Json
        $again = & $script @mode -Client Codex | ConvertFrom-Json
        Confirm-Result ($added.registration -eq 'registered' -and
            $again.registration -eq 'already-configured') 'codex repeat'
        $toml = Join-Path $env:CODEX_HOME 'config.toml'
        $prior = (Get-FileHash -LiteralPath $toml).Hash
        Confirm-Refusal { & $script @mode -Client Codex -FormXml $other } 'CODEX_NAME_IN_USE'
        Confirm-Result ((Get-FileHash -LiteralPath $toml).Hash -ceq $prior) 'preserve codex'
    }
    [IO.File]::AppendAllText($entry.args[3], ' ')
    Confirm-Refusal { & $script @mode } 'INSTALL_FILE_DRIFT'
    [IO.File]::AppendAllText($entry.command, ' ')
    Confirm-Refusal { & $script @mode -FormXml $other } 'INSTALL_FILE_DRIFT'
    "PASS windows-x64, installed stdio, scoped XML, repeat, drift, editor refusal. Codex=$TestCodex. Live 1C not tested."
} finally {
    foreach ($name in 'CODEX_HOME','TEMP','TMP') {
        if ($null -eq $original[$name]) { [Environment]::SetEnvironmentVariable($name, [NullString]::Value, 'Process') }
        else { [Environment]::SetEnvironmentVariable($name, $original[$name], 'Process') }
    }
    # Keep only fixtures that cannot be safely removed. Never follow a link.
    $actual = (Resolve-Path -LiteralPath $root).ProviderPath
    if ($actual -eq [IO.Path]::GetFullPath($root) -and (Split-Path $actual -Leaf) -match '^test-mcp-[0-9a-f]{32}$' -and
        !((Get-Item -LiteralPath $actual).Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        !(Get-ChildItem -LiteralPath $actual -Recurse -Force -Attributes ReparsePoint | Select-Object -First 1)) {
        Remove-Item -LiteralPath $actual -Recurse -ErrorAction Stop
    }
}
