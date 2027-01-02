#Requires -Version 7.2
[CmdletBinding()]
param(
    [string] $Destination = (Join-Path $env:LOCALAPPDATA 'DesignerMcpRust'),
    [ValidateSet('Json','Codex')] [string] $Client = 'Json',
    [string] $FormXml,
    [string] $PlatformBin,
    [switch] $BootstrapRust,
    [switch] $CheckEditorComponents,
    [switch] $RequireEditor
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'WINDOWS_X64_REQUIRED'
}

function Get-Digest([string] $File) {
    (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Confirm-LocalPath([string] $Path) {
    if ($Path -notmatch '^[a-zA-Z]:\\' -or $Path.Substring(2).Contains(':')) { throw 'LOCAL_PATH_REQUIRED' }
    $item = $Path
    while ($item) {
        if (Test-Path -LiteralPath $item) {
            $entry = Get-Item -Force -LiteralPath $item
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint -or $entry.LinkType) {
                throw 'LINK_NOT_ALLOWED'
            }
        }
        $item = [IO.Path]::GetDirectoryName($item)
    }
}
function Write-PinnedFile([string] $Path, [byte[]] $Bytes) {
    $expected = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
    Confirm-LocalPath $Path
    if (![IO.File]::Exists($Path)) {
        $stream = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
        try { $stream.Write($Bytes, 0, $Bytes.Length) } finally { $stream.Dispose() }
    }
    if ((Get-Digest $Path) -cne $expected) { throw "INSTALL_FILE_DRIFT $Path" }
    $expected
}
function ConvertTo-ProfileBytes($Value) {
    [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Compress -Depth 10))
}

function Invoke-McpRequest($Child, [int] $Id, [string] $Method, $Parameters) {
    $request = @{jsonrpc='2.0'; method=$Method; params=$Parameters}
    if ($Id) { $request.id = $Id }
    $Child.StandardInput.WriteLine(($request | ConvertTo-Json -Compress -Depth 10))
    if (!$Id) { return }
    $line = $Child.StandardOutput.ReadLineAsync()
    if (!$line.Wait(30000)) { throw "MCP_TIMEOUT $Method" }
    if (!$line.Result) { throw "MCP_CLOSED $Method" }
    $message = ConvertFrom-Json -AsHashtable -InputObject $line.Result
    if ($message.jsonrpc -ne '2.0' -or $message.id -ne $Id -or !$message.result -or $message['error']) {
        throw "MCP_BAD_REPLY $Method"
    }
    $message.result
}
function Invoke-McpTool($Child, [int] $Id, [string] $Name, $Values) {
    $response = Invoke-McpRequest $Child $Id 'tools/call' @{name=$Name; arguments=$Values}
    if ($response['isError'] -or !$response.structuredContent) {
        $reason = $response['structuredContent']?['code']
        if ($reason -notmatch '^[A-Z_]{1,60}$') { $reason = 'UNKNOWN' }
        throw "MCP_REFUSED $Name $reason"
    }
    $response.structuredContent
}
function Test-InstalledMcp([string] $Exe, [string[]] $Options, [bool] $CheckPlatform) {
    $start = [Diagnostics.ProcessStartInfo]::new($Exe)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WorkingDirectory = [IO.Path]::GetDirectoryName($Exe)
    $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    $start.StandardInputEncoding = $start.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    foreach ($option in $Options) { $start.ArgumentList.Add($option) }
    $child = [Diagnostics.Process]::Start($start)
    try {
        $errors = $child.StandardError.ReadToEndAsync()
        $init = Invoke-McpRequest $child 1 'initialize' @{
            protocolVersion='2025-11-25'; capabilities=@{}; clientInfo=@{name='installer'; version='1.0.0'}
        }
        if ($init.serverInfo.name -cne '1c-designer-mcp') { throw 'WRONG_MCP_SERVER' }
        Invoke-McpRequest $child 0 'notifications/initialized' @{}
        $tools = (Invoke-McpRequest $child 2 'tools/list' @{}).tools.name
        $state = Invoke-McpTool $child 3 'designer_status' @{nocache=$true}
        if ($state.runtime -cne 'rust' -or $state.existing_editor.configured -ne $false) {
            throw 'UNEXPECTED_EDITOR_STATE'
        }
        $identity = Invoke-McpTool $child 4 'runtime_identity' @{}
        if ($identity.process.processId -ne $child.Id -or $identity.executable.sha256 -cne $Options[1] -or
            $identity.executable.architecture -ne 'x86_64' -or $identity.executable.version -cne $init.serverInfo.version -or
            !$identity.executable.matchesPin -or $identity.writeAuthorized -ne $false) { throw 'RUNTIME_MISMATCH' }
        if ($CheckPlatform) {
            $platform = Invoke-McpTool $child 5 'resolve_1c_client' @{version='8.3.27.1859';architecture='x64';nocache=$true}
            if ($platform.status -ne 'verified' -or $platform.processStarted -ne $false -or
                $platform.nativeEditorEnabled -ne $false -or $platform.architecture -ne 'x64' -or
                $platform.version -ne '8.3.27.1859') { throw 'PLATFORM_MISMATCH' }
        } else {
            if (!$state.form_layout.configured -or !$state.form_layout.readOnly -or
                $tools -notcontains 'inspect_form_layout' -or $tools -notcontains 'compare_form_layout') {
                throw 'PROFILE_MISMATCH'
            }
            $analysis = Invoke-McpTool $child 5 'inspect_form_layout' @{
                source_path=$form; expected_sha256=$formHash; kind='managed'; nocache=$true
            }
            if ($analysis.status -ne 'analyzed' -or $analysis.sha256 -cne $formHash) { throw 'FORM_MISMATCH' }
            if (!$FormXml -and ($analysis.controls.Count -ne 2 -or $analysis.controls[0].name -cne 'Параметры' -or
                $analysis.controls[1].parent -cne 'Параметры' -or $analysis.controls[1].name -cne 'Период')) {
                throw 'DEMO_MISMATCH'
            }
        }
        $child.StandardInput.Close()
        if (!$child.WaitForExit(15000) -or $child.ExitCode -ne 0 -or $errors.Result) { throw 'MCP_EXIT' }
        [ordered]@{server=$init.serverInfo.name; version=$init.serverInfo.version; tools=$tools}
    } finally {
        # This is our isolated, read-only smoke process. It never starts 1C.
        if (!$child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) }
        $child.Dispose()
    }
}

function Get-VerifiedTool([string] $File, [string] $Url, [string] $Digest, [string] $Member, [string] $Pin) {
    Confirm-LocalPath $File
    if (!$Pin) { $Pin = $Digest }
    if (![IO.File]::Exists($File)) {
        $tmp = Join-Path $base ([guid]::NewGuid().ToString('N') + '.download')
        try {
            $http = [Net.Http.HttpClient]::new()
            try {
                $http.DefaultRequestHeaders.UserAgent.ParseAdd('designer-mcp-installer/0.1.0')
                $http.Timeout = [TimeSpan]::FromSeconds(90)
                $http.MaxResponseContentBufferSize = 32MB
                $download = $http.GetByteArrayAsync($Url).GetAwaiter().GetResult()
                $stream = [IO.File]::Open($tmp, 'CreateNew', 'Write', 'None')
                try { $stream.Write($download, 0, $download.Length) } finally { $stream.Dispose() }
            } finally { $http.Dispose() }
            if ((Get-Digest $tmp) -cne $Digest) { throw 'TOOL_ARCHIVE_MISMATCH' }
            if ($Member) {
                $stage = $tmp + '.d'
                $null = [IO.Directory]::CreateDirectory($stage)
                & "$env:SystemRoot\System32\tar.exe" -xf $tmp -C $stage $Member
                if ($LASTEXITCODE) { throw 'NEED_WINDOWS_TAR_WITH_ZSTD' }
                $inputFile = Join-Path $stage $Member
                Confirm-LocalPath $inputFile
                if ((Get-Digest $inputFile) -cne $Pin) { throw 'TOOL_MEMBER_MISMATCH' }
                $null = [IO.Directory]::CreateDirectory((Split-Path $File))
                [IO.File]::Move($inputFile, $File)
                foreach ($d in 'mingw64\bin','mingw64','.') { [IO.Directory]::Delete((Join-Path $stage $d)) }
            } else { [IO.File]::Move($tmp, $File) }
        } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
    }
    if ((Get-Digest $File) -cne $Pin) { throw 'TOOL_IDENTITY' }
}

function Enable-PrivateRust([string] $Root) {
    $triple = 'x86_64-pc-windows-gnu'
    $toolchain = "1.101.0-$triple"
    $rustup = Join-Path $Root 'rustup.exe'
    Get-VerifiedTool $rustup 'https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-pc-windows-msvc/rustup-init.exe' '0dc87b5146cae6cc2f7dd73ba0c44d5937cdbb50b3937d6a5bb3b9a8f303876b'
    # The GNU dlltool shipped by rustup needs an external assembler.
    $tools = Join-Path $Root 'mingw64\bin'
    $as = Join-Path $tools 'as.exe'
    $zlib = Join-Path $tools 'libz-1.dll'
    Get-VerifiedTool $as 'https://mirror.msys2.org/mingw/mingw64/mingw-w64-x86_64-binutils-2.47-6-any.pkg.tar.zst' 'ff59f27d0a27337e0f363258a6ccc6bc81b5d2d16c836c84457800bf80fe541c' 'mingw64/bin/as.exe' '3d3c50abed986c0bbb324294f42e08a4483f09ceb0cec1b2e55f6c1d9709be30'
    Get-VerifiedTool $zlib 'https://mirror.msys2.org/mingw/mingw64/mingw-w64-x86_64-zlib-1.4-4-any.pkg.tar.zst' '57031061359aa7e9b6c5817dde7c175b42c87d16cece37569780bba192da697b' 'mingw64/bin/libz-1.dll' '2cff0158cce3045a37b8358d93c957c1a55d6ab2fc495e3e41cb6d3d8965eb45'
    Get-VerifiedTool (Join-Path $tools 'libintl-8.dll') 'https://mirror.msys2.org/mingw/mingw64/mingw-w64-x86_64-gettext-runtime-1.0-2-any.pkg.tar.zst' '3eedf443f19de20214241dcf82c1791ac5c962dc01538fc2c1e17a02d71d91de' 'mingw64/bin/libintl-8.dll' 'f8884a17da622187aa07a92c6dc1c879aca9fa1d8e869cd24ef674590bafd140'
    Get-VerifiedTool (Join-Path $tools 'libiconv-2.dll') 'https://mirror.msys2.org/mingw/mingw64/mingw-w64-x86_64-libiconv-1.19.1-1-any.pkg.tar.zst' '50e915aa36fdbe6c84acc8954e939275609ba051cdb4eeeff3884453c28efde0' 'mingw64/bin/libiconv-2.dll' '587bd8c780e89f5d834c251accc6053f479713184c433e0f1bab898ee0aa3751'
    Get-VerifiedTool (Join-Path $tools 'libzstd.dll') 'https://mirror.msys2.org/mingw/mingw64/mingw-w64-x86_64-zstd-1.6.0-1-any.pkg.tar.zst' 'a923bc374cafd840cc05d7a35cafe84b3a8623469afe47c847ebc77509f82d7d' 'mingw64/bin/libzstd.dll' '4471399971e1947668a42988af3ad64a5d8a8202312d263755fea5c28ecfeedd'
    $env:CARGO_HOME = Join-Path $Root 'cargo'
    $env:RUSTUP_HOME = Join-Path $Root 'rustup'
    $sdk = Join-Path $env:RUSTUP_HOME "toolchains\$toolchain"
    Confirm-LocalPath $env:CARGO_HOME
    Confirm-LocalPath $env:RUSTUP_HOME
    $env:RUSTUP_DIST_SERVER = 'https://static.rust-lang.org'
    $env:RUSTUP_AUTO_INSTALL = '0'
    if (![IO.File]::Exists("$sdk\bin\cargo.exe")) {
        & $rustup toolchain install $toolchain --profile minimal --no-self-update | Out-Host
        if ($LASTEXITCODE) { throw 'RUST_INSTALL_FAILED' }
    }
    # dlltool may resolve its assembler relative to its own directory, even with PATH set.
    $localBin = Join-Path $sdk "lib\rustlib\$triple\bin\self-contained"
    $null = Write-PinnedFile (Join-Path $localBin 'as.exe') ([IO.File]::ReadAllBytes($as))
    $env:RUSTC = "$sdk\bin\rustc.exe"
    $env:PATH = "$sdk\lib\rustlib\$triple\bin\self-contained;$sdk\lib\rustlib\$triple\bin;$sdk\bin;$tools;$env:PATH"
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS = '-Clinker=rust-lld -Clinker-flavor=ld.lld -Clink-self-contained=yes'
    "$sdk\bin\cargo.exe"
}

function Register-CodexServer([string] $Name, [string] $Exe, [string[]] $Options) {
    $codex = (Get-Command codex.exe -CommandType Application -ErrorAction Stop).Source
    function Read-CodexEntry {
        $raw = & $codex mcp list --json
        if ($LASTEXITCODE) { throw 'CODEX_CONFIG_READ' }
        $items = ConvertFrom-Json -AsHashtable -InputObject ($raw -join [Environment]::NewLine)
        foreach ($item in $items) {
            if ($item.name -ieq $Name) {
                if ($item.name -cne $Name -or !$item.enabled -or $item.transport.type -ne 'stdio' -or
                    $item.transport.command -cne $Exe -or
                    ($item.transport.args | ConvertTo-Json -Compress) -cne ($Options | ConvertTo-Json -Compress)) {
                    throw 'CODEX_NAME_IN_USE'
                }
                return $true
            }
        }
        return $false
    }
    if (Read-CodexEntry) { return 'already-configured' }
    & $codex mcp add $Name -- $Exe @Options | Out-Host
    if ($LASTEXITCODE -or !(Read-CodexEntry)) { throw 'CODEX_VERIFY_REGISTRATION' }
    'registered'
}

$base = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
Confirm-LocalPath $base
$null = [IO.Directory]::CreateDirectory($base)
$project = Join-Path $PSScriptRoot 'components\designer-mcp-rs'
$target = if ($env:CARGO_TARGET_DIR) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($env:CARGO_TARGET_DIR)
} else { Join-Path $base 'build' }
Confirm-LocalPath $target
$old = @{}
foreach ($key in 'PATH','CARGO_HOME','RUSTUP_HOME','RUSTUP_DIST_SERVER','RUSTUP_AUTO_INSTALL',
        'RUSTC','CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS') {
    $old[$key] = [Environment]::GetEnvironmentVariable($key)
}
Push-Location -LiteralPath $project
try {
    if ($BootstrapRust) {
        $cargo = Enable-PrivateRust $base
    } else {
        $cargo = Get-Command cargo.exe -CommandType Application -ErrorAction SilentlyContinue
        if (!$cargo) { throw 'CARGO_MISSING. Run install.ps1 -BootstrapRust or install Rust x64.' }
        $cargo = $cargo.Source
    }
    & $cargo build --release --locked --bin designer-mcp --target-dir $target | Out-Host
    if ($LASTEXITCODE) { throw 'RUST_BUILD_FAILED' }
    if ($CheckEditorComponents) {
        foreach ($part in 'editor-8318', 'native-8327', 'edit-8327') {
            $manifest = Join-Path $PSScriptRoot "components\$part\Cargo.toml"
            & $cargo test --release --locked --lib --manifest-path $manifest --target-dir $target | Out-Host
            if ($LASTEXITCODE) { throw "COMPONENT_TEST_FAILED $part" }
        }
    }
} finally {
    Pop-Location
    foreach ($key in $old.Keys) {
        if ($null -eq $old[$key]) { [Environment]::SetEnvironmentVariable($key, [NullString]::Value, 'Process') }
        else { [Environment]::SetEnvironmentVariable($key, $old[$key], 'Process') }
    }
}
$built = Join-Path $target 'release\designer-mcp.exe'
$binaryHash = Get-Digest $built
$folder = Join-Path $base $binaryHash
Confirm-LocalPath $folder
$null = [IO.Directory]::CreateDirectory($folder)
$exe = Join-Path $folder 'designer-mcp.exe'
$installed = Write-PinnedFile $exe ([IO.File]::ReadAllBytes($built))
if ($installed -cne $binaryHash) { throw 'BUILD_DRIFT' }
$pin = @('--require-runtime-sha256', $binaryHash)
if ($FormXml) {
    $form = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FormXml)
    Confirm-LocalPath $form
    $formHash = Get-Digest $form
} else {
    $form = Join-Path $folder 'Form.xml'
    $formHash = Write-PinnedFile $form ([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'examples\Form.xml')))
}
$profileBytes = [byte[]](ConvertTo-ProfileBytes ([ordered]@{files=@([ordered]@{path=$form; sha256=$formHash})}))
$key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($profileBytes)).ToLowerInvariant()
$profile = Join-Path $folder "form-$key.json"
$hash = Write-PinnedFile $profile $profileBytes
$options = $pin + @('--form-layout', $profile, '--sha256', $hash)
$check = Test-InstalledMcp $exe $options $false
$platformStatus = 'not-found'
$explicit = [bool]$PlatformBin
if (!$explicit) { $PlatformBin = Join-Path $env:ProgramFiles '1cv8\8.3.27.1859\bin' }
if ($explicit -or (Test-Path -LiteralPath (Join-Path $PlatformBin '1cv8.exe') -PathType Leaf)) {
    $bin = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PlatformBin)
    Confirm-LocalPath $bin
    $clients = [ordered]@{schema='1c-client-platforms/1'; clients=@([ordered]@{
        version='8.3.27.1859'; architecture='x64'; bin=$bin
    })}
    $clientBytes = [byte[]](ConvertTo-ProfileBytes $clients)
    $clientKey = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($clientBytes)).ToLowerInvariant()
    $clientFile = Join-Path $folder "client-$clientKey.json"
    $clientHash = Write-PinnedFile $clientFile $clientBytes
    try {
        $null = Test-InstalledMcp $exe ($pin + @('--client-platforms', $clientFile, '--sha256', $clientHash)) $true
        $platformStatus = 'verified-8.3.27.1859-x64'
    } catch {
        if ($explicit) { throw }
        $platformStatus = 'unverified'
        if ($_.Exception.Message -match ' (CLIENT_[A-Z_]+)$') { $platformStatus = $Matches[1] }
        Write-Warning "1C file verification failed. $($_.Exception.Message)"
    }
}

# Never register a file-only server as a working editor.
if ($RequireEditor) { throw "EDITOR_UNAVAILABLE platform=$platformStatus. No verified editor host. No MCP registration." }
$name = 'designer-rust'
$config = [ordered]@{mcpServers=@{$name=[ordered]@{command=$exe; args=$options}}}
$configPath = Join-Path $folder "mcp-$key.json"
$null = Write-PinnedFile $configPath (ConvertTo-ProfileBytes $config)
$registration = if ($Client -eq 'Codex') { Register-CodexServer $name $exe $options } else { 'json-only' }
[ordered]@{
    mcp='verified'; runtime=$check; profile='managed-form-read-only'
    source=$form; sourceSha256=$formHash; config=$configPath; registration=$registration
    platform=$platformStatus; editor='not-connected'; liveWriteVerified=$false
    offlineEditorTests=[bool]$CheckEditorComponents
    saved=$false; databaseUpdated=$false
} | ConvertTo-Json -Depth 6
