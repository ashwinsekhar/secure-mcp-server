<#
.SYNOPSIS
End-to-end smoke test: start the local stack, then call every tool over HTTP the way a
2026-07-28 client does, and fail (non-zero exit) on the first wrong answer.

.DESCRIPTION
Windows version of scripts/smoke-test.sh, with the same checks. Works in Windows PowerShell
5.1 and PowerShell 7; needs only Docker.

    Copy-Item .env.example .env    # once
    .\scripts\smoke-test.ps1

Data is kept between runs: each run reserves 1 unit of FST-1006 in CENTRAL (450 in the
demo seed). To start from fresh demo data: docker compose down -v

.PARAMETER McpUrl
Server to test. Default http://127.0.0.1:8080/mcp.

.PARAMETER SkipCompose
Test an already running server without starting compose.
#>
param(
    [string] $McpUrl = 'http://127.0.0.1:8080/mcp',
    [switch] $SkipCompose
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Net.Http

$ProtocolVersion = '2026-07-28'
$Sku = 'FST-1006'
$Warehouse = 'CENTRAL'
$Key = "smoke-$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())-$(Get-Random -Maximum 100000)"
$BaseUrl = $McpUrl -replace '/mcp$', ''
$script:RequestId = 0
$Http = New-Object System.Net.Http.HttpClient
$Http.Timeout = [TimeSpan]::FromSeconds(30)

function Fail([string] $Message) {
    [Console]::Error.WriteLine("FAIL: $Message")
    exit 1
}

function Pass([string] $Message) { Write-Output "ok   $Message" }

function Assert-True([string] $Description, [bool] $Condition, $Actual) {
    if (-not $Condition) { Fail "${Description}: got $($Actual | ConvertTo-Json -Depth 10 -Compress)" }
    Pass $Description
}

# Sends one HTTP POST; returns @{ Status; Body }.
function Send-Post([hashtable] $Headers, [string] $Body) {
    $request = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $McpUrl)
    $request.Content = New-Object System.Net.Http.StringContent($Body, [System.Text.Encoding]::UTF8, 'application/json')
    foreach ($name in $Headers.Keys) { [void] $request.Headers.TryAddWithoutValidation($name, $Headers[$name]) }
    try {
        $response = $Http.SendAsync($request).GetAwaiter().GetResult()
    } catch {
        Fail "request to $McpUrl failed (is the server running?): $($_.Exception.Message)"
    }
    @{ Status = [int] $response.StatusCode; Body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
}

# One JSON-RPC request with the 2026-07-28 headers. Returns the result object; fails on a
# non-200 status or a JSON-RPC error.
function Invoke-Rpc([string] $Method, [string] $ToolName = '', [hashtable] $Params = @{}) {
    $script:RequestId++
    $Params['_meta'] = @{
        'io.modelcontextprotocol/protocolVersion'    = $ProtocolVersion
        'io.modelcontextprotocol/clientCapabilities' = @{}
    }
    $body = @{ jsonrpc = '2.0'; id = $script:RequestId; method = $Method; params = $Params } |
        ConvertTo-Json -Depth 10 -Compress
    $headers = @{
        'Accept'               = 'application/json, text/event-stream'
        'MCP-Protocol-Version' = $ProtocolVersion
        'Mcp-Method'           = $Method
    }
    if ($ToolName) { $headers['Mcp-Name'] = $ToolName }

    $response = Send-Post $headers $body
    if ($response.Status -ne 200) { Fail "$Method ${ToolName}: HTTP $($response.Status): $($response.Body)" }
    $envelope = $response.Body | ConvertFrom-Json
    if (-not ($envelope.PSObject.Properties.Name -contains 'result')) { Fail "$Method ${ToolName}: no result: $($response.Body)" }
    $envelope.result
}

# tools/call that must succeed; returns structuredContent.
function Invoke-Tool([string] $Name, [hashtable] $Arguments) {
    $result = Invoke-Rpc 'tools/call' $Name @{ name = $Name; arguments = $Arguments }
    if (($result.PSObject.Properties.Name -contains 'isError') -and $result.isError) {
        Fail "$Name returned a tool error: $($result | ConvertTo-Json -Depth 10 -Compress)"
    }
    $result.structuredContent
}

Set-Location (Split-Path -Parent $PSScriptRoot)

if (-not $SkipCompose) {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'docker is required' }
    if (-not (Test-Path .env)) { Fail '.env not found: run  Copy-Item .env.example .env' }
    Write-Output 'Starting the stack (docker compose up -d --build --wait)...'
    # --wait returns once every service's healthcheck passes, and fails if one never does.
    # Compose writes progress to stderr; Windows PowerShell 5.1 would turn that into errors.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    docker compose up -d --build --wait --wait-timeout 180 2>&1 | ForEach-Object { "$_" }
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($exitCode -ne 0) {
        $ErrorActionPreference = 'Continue'
        docker compose logs --tail 50 mcp-server 2>&1 | ForEach-Object { "$_" }
        Fail 'stack did not become healthy'
    }
}

try {
    $health = $Http.GetStringAsync("$BaseUrl/actuator/health").GetAwaiter().GetResult() | ConvertFrom-Json
} catch {
    Fail "health endpoint not reachable at $BaseUrl/actuator/health"
}
Assert-True 'health is UP' ($health.status -eq 'UP') $health

$discover = Invoke-Rpc 'server/discover'
Assert-True "server/discover offers $ProtocolVersion and tools" `
    (($discover.supportedVersions -contains $ProtocolVersion) -and
     ($discover.capabilities.PSObject.Properties.Name -contains 'tools')) $discover

$tools = Invoke-Rpc 'tools/list'
$names = @($tools.tools | ForEach-Object { $_.name } | Sort-Object)
$withOutputSchema = @($tools.tools | Where-Object { $_.PSObject.Properties.Name -contains 'outputSchema' })
Assert-True 'tools/list has exactly the four tools, each with an output schema' `
    ((($names -join ',') -eq 'get_stock_level,list_audit_events,reserve_stock,search_items') -and
     ($withOutputSchema.Count -eq 4)) $names

$search = Invoke-Tool 'search_items' @{ query = 'wall plug' }
Assert-True "search_items finds $Sku" (@($search.items | Where-Object { $_.sku -eq $Sku }).Count -eq 1) $search

$before = Invoke-Tool 'get_stock_level' @{ sku = $Sku; warehouse = $Warehouse }
Assert-True "get_stock_level reports $Sku in $Warehouse" `
    ((@($before.levels).Count -eq 1) -and ($before.levels[0].warehouse -eq $Warehouse)) $before
if ($before.levels[0].available -lt 1) {
    Fail "no $Sku left in $Warehouse after many runs; reset with: docker compose down -v"
}

$reserveArgs = @{ sku = $Sku; warehouse = $Warehouse; quantity = 1; idempotency_key = $Key }
$first = Invoke-Tool 'reserve_stock' $reserveArgs.Clone()
Assert-True 'reserve_stock reserves 1 (first call, not a replay)' `
    (($first.status -eq 'RESERVED') -and ($first.quantity -eq 1) -and ($first.replayed -eq $false)) $first

$second = Invoke-Tool 'reserve_stock' $reserveArgs.Clone()
Assert-True 'reserve_stock with the same key is a replay of the first' `
    (($second.status -eq 'RESERVED') -and ($second.replayed -eq $true) -and
     ("$($second.reserved_at)" -eq "$($first.reserved_at)")) $second

$after = Invoke-Tool 'get_stock_level' @{ sku = $Sku; warehouse = $Warehouse }
Assert-True 'stock was reserved once, not twice' `
    ($after.levels[0].reserved -eq ($before.levels[0].reserved + 1)) $after

$audit = Invoke-Tool 'list_audit_events' @{ actor = 'anonymous'; limit = 2 }
$ours = @($audit.events | Where-Object { $_.action -eq 'reserve_stock' -and $_.details.idempotency_key -eq $Key })
Assert-True 'list_audit_events shows the call and its replay, newest first' `
    (($ours.Count -eq 2) -and ($ours[0].details.replayed -eq $true) -and ($ours[1].details.replayed -eq $false)) $audit

# The protocol headers are not optional: without MCP-Protocol-Version the server must refuse.
$noVersion = Send-Post @{ 'Accept' = 'application/json, text/event-stream'; 'Mcp-Method' = 'tools/list' } `
    '{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}'
Assert-True 'request without MCP-Protocol-Version is rejected (400)' ($noVersion.Status -eq 400) $noVersion.Status

Write-Output "Smoke test passed against $McpUrl"
exit 0
