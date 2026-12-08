<#
.SYNOPSIS
End-to-end smoke test: start the local stack, then call every tool over HTTP the way a
2026-07-28 client does, with tokens from the dev issuer, and check the authorization rules
(docs/adr/0007). Fails (non-zero exit) on the first wrong answer.

.DESCRIPTION
Windows version of scripts/smoke-test.sh, with the same checks. Works in Windows PowerShell
5.1 and PowerShell 7; needs only Docker.

    Copy-Item .env.example .env    # once
    .\scripts\smoke-test.ps1

Data is kept between runs: each run reserves 1 unit of FST-1006 in CENTRAL (450 in the
demo seed). To start from fresh demo data: docker compose down -v

.PARAMETER McpUrl
Server to test. Default http://127.0.0.1:8080/mcp.

.PARAMETER IssuerUrl
Dev token issuer. Default http://127.0.0.1:9000.

.PARAMETER SkipCompose
Test an already running stack without starting compose.
#>
param(
    [string] $McpUrl = 'http://127.0.0.1:8080/mcp',
    [string] $IssuerUrl = 'http://127.0.0.1:9000',
    [switch] $SkipCompose
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Net.Http

$ProtocolVersion = '2026-07-28'
# What docker-compose.yml configures: the canonical resource and the issuer, as tokens and
# metadata must state them (not the 127.0.0.1 address this script happens to use).
$Resource = 'http://localhost:8080/mcp'
$Issuer = 'http://dev-issuer:9000'
$MetadataUrl = 'http://localhost:8080/.well-known/oauth-protected-resource/mcp'
$Sku = 'FST-1006'
$Warehouse = 'CENTRAL'
$Run = "$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())-$(Get-Random -Maximum 100000)"
$Key = "smoke-$Run"
$UserId = "smoke-user-$Run"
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

# Sends one HTTP request; returns @{ Status; Body; Challenges; Headers }.
function Send-Http([string] $Method, [string] $Url, [hashtable] $Headers, [System.Net.Http.HttpContent] $Content) {
    $request = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($Method)), $Url)
    if ($Content) { $request.Content = $Content }
    foreach ($name in $Headers.Keys) {
        if ($name -eq 'Host') { $request.Headers.Host = $Headers[$name] }
        else { [void] $request.Headers.TryAddWithoutValidation($name, $Headers[$name]) }
    }
    try {
        $response = $Http.SendAsync($request).GetAwaiter().GetResult()
    } catch {
        Fail "request to $Url failed (is the stack running?): $($_.Exception.Message)"
    }
    $challenges = @()
    $values = $null
    if ($response.Headers.TryGetValues('WWW-Authenticate', [ref] $values)) { $challenges = @($values) }
    $headers = @{}
    foreach ($header in $response.Headers) { $headers[$header.Key] = ($header.Value -join ', ') }
    foreach ($header in $response.Content.Headers) { $headers[$header.Key] = ($header.Value -join ', ') }
    @{
        Status     = [int] $response.StatusCode
        Body       = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        Challenges = $challenges
        Headers    = $headers
    }
}

function Send-Post([hashtable] $Headers, [string] $Body) {
    Send-Http 'POST' $McpUrl $Headers (New-Object System.Net.Http.StringContent($Body, [System.Text.Encoding]::UTF8, 'application/json'))
}

# --- tokens from the dev issuer ---------------------------------------------------------------

function New-Token([string] $Subject, [string] $Scope, [hashtable] $Headers = @{}) {
    $form = New-Object 'System.Collections.Generic.Dictionary[string,string]'
    $form['sub'] = $Subject
    $form['scope'] = $Scope
    $form['client_id'] = 'smoke-test'
    $response = Send-Http 'POST' "$IssuerUrl/token" $Headers (New-Object System.Net.Http.FormUrlEncodedContent($form))
    if ($response.Status -ne 200) { Fail "dev issuer at $IssuerUrl refused a token for ${Subject}: $($response.Body)" }
    ($response.Body | ConvertFrom-Json).access_token
}

# The JWT payload (base64url, padding restored).
function Get-Claims([string] $Token) {
    $payload = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
    $payload += '=' * ((4 - $payload.Length % 4) % 4)
    [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
}

function Get-IssAud([string] $Token) {
    $claims = Get-Claims $Token
    "$($claims.iss) $($claims.aud)"
}

# --- JSON-RPC over HTTP ----------------------------------------------------------------------

function New-RpcBody([string] $Method, [hashtable] $Params = @{}) {
    $script:RequestId++
    $Params['_meta'] = @{
        'io.modelcontextprotocol/protocolVersion'    = $ProtocolVersion
        'io.modelcontextprotocol/clientCapabilities' = @{}
    }
    @{ jsonrpc = '2.0'; id = $script:RequestId; method = $Method; params = $Params } | ConvertTo-Json -Depth 10 -Compress
}

function New-ToolBody([string] $Name, [hashtable] $Arguments) {
    New-RpcBody 'tools/call' @{ name = $Name; arguments = $Arguments }
}

# POSTs to /mcp with the 2026-07-28 headers.
function Send-Mcp([string] $Token, [string] $Method, [string] $ToolName, [string] $Body) {
    $headers = @{
        'Accept'               = 'application/json, text/event-stream'
        'MCP-Protocol-Version' = $ProtocolVersion
        'Mcp-Method'           = $Method
    }
    if ($Token) { $headers['Authorization'] = "Bearer $Token" }
    if ($ToolName) { $headers['Mcp-Name'] = $ToolName }
    Send-Post $headers $Body
}

# One JSON-RPC request with the full token. Returns the result; fails on errors.
function Invoke-Rpc([string] $Method, [string] $ToolName = '', [hashtable] $Params = @{}) {
    $response = Send-Mcp $script:Token $Method $ToolName (New-RpcBody $Method $Params)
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

# The one WWW-Authenticate challenge of a response.
function Get-Challenge($Response) {
    if (@($Response.Challenges).Count -ne 1) { Fail "expected exactly one WWW-Authenticate header, got: $($Response.Challenges -join ' | ')" }
    $Response.Challenges[0]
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
        docker compose logs --tail 50 mcp-server dev-issuer 2>&1 | ForEach-Object { "$_" }
        Fail 'stack did not become healthy'
    }
}

try {
    $health = $Http.GetStringAsync("$BaseUrl/actuator/health").GetAwaiter().GetResult() | ConvertFrom-Json
} catch {
    Fail "health endpoint not reachable at $BaseUrl/actuator/health"
}
Assert-True 'health is UP' ($health.status -eq 'UP') $health

$script:Token = New-Token $UserId 'inventory:write audit:read'
$ReadToken = New-Token "$UserId-reader" 'inventory:read'
$WriteToken = New-Token "$UserId-writer" 'inventory:write'

# iss and aud come from the issuer's configuration, never from how it was reached.
$reference = Get-IssAud $script:Token
if ($reference -ne "$Issuer $Resource") { Fail "token iss/aud are not the configured ones: $reference" }
$checked = "via $IssuerUrl, with a spoofed Host header"
$spoofed = Get-IssAud (New-Token $UserId '' @{ Host = 'attacker.example:9000' })
if ($spoofed -ne $reference) { Fail "a spoofed Host header changed the token: $spoofed" }
if (-not $SkipCompose) {
    # Inside the compose network, by its service name (busybox wget in the mcp-server image).
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $internal = (docker compose exec -T mcp-server wget -qO- --post-data "sub=$UserId&scope=" http://dev-issuer:9000/token 2>$null) -join ''
    $ErrorActionPreference = $previous
    if (-not $internal) { Fail 'could not reach dev-issuer:9000 from mcp-server' }
    $internalIssAud = Get-IssAud ($internal | ConvertFrom-Json).access_token
    if ($internalIssAud -ne $reference) { Fail "token fetched as dev-issuer:9000 differs: $internalIssAud" }
    $checked += ', and via dev-issuer:9000 inside the compose network'
}
Pass "tokens carry the configured iss and aud whichever way they are fetched ($checked)"

# --- protected resource metadata (RFC 9728) --------------------------------------------------

foreach ($path in '/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource') {
    $response = Send-Http 'GET' "$BaseUrl$path" @{ Host = 'attacker.example' } $null
    if ($response.Status -ne 200) { Fail "GET ${path}: HTTP $($response.Status)" }
    if ($response.Headers['Content-Type'] -notlike 'application/json*') { Fail "GET ${path}: not JSON: $($response.Headers['Content-Type'])" }
    if ($response.Headers['Cache-Control'] -notlike '*public*') { Fail "GET ${path}: not cacheable: $($response.Headers['Cache-Control'])" }
    $metadata = $response.Body | ConvertFrom-Json
    $ok = ($metadata.resource -eq $Resource) -and ((@($metadata.authorization_servers) -join ',') -eq $Issuer) -and
          ((@($metadata.scopes_supported) -join ',') -eq 'inventory:read') -and
          ((@($metadata.bearer_methods_supported) -join ',') -eq 'header') -and
          (@($metadata.PSObject.Properties).Count -eq 5)
    if (-not $ok) { Fail "GET ${path}: unexpected metadata (or it followed the Host header): $($response.Body)" }
}
Pass 'protected resource metadata at both paths, public, cacheable, independent of the Host header'

# --- authorization: refusals ---------------------------------------------------------------

$searchArgs = @{ query = 'wall plug' }
$reserveArgs = @{ sku = $Sku; warehouse = $Warehouse; quantity = 1; idempotency_key = $Key }

$response = Send-Mcp '' 'tools/call' 'search_items' (New-ToolBody 'search_items' $searchArgs)
if ($response.Status -ne 401) { Fail "no token: expected 401, got $($response.Status)" }
$challenge = Get-Challenge $response
if ($challenge -ne "Bearer resource_metadata=`"$MetadataUrl`", scope=`"inventory:read`"") { Fail "no token: unexpected challenge: $challenge" }
Pass 'no token: 401 with resource_metadata and scope, no error code'

$response = Send-Mcp 'not-a-valid-token' 'tools/call' 'search_items' (New-ToolBody 'search_items' $searchArgs)
if (($response.Status -ne 401) -or ((Get-Challenge $response) -notlike '*error="invalid_token"*')) {
    Fail "invalid token: expected 401 invalid_token, got $($response.Status): $($response.Challenges)"
}
Pass 'invalid token: 401 invalid_token'

$response = Send-Mcp $ReadToken 'tools/call' 'reserve_stock' (New-ToolBody 'reserve_stock' $reserveArgs.Clone())
if ($response.Status -ne 403) { Fail "read token, reserve_stock: expected 403, got $($response.Status)" }
$challenge = Get-Challenge $response
if ($challenge -notlike "Bearer error=`"insufficient_scope`", scope=`"inventory:write`", resource_metadata=`"$MetadataUrl`"*") {
    Fail "read token, reserve_stock: unexpected challenge: $challenge"
}
Pass 'inventory:read token cannot reserve: 403 insufficient_scope, scope="inventory:write"'

$response = Send-Mcp $WriteToken 'tools/call' 'list_audit_events' (New-ToolBody 'list_audit_events' @{ limit = 1 })
if (($response.Status -ne 403) -or ((Get-Challenge $response) -notlike '*scope="audit:read"*')) {
    Fail "write token, list_audit_events: expected 403 for audit:read, got $($response.Status): $($response.Challenges)"
}
Pass 'inventory:write token cannot read the audit log: 403, scope="audit:read"'

# The header says a read tool, the body asks for a write: the body decides, the mismatch is refused.
$response = Send-Mcp $ReadToken 'tools/call' 'search_items' (New-ToolBody 'reserve_stock' $reserveArgs.Clone())
if ($response.Status -ne 400) { Fail "Mcp-Name/body mismatch: expected 400, got $($response.Status)" }
Pass 'Mcp-Name: search_items with a reserve_stock body is rejected (400)'

# --- the tools, with a token that has every scope --------------------------------------------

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

$search = Invoke-Tool 'search_items' $searchArgs
Assert-True "search_items finds $Sku" (@($search.items | Where-Object { $_.sku -eq $Sku }).Count -eq 1) $search

$before = Invoke-Tool 'get_stock_level' @{ sku = $Sku; warehouse = $Warehouse }
Assert-True "get_stock_level reports $Sku in $Warehouse" `
    ((@($before.levels).Count -eq 1) -and ($before.levels[0].warehouse -eq $Warehouse)) $before
if ($before.levels[0].available -lt 1) {
    Fail "no $Sku left in $Warehouse after many runs; reset with: docker compose down -v"
}

$first = Invoke-Tool 'reserve_stock' $reserveArgs.Clone()
Assert-True 'reserve_stock reserves 1 (first call, not a replay)' `
    (($first.status -eq 'RESERVED') -and ($first.quantity -eq 1) -and ($first.replayed -eq $false)) $first

$second = Invoke-Tool 'reserve_stock' $reserveArgs.Clone()
Assert-True 'reserve_stock with the same key is a replay of the first' `
    (($second.status -eq 'RESERVED') -and ($second.replayed -eq $true) -and
     ("$($second.reserved_at)" -eq "$($first.reserved_at)")) $second

$after = Invoke-Tool 'get_stock_level' @{ sku = $Sku; warehouse = $Warehouse }
Assert-True 'stock was reserved once, not twice (the refused calls reserved nothing)' `
    ($after.levels[0].reserved -eq ($before.levels[0].reserved + 1)) $after

$audit = Invoke-Tool 'list_audit_events' @{ actor = $UserId; limit = 2 }
$ours = @($audit.events | Where-Object { $_.action -eq 'reserve_stock' -and $_.details.idempotency_key -eq $Key })
Assert-True "list_audit_events shows the call and its replay under the token's user and client" `
    (($ours.Count -eq 2) -and ($ours[0].details.replayed -eq $true) -and ($ours[1].details.replayed -eq $false) -and
     (@($ours | Where-Object { $_.actor -eq $UserId -and $_.client_id -eq 'smoke-test' }).Count -eq 2)) $audit

$denied = Invoke-Tool 'list_audit_events' @{ actor = "$UserId-reader"; limit = 1 }
$event = @($denied.events)[0]
Assert-True 'the refused reservation is in the audit log as DENIED, without the token' `
    (($event.outcome -eq 'DENIED') -and ($event.action -eq 'reserve_stock') -and
     ($event.details.reason -eq 'insufficient_scope') -and
     (-not (($event | ConvertTo-Json -Depth 10 -Compress).Contains($ReadToken)))) $denied

# The protocol headers are not optional: without MCP-Protocol-Version the server must refuse.
$noVersion = Send-Post @{ 'Accept' = 'application/json, text/event-stream'; 'Mcp-Method' = 'tools/list'; 'Authorization' = "Bearer $($script:Token)" } `
    '{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}'
Assert-True 'request without MCP-Protocol-Version is rejected (400)' ($noVersion.Status -eq 400) $noVersion.Status

Write-Output "Smoke test passed against $McpUrl"
exit 0
