<#
.SYNOPSIS
End-to-end smoke test: start the local stack, sign in the way a browser does, get tokens
from the authorization server with the code flow (PKCE, consent, resource indicator), then
call every tool over HTTP the way a 2026-07-28 client does and check the authorization rules
(docs/adr/0007, 0008). Fails (non-zero exit) on the first wrong answer.

.DESCRIPTION
Windows version of scripts/smoke-test.sh, with the same checks. Works in Windows PowerShell
5.1 and PowerShell 7; needs only Docker.

    Copy-Item .env.example .env    # once
    .\scripts\smoke-test.ps1

Data is kept between runs: each run reserves 1 unit of FST-1006 in CENTRAL (450 in the
demo seed). To start from fresh demo data: docker compose down -v

.PARAMETER McpUrl
Server to test. Default http://127.0.0.1:8080/mcp.

.PARAMETER AuthUrl
Authorization server. Default http://127.0.0.1:9000.

.PARAMETER SkipCompose
Test an already running stack without starting compose.
#>
param(
    [string] $McpUrl = 'http://127.0.0.1:8080/mcp',
    [string] $AuthUrl = 'http://127.0.0.1:9000',
    [switch] $SkipCompose
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.Net.Http

$ProtocolVersion = '2026-07-28'
# What docker-compose.yml configures: the canonical resource and the issuer, as tokens and
# metadata must state them (not the 127.0.0.1 addresses this script happens to use).
$Resource = 'http://localhost:8080/mcp'
$Issuer = 'http://localhost:9000'
$MetadataUrl = 'http://localhost:8080/.well-known/oauth-protected-resource/mcp'
# The client docker-compose.yml pre-registers for this test.
$ClientId = 'smoke-test'
$RedirectUri = 'http://127.0.0.1:1/callback'
$Sku = 'FST-1006'
$Warehouse = 'CENTRAL'
$Run = "$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())-$(Get-Random -Maximum 100000)"
$Key = "smoke-$Run"
$BaseUrl = $McpUrl -replace '/mcp$', ''
$script:RequestId = 0

# A client that never follows redirects; with a cookie container it is one browser.
function New-HttpClient([switch] $WithCookies) {
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    if ($WithCookies) { $handler.CookieContainer = New-Object System.Net.CookieContainer }
    else { $handler.UseCookies = $false }
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(30)
    $client
}
$Http = New-HttpClient

function Fail([string] $Message) {
    [Console]::Error.WriteLine("FAIL: $Message")
    exit 1
}

function Pass([string] $Message) { Write-Output "ok   $Message" }

function Assert-True([string] $Description, [bool] $Condition, $Actual) {
    if (-not $Condition) { Fail "${Description}: got $($Actual | ConvertTo-Json -Depth 10 -Compress)" }
    Pass $Description
}

# Sends one HTTP request; returns @{ Status; Body; Challenges; Headers; Location }.
function Send-Http([string] $Method, [string] $Url, [hashtable] $Headers, [System.Net.Http.HttpContent] $Content,
        [System.Net.Http.HttpClient] $Client = $Http) {
    $request = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($Method)), $Url)
    if ($Content) { $request.Content = $Content }
    foreach ($name in $Headers.Keys) {
        if ($name -eq 'Host') { $request.Headers.Host = $Headers[$name] }
        else { [void] $request.Headers.TryAddWithoutValidation($name, $Headers[$name]) }
    }
    try {
        $response = $Client.SendAsync($request).GetAwaiter().GetResult()
    } catch {
        Fail "request to $Url failed (is the stack running?): $($_.Exception.Message)"
    }
    $challenges = @()
    $values = $null
    if ($response.Headers.TryGetValues('WWW-Authenticate', [ref] $values)) { $challenges = @($values) }
    $headers = @{}
    foreach ($header in $response.Headers) { $headers[$header.Key] = ($header.Value -join ', ') }
    foreach ($header in $response.Content.Headers) { $headers[$header.Key] = ($header.Value -join ', ') }
    $location = ''
    if ($response.Headers.Location) {
        # Relative redirects are resolved against the request, as a browser would.
        $location = (New-Object System.Uri((New-Object System.Uri($Url)), $response.Headers.Location)).AbsoluteUri
    }
    @{
        Status     = [int] $response.StatusCode
        Body       = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        Challenges = $challenges
        Headers    = $headers
        Location   = $location
    }
}

# A form body; a value that is an array becomes one field per element (e.g. scope).
function New-Form([System.Collections.IDictionary] $Fields) {
    $pairs = New-Object 'System.Collections.Generic.List[System.Collections.Generic.KeyValuePair[string,string]]'
    foreach ($name in $Fields.Keys) {
        foreach ($value in @($Fields[$name])) {
            $pairs.Add((New-Object 'System.Collections.Generic.KeyValuePair[string,string]'($name, [string] $value)))
        }
    }
    New-Object System.Net.Http.FormUrlEncodedContent(, $pairs)
}

function Send-Post([hashtable] $Headers, [string] $Body) {
    Send-Http 'POST' $McpUrl $Headers (New-Object System.Net.Http.StringContent($Body, [System.Text.Encoding]::UTF8, 'application/json'))
}

Set-Location (Split-Path -Parent $PSScriptRoot)

# The demo passwords: from the environment, else from .env.
function Get-EnvValue([string] $Name) {
    $fromEnvironment = [Environment]::GetEnvironmentVariable($Name)
    if ($fromEnvironment) { return $fromEnvironment }
    if (-not (Test-Path .env)) { return '' }
    $line = @(Get-Content .env | Where-Object { $_ -like "$Name=*" }) | Select-Object -Last 1
    if ($line) { $line.Substring($Name.Length + 1) } else { '' }
}
$ClerkPassword = Get-EnvValue 'DEMO_CLERK_PASSWORD'
$AuditorPassword = Get-EnvValue 'DEMO_AUDITOR_PASSWORD'
if (-not $ClerkPassword -or -not $AuditorPassword) { Fail 'demo passwords not found: copy .env.example to .env' }

if (-not $SkipCompose) {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'docker is required' }
    if (-not (Test-Path .env)) { Fail '.env not found: run  Copy-Item .env.example .env' }
    Write-Output 'Starting the stack (docker compose up -d --build --wait)...'
    # --wait returns once every service's healthcheck passes, and fails if one never does.
    # Compose writes progress to stderr; Windows PowerShell 5.1 would turn that into errors.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    docker compose up -d --build --wait --wait-timeout 240 2>&1 | ForEach-Object { "$_" }
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($exitCode -ne 0) {
        $ErrorActionPreference = 'Continue'
        docker compose logs --tail 50 auth-server mcp-server 2>&1 | ForEach-Object { "$_" }
        Fail 'stack did not become healthy'
    }
}

foreach ($url in $BaseUrl, $AuthUrl) {
    $response = Send-Http 'GET' "$url/actuator/health" @{} $null
    if ($response.Status -ne 200 -or ($response.Body | ConvertFrom-Json).status -ne 'UP') {
        Fail "health at $url is not UP: $($response.Status) $($response.Body)"
    }
}
Pass 'health is UP on mcp-server and auth-server'

# --- authorization server metadata (RFC 8414) --------------------------------------------------

function Test-AsMetadata([string] $Json) {
    $m = $Json | ConvertFrom-Json
    ($m.issuer -eq $Issuer) -and ($m.authorization_endpoint -eq "$Issuer/oauth2/authorize") -and
    ($m.token_endpoint -eq "$Issuer/oauth2/token") -and ($m.jwks_uri -eq "$Issuer/oauth2/jwks") -and
    ($m.revocation_endpoint -eq "$Issuer/oauth2/revoke") -and ($m.registration_endpoint -eq "$Issuer/oauth2/register") -and
    ((@($m.code_challenge_methods_supported) -join ',') -eq 'S256') -and
    ((@($m.response_types_supported) -join ',') -eq 'code') -and
    ((@($m.token_endpoint_auth_methods_supported) -join ',') -eq 'none') -and
    ($m.authorization_response_iss_parameter_supported -eq $true) -and
    ($m.client_id_metadata_document_supported -eq $true)
}
$response = Send-Http 'GET' "$AuthUrl/.well-known/oauth-authorization-server" @{ Host = 'attacker.example:9000' } $null
if ($response.Status -ne 200 -or -not (Test-AsMetadata $response.Body)) {
    Fail "unexpected authorization server metadata (or it followed the Host header): $($response.Body)"
}
$checked = 'with a spoofed Host header'
if (-not $SkipCompose) {
    # Inside the compose network, by its service name (busybox wget in the mcp-server image).
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $internal = (docker compose exec -T mcp-server wget -qO- http://auth-server:9000/.well-known/oauth-authorization-server 2>$null) -join ''
    $ErrorActionPreference = $previous
    if (-not $internal) { Fail 'could not reach auth-server:9000 from mcp-server' }
    if (-not (Test-AsMetadata $internal)) { Fail "metadata fetched as auth-server:9000 differs: $internal" }
    $checked += ', and as auth-server:9000 inside the compose network'
}
Pass "authorization server metadata names the configured issuer whichever way it is fetched ($checked)"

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

# --- a scripted browser: sign-in, consent, code flow -------------------------------------------

function ConvertTo-Base64Url([byte[]] $Bytes) {
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}
function New-Verifier {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    ConvertTo-Base64Url $bytes
}
function Get-PkceChallenge([string] $Verifier) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    ConvertTo-Base64Url $sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($Verifier))
}
function Get-Field([string] $Name, [string] $Html) {
    $match = [regex]::Match($Html, "name=`"$([regex]::Escape($Name))`" value=`"([^`"]*)`"")
    if ($match.Success) { [System.Net.WebUtility]::HtmlDecode($match.Groups[1].Value) } else { '' }
}
# A query parameter of a URL, decoded.
function Get-Param([string] $Name, [string] $Url) {
    $match = [regex]::Match($Url, "[?&]$([regex]::Escape($Name))=([^&]*)")
    if ($match.Success) { [Uri]::UnescapeDataString($match.Groups[1].Value.Replace('+', ' ')) } else { '' }
}
function Get-Location($Response, [string] $What) {
    if ($Response.Status -ne 302 -and $Response.Status -ne 303) { Fail "${What}: expected a redirect, got $($Response.Status): $($Response.Body)" }
    $Response.Location
}

# Fills in the sign-in form as a person would. Returns where it redirects.
function Submit-SignIn($Browser, [string] $Username, [string] $Password) {
    $page = Send-Http 'GET' "$AuthUrl/login" @{} $null $Browser
    $csrf = Get-Field '_csrf' $page.Body
    if (-not $csrf) { Fail 'no CSRF token on the sign-in page' }
    $form = [ordered]@{ username = $Username; password = $Password; _csrf = $csrf }
    Get-Location (Send-Http 'POST' "$AuthUrl/login" @{} (New-Form $form) $Browser) "sign-in as $Username"
}

# The authorization request; on the consent page, allows everything offered. Returns where
# the user ends up: the redirect back to the client.
function Invoke-Authorize($Browser, [string] $Scope, [string] $Verifier, [string] $ForResource = $Resource) {
    $query = 'response_type=code&client_id={0}&redirect_uri={1}&scope={2}&state=state-{3}&code_challenge={4}&code_challenge_method=S256&resource={5}' -f `
        $ClientId, [Uri]::EscapeDataString($RedirectUri), [Uri]::EscapeDataString($Scope), (Get-Random),
        (Get-PkceChallenge $Verifier), [Uri]::EscapeDataString($ForResource)
    $location = Get-Location (Send-Http 'GET' "$AuthUrl/oauth2/authorize?$query" @{ Accept = 'text/html' } $null $Browser) 'authorization request'
    if ($location -like '*/oauth2/consent*') {
        $page = (Send-Http 'GET' $location @{} $null $Browser).Body
        $scopes = @([regex]::Matches($page, 'type="checkbox" name="scope" value="([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
        $form = [ordered]@{ client_id = $ClientId; state = (Get-Field 'state' $page); _csrf = (Get-Field '_csrf' $page) }
        if ($scopes.Count -gt 0) { $form['scope'] = $scopes }
        $location = Get-Location (Send-Http 'POST' "$AuthUrl/oauth2/authorize" @{} (New-Form $form) $Browser) 'consent'
    }
    $location
}

# The whole code flow; returns the token response.
function Get-Tokens($Browser, [string] $Scope) {
    $verifier = New-Verifier
    $location = Invoke-Authorize $Browser $Scope $verifier
    if (-not $location.StartsWith("$RedirectUri`?")) { Fail "authorization for '$Scope' did not return to the client: $location" }
    if ((Get-Param 'iss' $location) -ne $Issuer) { Fail "the authorization response has no iss=$Issuer (RFC 9207): $location" }
    $code = Get-Param 'code' $location
    if (-not $code) { Fail "no code in $location" }
    $form = [ordered]@{ grant_type = 'authorization_code'; code = $code; redirect_uri = $RedirectUri
                        client_id = $ClientId; code_verifier = $verifier; resource = $Resource }
    $response = Send-Http 'POST' "$AuthUrl/oauth2/token" @{} (New-Form $form)
    $tokens = $response.Body | ConvertFrom-Json
    if ($response.Status -ne 200 -or -not $tokens.access_token -or -not $tokens.refresh_token -or $tokens.token_type -ne 'Bearer') {
        Fail "token request failed: $($response.Status) $($response.Body)"
    }
    $tokens
}

# A refresh request; returns the response with an "error" property ('' on success).
function Invoke-Refresh([string] $RefreshToken) {
    $form = [ordered]@{ grant_type = 'refresh_token'; refresh_token = $RefreshToken; client_id = $ClientId; resource = $Resource }
    $body = (Send-Http 'POST' "$AuthUrl/oauth2/token" @{} (New-Form $form)).Body | ConvertFrom-Json
    if (-not ($body.PSObject.Properties.Name -contains 'error')) { $body | Add-Member -NotePropertyName error -NotePropertyValue '' }
    $body
}

function Invoke-Revoke([string] $Token) {
    (Send-Http 'POST' "$AuthUrl/oauth2/revoke" @{} (New-Form ([ordered]@{ token = $Token; client_id = $ClientId }))).Status
}

# The JWT header (0) or payload (1), base64url with padding restored.
function Get-JwtPart([string] $Token, [int] $Index) {
    $part = $Token.Split('.')[$Index].Replace('-', '+').Replace('_', '/')
    $part += '=' * ((4 - $part.Length % 4) % 4)
    [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part)) | ConvertFrom-Json
}
function Get-Claims([string] $Token) { Get-JwtPart $Token 1 }

$location = Invoke-Authorize (New-HttpClient -WithCookies) 'inventory:read' (New-Verifier)
if (-not $location.EndsWith('/login')) { Fail "a request without a session was not sent to sign in: $location" }
$location = Submit-SignIn (New-HttpClient -WithCookies) 'demo-clerk' "wrong-password-$Run"
if ($location -notlike '*/login?error*') { Fail "a wrong password was not refused: $location" }
Pass 'no session: sent to sign in; a wrong password is refused'

$Clerk = New-HttpClient -WithCookies
$Auditor = New-HttpClient -WithCookies
foreach ($user in @(@($Clerk, 'demo-clerk', $ClerkPassword), @($Auditor, 'demo-auditor', $AuditorPassword))) {
    $location = Submit-SignIn $user[0] $user[1] $user[2]
    if ($location -like '*/login*') { Fail "sign-in as $($user[1]) failed: redirected to $location" }
}
Pass 'demo-clerk and demo-auditor signed in through the form, with its CSRF token'

$Full = Get-Tokens $Auditor 'inventory:read inventory:write audit:read'
$Read = Get-Tokens $Clerk 'inventory:read'
$Write = Get-Tokens $Auditor 'inventory:write'
$script:Token = $Full.access_token
$ReadToken = $Read.access_token
$WriteToken = $Write.access_token
Pass 'code flow with PKCE, consent and the resource indicator issued access and refresh tokens'

$header = Get-JwtPart $script:Token 0
$claims = Get-Claims $script:Token
Assert-True 'access token: typ at+jwt, RS256 with a kid, iss and aud as configured, sub is a user id, 10 minutes' `
    (($header.typ -eq 'at+jwt') -and ($header.alg -eq 'RS256') -and [bool] $header.kid -and
     ($claims.iss -eq $Issuer) -and ($claims.aud -eq $Resource) -and ($claims.client_id -eq $ClientId) -and
     ((@($claims.scope -split ' ' | Sort-Object) -join ' ') -eq 'audit:read inventory:read inventory:write') -and
     ($claims.sub -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') -and
     (($claims.exp - $claims.iat) -eq 600)) @{ header = $header; claims = $claims }
$AuditorSub = $claims.sub
$ClerkSub = (Get-Claims $ReadToken).sub

# A clerk may not grant audit:read: it is dropped, not refused, and never in the token.
$clerkAudit = Get-Tokens $Clerk 'inventory:read audit:read'
Assert-True 'demo-clerk asking for audit:read gets inventory:read only (role rule)' `
    (($clerkAudit.scope -eq 'inventory:read') -and ((Get-Claims $clerkAudit.access_token).scope -eq 'inventory:read')) $clerkAudit

# A token for some other resource is refused at the authorization endpoint (RFC 8707).
$location = Invoke-Authorize $Clerk 'inventory:read' (New-Verifier) 'https://elsewhere.example/mcp'
Assert-True 'a token for another resource is refused: invalid_target, with iss' `
    (((Get-Param 'error' $location) -eq 'invalid_target') -and ((Get-Param 'iss' $location) -eq $Issuer)) $location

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
function Get-WwwAuthenticate($Response) {
    if (@($Response.Challenges).Count -ne 1) { Fail "expected exactly one WWW-Authenticate header, got: $($Response.Challenges -join ' | ')" }
    $Response.Challenges[0]
}

# --- authorization at mcp-server: refusals -----------------------------------------------------

$searchArgs = @{ query = 'wall plug' }
$reserveArgs = @{ sku = $Sku; warehouse = $Warehouse; quantity = 1; idempotency_key = $Key }

$response = Send-Mcp '' 'tools/call' 'search_items' (New-ToolBody 'search_items' $searchArgs)
if ($response.Status -ne 401) { Fail "no token: expected 401, got $($response.Status)" }
$challenge = Get-WwwAuthenticate $response
if ($challenge -ne "Bearer resource_metadata=`"$MetadataUrl`", scope=`"inventory:read`"") { Fail "no token: unexpected challenge: $challenge" }
Pass 'no token: 401 with resource_metadata and scope, no error code'

$response = Send-Mcp 'not-a-valid-token' 'tools/call' 'search_items' (New-ToolBody 'search_items' $searchArgs)
if (($response.Status -ne 401) -or ((Get-WwwAuthenticate $response) -notlike '*error="invalid_token"*')) {
    Fail "invalid token: expected 401 invalid_token, got $($response.Status): $($response.Challenges)"
}
Pass 'invalid token: 401 invalid_token'

$response = Send-Mcp $ReadToken 'tools/call' 'reserve_stock' (New-ToolBody 'reserve_stock' $reserveArgs.Clone())
if ($response.Status -ne 403) { Fail "read token, reserve_stock: expected 403, got $($response.Status)" }
$challenge = Get-WwwAuthenticate $response
if ($challenge -notlike "Bearer error=`"insufficient_scope`", scope=`"inventory:write`", resource_metadata=`"$MetadataUrl`"*") {
    Fail "read token, reserve_stock: unexpected challenge: $challenge"
}
Pass 'inventory:read token cannot reserve: 403 insufficient_scope, scope="inventory:write"'

$response = Send-Mcp $WriteToken 'tools/call' 'list_audit_events' (New-ToolBody 'list_audit_events' @{ limit = 1 })
if (($response.Status -ne 403) -or ((Get-WwwAuthenticate $response) -notlike '*scope="audit:read"*')) {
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

$audit = Invoke-Tool 'list_audit_events' @{ actor = $AuditorSub; limit = 2 }
$ours = @($audit.events | Where-Object { $_.action -eq 'reserve_stock' -and $_.details.idempotency_key -eq $Key })
Assert-True "list_audit_events shows the call and its replay under the token's user and client" `
    (($ours.Count -eq 2) -and ($ours[0].details.replayed -eq $true) -and ($ours[1].details.replayed -eq $false) -and
     (@($ours | Where-Object { $_.actor -eq $AuditorSub -and $_.client_id -eq $ClientId }).Count -eq 2)) $audit

$denied = Invoke-Tool 'list_audit_events' @{ actor = $ClerkSub; limit = 1 }
$event = @($denied.events)[0]
Assert-True 'the refused reservation is in the audit log as DENIED, without the token' `
    (($event.outcome -eq 'DENIED') -and ($event.action -eq 'reserve_stock') -and
     ($event.details.reason -eq 'insufficient_scope') -and
     (-not (($event | ConvertTo-Json -Depth 10 -Compress).Contains($ReadToken)))) $denied

# The protocol headers are not optional: without MCP-Protocol-Version the server must refuse.
$noVersion = Send-Post @{ 'Accept' = 'application/json, text/event-stream'; 'Mcp-Method' = 'tools/list'; 'Authorization' = "Bearer $($script:Token)" } `
    '{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}'
Assert-True 'request without MCP-Protocol-Version is rejected (400)' ($noVersion.Status -eq 400) $noVersion.Status

# --- refresh tokens: rotation, reuse detection, revocation --------------------------------------

$oldRefresh = $Full.refresh_token
$rotated = Invoke-Refresh $oldRefresh
if ($rotated.error -or -not $rotated.access_token -or -not $rotated.refresh_token) { Fail "refresh failed: $($rotated | ConvertTo-Json -Compress)" }
if ($rotated.refresh_token -eq $oldRefresh) { Fail 'the refresh token was not rotated' }
$script:Token = $rotated.access_token
[void] (Invoke-Rpc 'tools/list')
Pass 'refresh rotates the refresh token, and the new access token works at mcp-server'

if ((Invoke-Refresh $oldRefresh).error -ne 'invalid_grant') { Fail 'a spent refresh token was accepted' }
if ((Invoke-Refresh $rotated.refresh_token).error -ne 'invalid_grant') {
    Fail 'reusing a spent refresh token did not end its family: the newer token still works'
}
Pass 'a spent refresh token is refused and ends its whole family'

$revocable = (Get-Tokens $Clerk 'inventory:read').refresh_token
$status = Invoke-Revoke $revocable
if ($status -ne 200 -or (Invoke-Refresh $revocable).error -ne 'invalid_grant') { Fail "revoking a refresh token (HTTP $status) did not stop it" }
$status = Invoke-Revoke "unknown-$Run"
if ($status -ne 200) { Fail "revoking an unknown token: expected 200 (RFC 7009), got $status" }
Pass 'revocation (RFC 7009): a revoked refresh token stops working; an unknown token gets 200'

Write-Output "Smoke test passed against $McpUrl and $AuthUrl"
exit 0
