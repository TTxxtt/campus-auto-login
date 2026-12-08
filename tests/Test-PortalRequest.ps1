# Windows PowerShell 5.1+, no network or saved settings required.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'CampusAutoLogin.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }

# Load the request builder without starting the GUI or reading the user's configuration.
$names = @('ConvertFrom-PortalResponse', 'Join-QueryString', 'Get-PortalBase', 'Get-PortalContext',
    'Get-PortalScriptSetting', 'Get-PortalRequestKey', 'Invoke-PortalRequest', 'Get-PortalSessionState',
    'Invoke-DrcomLogin', 'Invoke-DrcomLogout', 'Check-Connection')
$functions = @($ast.EndBlock.Statements | Where-Object {
    $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $names
})
if ($functions.Count -ne $names.Count) { throw 'A request builder function is missing.' }
. ([scriptblock]::Create(($functions.Extent.Text -join "`n")))

$script:PortalUserAgent = 'Test Client'
$script:requests = [System.Collections.Generic.List[uri]]::new()
$script:requiresCaptcha = 0
$script:html = '<script src="a41.js?v=fixture"></script>'
$script:asset = ''
$script:sessionReply = ''
$script:publicOnline = $false
$script:IsChecking = $false
$gateway = 'http://campus.example/'
$status = [pscustomobject]@{ v46ip = '192.0.2.8'; vlanid = 1 }

function Invoke-GetText([string] $Url, [string] $Operation, [string] $Referer) {
    $uri = [uri]$Url
    $script:requests.Add($uri)
    if ($uri.Host -ne 'campus.example') { throw 'Unexpected cross-origin request.' }
    switch ($uri.AbsolutePath) {
        '/' { return $script:html }
        '/a41.js' {
            if ($uri.Port -ne 80 -or $uri.Query -ne '?v=fixture') { throw 'Wrong frontend asset URI.' }
            return $script:asset
        }
        '/eportal/portal/page/loadConfig' {
            return ('dr1({"code":1,"data":{"program_index":"test","page_index":"1","login_method":1,"captcha_enable":' +
                $script:requiresCaptcha + '}});')
        }
        '/eportal/portal/login' { return 'dr2({"result":1});' }
        '/eportal/portal/logout' { return 'dr2({"result":1});' }
        '/eportal/portal/online_list' { return $script:sessionReply }
        default { throw 'Unexpected request route.' }
    }
}

function Set-Mode([string] $Mode, [string] $Seed = 'A', [string] $Apg = '0', [string] $Encryption = '1') {
    $script:asset = "var page_data_encrypt='$Encryption';`nvar encryption_type = '$Mode';`nvar apg_switch='$Apg';"
    if ($Seed) { $script:asset += "`nvar secret_key = '$Seed';" }
}

function Invoke-TestLogin {
    Invoke-DrcomLogin -GatewayUrl $gateway -Status $status -Account 'test-user' -Password 'demo+p&ss%'
}

function Assert-Query([string] $Action, [hashtable] $Expected) {
    $uri = $script:requests[$script:requests.Count - 1]
    if ($uri.AbsolutePath -ne "/eportal/portal/$Action" -or $uri.Port -ne 803) { throw 'Wrong authentication endpoint.' }
    $query = @{}
    foreach ($part in $uri.Query.TrimStart('?').Split('&')) {
        $name, $value = $part -split '=', 2
        if (-not $query.ContainsKey($name)) { $query[$name] = $value }
    }
    foreach ($name in $Expected.Keys) {
        if ($query[$name] -cne $Expected[$name]) { throw "Wrong wire value for $name." }
    }
    if ($query['encrypt'] -ne '1' -or $query['v'] -notmatch '^\d+$') { throw 'Encoding metadata missing.' }
}

function Assert-LoginBlocked([string] $Case) {
    $script:requests.Clear()
    $blocked = $false
    try { $null = Invoke-TestLogin } catch { $blocked = $true }
    if (-not $blocked -or ($script:requests | Where-Object { $_.AbsolutePath -eq '/eportal/portal/login' })) {
        throw "Login should be blocked for $Case."
    }
}

# Fixed vectors from the frontend's encoding, using only synthetic inputs.
Set-Mode '1'
if ((Invoke-TestLogin).result -ne 1) { throw 'Login response was not decoded.' }
Assert-Query 'login' @{ callback = '253373'; user_account = '352432356c34322433'; user_password = '25242c2e6a3167323264' }
if ((Invoke-DrcomLogout -GatewayUrl $gateway -Status $status).result -ne 1) { throw 'Logout response was not decoded.' }
Assert-Query 'logout' @{ callback = '253373'; user_account = '2533222e2c' }

Set-Mode '0' -Seed ''
if ((Invoke-TestLogin).result -ne 1) { throw 'Legacy login response was not decoded.' }
Assert-Query 'login' @{ callback = '4a5c1c'; user_account = '5a4b5d5a035b5d4b5c'; user_password = '4a4b4341055e085d5d0b' }

Set-Mode '1' -Seed ''
Assert-LoginBlocked 'missing published encoding seed'
Set-Mode '2'
Assert-LoginBlocked 'unknown encoding mode'
Set-Mode '1' -Apg '1'
Assert-LoginBlocked 'unsupported portal protection'
Set-Mode '0' -Encryption '0'
Assert-LoginBlocked 'unencrypted request format'

Set-Mode '1'
$script:html = '<script src="https://other.example/a41.js"></script>'
Assert-LoginBlocked 'cross-origin frontend asset'
if ($script:requests | Where-Object { $_.Host -ne 'campus.example' }) { throw 'Cross-origin asset was fetched.' }

$script:html = '<script src="a41.js?v=fixture"></script>'
$script:requiresCaptcha = 1
Assert-LoginBlocked 'required CAPTCHA'
if ($script:requests.Count -ne 1) { throw 'Required CAPTCHA should stop before building a request.' }

function Get-UiSettings {
    @{ GatewayUrl = $gateway; Account = 'test-user'; AccountSuffix = ''; Password = 'demo+p&ss%' }
}
function Save-UiSettings($Settings) {}
function Get-DrcomStatus([string] $GatewayUrl, [int] $TimeoutMilliseconds) { $status }
function Test-PublicInternet { $script:publicOnline }
function Set-UiStatus($Text, $Color) {}
function Add-Log($Message) {}

function Assert-Check([string] $SessionReply, [bool] $PublicOnline, [int] $LoginCount) {
    $script:sessionReply = $SessionReply
    $script:publicOnline = $PublicOnline
    $script:requests.Clear()
    Check-Connection
    $paths = @($script:requests | ForEach-Object {$_.AbsolutePath})
    if (@($paths -eq '/eportal/portal/online_list').Count -ne 1 -or
        @($paths -eq '/eportal/portal/login').Count -ne $LoginCount -or
        @($paths -eq '/a41.js').Count -ne 1) {
        throw "Unexpected requests during one network check: $($paths -join ', ')."
    }
}

$script:requiresCaptcha = 0
Assert-Check 'dr2({"result":1,"total":1});' $false 0
Assert-Check 'dr2({"result":1,"total":0});' $true 1
Assert-Query 'login' @{ callback = '253373'; user_account = '352432356c34322433' }
Assert-Check 'dr2({"result":0,"msg":"status unavailable"});' $false 0

'PASS: request encoding, blocked unsupported modes and CAPTCHA, and one login only when the portal confirms the session is offline.'
