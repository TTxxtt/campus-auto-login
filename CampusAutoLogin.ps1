# CampusAutoLogin.ps1
# A small, manual-start Windows desktop guard for Dr.COM campus networks.
# Credentials are encrypted by Windows DPAPI and are never written in plaintext.

param(
    [switch] $AutoStart
)

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Security

$ErrorActionPreference = 'Stop'
$script:AppName = '校园网自动登录'
$script:PortalUserAgent = 'CampusAutoLogin/2.0 (Windows)'
$script:ConfigDirectory = Join-Path $env:APPDATA 'CampusAutoLogin'
$script:ConfigPath = Join-Path $script:ConfigDirectory 'settings.json'
$script:StartupDirectory = [Environment]::GetFolderPath('Startup')
$script:Timer = New-Object System.Windows.Forms.Timer
$script:IsChecking = $false
$script:IsRunning = $false

function Get-DefaultSettings {
    return [ordered]@{
        GatewayUrl       = 'http://172.16.253.3'
        Account          = ''
        AccountSuffix    = ''
        IntervalMinutes  = 5
        EncryptedPassword = ''
        AutoStart        = $true
    }
}

function Read-Settings {
    $settings = Get-DefaultSettings
    if (Test-Path -LiteralPath $script:ConfigPath) {
        try {
            $saved = Get-Content -LiteralPath $script:ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
            # Snapshot Keys first: updating an OrderedDictionary while enumerating
            # its live Keys collection stops PowerShell from loading later fields.
            foreach ($property in @($settings.Keys)) {
                if ($null -ne $saved.$property) {
                    $settings[$property] = $saved.$property
                }
            }
        }
        catch {
            # A corrupt settings file must not prevent the user from opening the app.
        }
    }
    return $settings
}

function Protect-Password([string] $PlainText) {
    if ([string]::IsNullOrWhiteSpace($PlainText)) { return '' }
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    try {
        $protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect(
            $plainBytes,
            $null,
            [System.Security.Cryptography.DataProtectionScope]::CurrentUser
        )
        return 'dpapi:' + [Convert]::ToBase64String($protectedBytes)
    }
    catch {
        return Protect-PasswordFallback $plainBytes
    }
}

function Unprotect-Password([string] $EncryptedText) {
    if ([string]::IsNullOrWhiteSpace($EncryptedText)) { return '' }
    if ($EncryptedText.StartsWith('dpapi:')) {
        try {
            $protectedBytes = [Convert]::FromBase64String($EncryptedText.Substring(6))
            $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
                $protectedBytes,
                $null,
                [System.Security.Cryptography.DataProtectionScope]::CurrentUser
            )
            return [System.Text.Encoding]::UTF8.GetString($plainBytes)
        }
        catch {
            return ''
        }
    }
    if ($EncryptedText.StartsWith('aes:')) {
        try { return Unprotect-PasswordFallback $EncryptedText }
        catch { return '' }
    }
    return ''
}

function Get-PasswordFallbackKey {
    # A deterministic local key: copied settings cannot be decrypted under a
    # different Windows account/computer, while preserving a module-free fallback.
    $material = "$env:USERDOMAIN|$env:USERNAME|$env:COMPUTERNAME|CampusAutoLogin-v1"
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try { return $hasher.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($material)) }
    finally { $hasher.Dispose() }
}

function Protect-PasswordFallback([byte[]] $PlainBytes) {
    $aes = New-Object System.Security.Cryptography.AesManaged
    try {
        $aes.Key = Get-PasswordFallbackKey
        $aes.GenerateIV()
        $encryptor = $aes.CreateEncryptor()
        try {
            $cipherBytes = $encryptor.TransformFinalBlock($PlainBytes, 0, $PlainBytes.Length)
            return 'aes:' + [Convert]::ToBase64String($aes.IV) + ':' + [Convert]::ToBase64String($cipherBytes)
        }
        finally { $encryptor.Dispose() }
    }
    finally { $aes.Dispose() }
}

function Unprotect-PasswordFallback([string] $EncryptedText) {
    $parts = $EncryptedText.Split(':')
    if ($parts.Length -ne 3) { throw '保存的密码格式无效。' }
    $aes = New-Object System.Security.Cryptography.AesManaged
    try {
        $aes.Key = Get-PasswordFallbackKey
        $aes.IV = [Convert]::FromBase64String($parts[1])
        $cipherBytes = [Convert]::FromBase64String($parts[2])
        $decryptor = $aes.CreateDecryptor()
        try {
            $plainBytes = $decryptor.TransformFinalBlock($cipherBytes, 0, $cipherBytes.Length)
            return [System.Text.Encoding]::UTF8.GetString($plainBytes)
        }
        finally { $decryptor.Dispose() }
    }
    finally { $aes.Dispose() }
}

function Save-Settings {
    param([System.Collections.IDictionary] $Settings)

    if (-not (Test-Path -LiteralPath $script:ConfigDirectory)) {
        New-Item -ItemType Directory -Path $script:ConfigDirectory -Force | Out-Null
    }
    $Settings | ConvertTo-Json | Set-Content -LiteralPath $script:ConfigPath -Encoding UTF8
}

function Set-AutoStart {
    param([bool] $Enabled)

    $legacy = Join-Path $script:StartupDirectory 'CampusAutoLogin.cmd'
    $path = Join-Path $script:StartupDirectory 'CampusAutoLogin.lnk'
    if ($Enabled) {
        # Launch through a GUI host: a hidden PowerShell cannot hide its parent cmd.exe.
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($path)
        $launcher = Join-Path $PSScriptRoot 'CampusAutoLogin.vbs'
        $target = Join-Path $env:SystemRoot 'System32\wscript.exe'
        $arguments = '"{0}" -AutoStart' -f $launcher
        if (-not (Test-Path -LiteralPath $launcher)) {
            # Keep upgrades that copied only the .ps1 working.
            $target = Join-Path $PSHOME 'powershell.exe'
            $arguments = '-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -AutoStart' -f $PSCommandPath
        }
        if ($link.TargetPath -ne $target -or $link.Arguments -ne $arguments) {
            $link.TargetPath = $target
            $link.Arguments = $arguments
            $link.WorkingDirectory = $PSScriptRoot
            $link.Save()
        }
    }
    elseif (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force
    }
    if (Test-Path -LiteralPath $legacy) {
        Remove-Item -LiteralPath $legacy -Force
    }
}

function Invoke-GetText {
    param(
        [Parameter(Mandatory = $true)][string] $Url,
        [Parameter(Mandatory = $true)][string] $Operation,
        [string] $Referer,
        [int] $TimeoutMilliseconds = 8000
    )

    $request = [System.Net.HttpWebRequest]::Create($Url)
    $request.Timeout = $TimeoutMilliseconds
    $request.ReadWriteTimeout = $TimeoutMilliseconds
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
    $request.UserAgent = $script:PortalUserAgent
    if ($Referer) { $request.Referer = $Referer }
    try {
        $response = $request.GetResponse()
    }
    catch {
        # The URL can contain encoded credentials. Report the status without including it.
        $failure = $_.Exception
        while ($failure -and $failure -isnot [System.Net.WebException]) {
            $failure = $failure.InnerException
        }
        if ($failure.Response) {
            $errorResponse = $failure.Response
            try { throw ('{0}失败（HTTP {1}）。' -f $Operation, [int]$errorResponse.StatusCode) }
            finally { $errorResponse.Dispose() }
        }
        if ($failure.Status -eq [System.Net.WebExceptionStatus]::Timeout) {
            throw "$Operation 超时。"
        }
        throw "$Operation 失败，请确认已连接校园网。"
    }
    try {
        if ([int]$response.StatusCode -ne 200) {
            throw ('{0}失败（HTTP {1}）。' -f $Operation, [int]$response.StatusCode)
        }
        $reader = New-Object System.IO.StreamReader($response.GetResponseStream(), [System.Text.Encoding]::UTF8)
        try { return $reader.ReadToEnd() }
        finally { $reader.Dispose() }
    }
    finally { $response.Dispose() }
}

function Test-PublicInternet {
    # This URL intentionally returns HTTP 204 only when an external network is usable.
    # A captive portal generally redirects it or returns a login page instead.
    $request = [System.Net.WebRequest]::Create('http://connectivitycheck.platform.hicloud.com/generate_204')
    $request.Timeout = 8000
    $request.ReadWriteTimeout = 8000
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    try {
        $response = $request.GetResponse()
        try {
            return ([int]$response.StatusCode -eq 204)
        }
        finally { $response.Dispose() }
    }
    catch {
        return $false
    }
}

function ConvertFrom-PortalResponse([string] $Text) {
    $payload = $Text.Trim()
    $match = [regex]::Match($payload, '^[\w$.]+\s*\((?<json>.*)\)\s*;?$', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if ($match.Success) { $payload = $match.Groups['json'].Value }

    try {
        $result = $payload | ConvertFrom-Json -ErrorAction Stop
        if ($result -is [pscustomobject]) { return $result }
    }
    catch {
        # A captive portal or proxy can return HTML. Do not log the response body.
    }
    throw '认证服务器返回了无法识别的数据。'
}

function Join-QueryString([System.Collections.IDictionary] $Parameters) {
    return (($Parameters.GetEnumerator() | ForEach-Object {
        '{0}={1}' -f [uri]::EscapeDataString([string]$_.Key), [uri]::EscapeDataString([string]$_.Value)
    }) -join '&')
}

function Get-DrcomStatus([string] $GatewayUrl, [int] $TimeoutMilliseconds = 8000) {
    $base = $GatewayUrl.TrimEnd('/')
    $text = Invoke-GetText -Url "$base/drcom/chkstatus?callback=campusStatus" -Operation '读取校园网状态' -TimeoutMilliseconds $TimeoutMilliseconds
    return ConvertFrom-PortalResponse $text
}

function Get-PortalBase([string] $GatewayUrl) {
    $gateway = [uri]$GatewayUrl
    $portal = [System.UriBuilder]::new($gateway.Scheme, $gateway.Host, $gateway.Port, '/eportal/portal/')
    if ($gateway.IsDefaultPort) {
        # The AHU portal frontend uses 803 for HTTP and 804 for HTTPS.
        $portal.Port = if ($gateway.Scheme -eq 'https') { 804 } else { 803 }
    }
    return $portal.Uri.AbsoluteUri
}

function Get-PortalContext([string] $GatewayUrl, [psobject] $Status) {
    $ip = ''
    $ipv6 = ''
    foreach ($candidate in @($Status.v46ip, $Status.ss5, $Status.v4ip, $Status.myv6ip)) {
        $address = $null
        if (-not [ipaddress]::TryParse([string]$candidate, [ref]$address)) { continue }
        if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            if (-not $ip -and -not $address.Equals([ipaddress]::Any)) { $ip = [string]$candidate }
        }
        elseif (-not $ipv6 -and -not $address.Equals([ipaddress]::IPv6Any)) {
            $ipv6 = [string]$candidate
        }
    }
    if (-not $ip -and -not $ipv6) { throw '未取得校园网分配的 IP 地址。' }

    $mac = ([string]$Status.ss4) -replace '[:-]', ''
    if (-not $mac) { $mac = '000000000000' }
    $vlan = if ($null -ne $Status.vlanid) { $Status.vlanid } elseif ($null -ne $Status.vid) { $Status.vid } else { 1 }
    $portalBase = Get-PortalBase $GatewayUrl
    $referer = ([uri]$GatewayUrl).GetLeftPart([System.UriPartial]::Authority) + '/'
    $configQuery = [ordered]@{
        callback       = 'dr1'
        program_index  = ''
        page_index     = ''
        wlan_vlan_id   = $vlan
        wlan_user_ip   = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ip))
        wlan_user_ipv6 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ipv6))
        wlan_user_ssid = ''
        wlan_user_areaid = ''
        wlan_ac_ip     = ''
        wlan_ap_mac    = '000000000000'
        gw_id          = '000000000000'
        jsVersion      = '4.X'
        v              = Get-Random -Minimum 500 -Maximum 10500
        lang           = 'zh'
    }
    $configUrl = $portalBase + 'page/loadConfig?' + (Join-QueryString $configQuery)
    $configResponse = ConvertFrom-PortalResponse (Invoke-GetText -Url $configUrl -Operation '读取学校认证配置' -Referer $referer)
    $config = $configResponse.data
    if ([string]$configResponse.code -ne '1' -or -not $config.program_index -or -not $config.page_index) {
        throw '学校认证服务器没有返回有效的登录配置。'
    }
    if ([string]$config.login_method -ne '1') {
        throw '学校认证方式已变更，请通过学校门户登录。'
    }

    return [pscustomobject]@{
        BaseUrl    = $portalBase
        Referer    = $referer
        IP         = $ip
        IPv6       = $ipv6
        Mac        = $mac
        Vlan       = $vlan
        Config     = $config
        RequestKey = $null
    }
}

function Get-PortalScriptSetting([string] $ScriptText, [string] $Name) {
    # Read literal settings from the served frontend; never execute downloaded script.
    $pattern = '(?m)^[ \t]*(?:var[ \t]+)?' + [regex]::Escape($Name) +
        '[ \t]*=[ \t]*(?<quote>["''])(?<value>[^"''\\\r\n]*)\k<quote>[ \t]*;'
    $match = [regex]::Match($ScriptText, $pattern)
    if ($match.Success) { return $match.Groups['value'].Value }
}

function Get-PortalRequestKey([uri] $Page, [string] $TerminalIP) {
    $pageOrigin = $page.GetLeftPart([System.UriPartial]::Authority)
    $html = Invoke-GetText -Url $page.AbsoluteUri -Operation '读取学校登录页'
    $asset = $null
    foreach ($scriptTag in [regex]::Matches($html, '(?is)<script\b[^>]*?\s+src\s*=\s*(?<quote>["''])(?<src>[^"'']+)\k<quote>')) {
        $src = [System.Net.WebUtility]::HtmlDecode($scriptTag.Groups['src'].Value)
        $candidate = $null
        if ([uri]::TryCreate($page, $src, [ref]$candidate) -and
            $candidate.GetLeftPart([System.UriPartial]::Authority) -ceq $pageOrigin -and
            $candidate.AbsolutePath -match '^/a\d+\.js$') {
            $asset = $candidate
            break
        }
    }
    if (-not $asset) { throw '学校登录页未提供可识别的认证脚本，请在浏览器中登录。' }

    $scriptText = Invoke-GetText -Url $asset.AbsoluteUri -Operation '读取学校认证参数' -Referer $page.AbsoluteUri
    $enabled = Get-PortalScriptSetting $scriptText 'page_data_encrypt'
    $mode = Get-PortalScriptSetting $scriptText 'encryption_type'
    $apg = Get-PortalScriptSetting $scriptText 'apg_switch'
    if ($enabled -ne '1' -or $mode -notin @('0', '1') -or ($apg -and $apg -ne '0')) {
        throw '学校门户使用了此程序不支持的认证参数格式，请在浏览器中登录。'
    }

    # The frontend declares whether to use the terminal IP or its public encoding seed.
    $seed = $TerminalIP
    if ($mode -eq '1') {
        $seed = Get-PortalScriptSetting $scriptText 'secret_key'
        if ($seed -cnotmatch '^[\x21-\x7e]+$') {
            throw '学校登录页未提供可用的认证参数，请在浏览器中登录。'
        }
    }
    $key = 0
    foreach ($character in $seed.ToCharArray()) { $key = $key -bxor [int]$character }
    return $key
}

function Invoke-PortalRequest {
    param(
        [psobject] $Portal,
        [string] $Action,
        [string] $Operation,
        [System.Collections.IDictionary] $Parameters
    )

    $query = [ordered]@{ callback = 'dr2' }
    foreach ($name in $Parameters.Keys) { $query[$name] = $Parameters[$name] }
    $query.program_index = $Portal.Config.program_index
    $query.page_index = $Portal.Config.page_index
    $query.jsVersion = '4.5.2'

    # Reuse the verified format for status, login, and logout within this check.
    if ($null -eq $Portal.RequestKey) {
        $Portal.RequestKey = Get-PortalRequestKey -Page $Portal.Referer -TerminalIP $Portal.IP
    }
    $key = $Portal.RequestKey
    if ($key -isnot [int] -or $key -lt 0 -or $key -gt 255) {
        throw '没有可用的学校门户编码设置，请在浏览器中登录。'
    }
    foreach ($name in @($query.Keys)) {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$query[$name])
        for ($index = 0; $index -lt $bytes.Length; $index++) {
            $bytes[$index] = $bytes[$index] -bxor $key
        }
        $query[$name] = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
    }
    $query.encrypt = 1
    $query.v = Get-Random -Minimum 500 -Maximum 10500
    # The browser appends the UI language outside the encoded request fields.
    $url = $Portal.BaseUrl + $Action + '?' + (Join-QueryString $query) + '&lang=zh'
    $text = Invoke-GetText -Url $url -Operation $Operation -Referer $Portal.Referer
    return ConvertFrom-PortalResponse $text
}

function Get-PortalSessionState([psobject] $Portal) {
    $result = Invoke-PortalRequest -Portal $Portal -Action 'online_list' -Operation '查询校园网认证状态' -Parameters ([ordered]@{
        wlan_user_ip   = $Portal.IP
        wlan_user_ipv6 = $Portal.IPv6
        wlan_user_mac  = $Portal.Mac
    })

    $total = 0
    if ([string]$result.result -in @('1', 'ok') -and [int]::TryParse([string]$result.total, [ref]$total) -and $total -ge 0) {
        if ($total -gt 0) { return 'Online' }
        return 'Offline'
    }

    # AHU returns this message instead of a count after a successful logout.
    $message = ([string]$result.msg).Trim()
    if ([string]$result.result -eq '0' -and $message -match '^获取用户在线信息数据为空[！!。.]?$') {
        return 'Offline'
    }
    if ($message) { throw "学校门户未能确认认证状态。$message" }
    throw '学校门户未返回可识别的认证状态。'
}

function Invoke-DrcomLogin {
    param(
        [string] $GatewayUrl,
        [string] $Account,
        [string] $Password,
        [psobject] $Status,
        [psobject] $Portal
    )

    if (-not $Portal) { $Portal = Get-PortalContext $GatewayUrl $Status }
    $config = $Portal.Config
    if ('1' -in @([string]$config.captcha_enable, [string]$config.enable_slide_verify, [string]$config.enable_login_verify)) {
        throw '学校门户要求验证，请在浏览器中完成登录。'
    }
    $useBase64 = [string]$config.no_filter_accandpwd -eq '1'
    if ($useBase64) {
        $Account = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Account))
        $Password = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Password))
    }
    $parameters = [ordered]@{
        login_method    = $config.login_method
        is_base64encode = [int]$useBase64
        user_account    = $Account
        user_password   = $Password
        wlan_user_ip    = $portal.IP
        wlan_user_ipv6  = $portal.IPv6
        wlan_user_mac   = $portal.Mac
        wlan_vlan_id    = $portal.Vlan
        wlan_ac_ip      = ''
        wlan_ac_name    = ''
        authex_enable   = ''
        uuid            = ''
        terminal_type   = 1
        lang            = 'zh-cn'
        user_agent      = $script:PortalUserAgent
        enable_r3       = $config.enable_r3
        mac_type        = 0
        rcn             = $config.rcn
        operate         = 'portal_login'
        business_type   = 0
    }
    return Invoke-PortalRequest -Portal $portal -Action 'login' -Operation '提交校园网登录' -Parameters $parameters
}

function Invoke-DrcomLogout {
    param(
        [string] $GatewayUrl,
        [psobject] $Status
    )

    $portal = Get-PortalContext $GatewayUrl $Status
    $parameters = [ordered]@{
        login_method    = $portal.Config.login_method
        user_account    = 'drcom'
        user_password   = '123'
        ac_logout       = $portal.Config.ac_logout
        register_mode   = $portal.Config.register_mode
        wlan_user_ip    = $portal.IP
        wlan_user_ipv6  = $portal.IPv6
        wlan_vlan_id    = $portal.Vlan
        wlan_user_mac   = $portal.Mac
        wlan_ac_ip      = ''
        wlan_ac_name    = ''
    }
    return Invoke-PortalRequest -Portal $portal -Action 'logout' -Operation '提交校园网注销' -Parameters $parameters
}

function Add-Log([string] $Message) {
    $timestamp = Get-Date -Format 'HH:mm:ss'
    $logBox.AppendText("[$timestamp] $Message`r`n")
    $logBox.SelectionStart = $logBox.TextLength
    $logBox.ScrollToCaret()
}

function Set-UiStatus([string] $Text, [System.Drawing.Color] $Color) {
    $statusValue.Text = $Text
    $statusValue.ForeColor = $Color
}

function Get-UiSettings {
    $minutes = 0
    if (-not [int]::TryParse($intervalBox.Text, [ref]$minutes) -or $minutes -lt 1 -or $minutes -gt 1440) {
        throw '检查间隔请输入 1 到 1440 之间的整数分钟。'
    }
    $gateway = $gatewayBox.Text.Trim().TrimEnd('/')
    if (-not [uri]::IsWellFormedUriString($gateway, [System.UriKind]::Absolute) -or ([uri]$gateway).Scheme -notin @('http', 'https')) {
        throw '认证地址不是有效的完整网址。'
    }
    $account = $accountBox.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($account)) { throw '请输入校园网账号。' }
    $suffix = $suffixBox.Text.Trim()
    $password = $passwordBox.Text
    if ([string]::IsNullOrWhiteSpace($password)) {
        $password = Unprotect-Password $script:SavedSettings.EncryptedPassword
    }
    if ([string]::IsNullOrWhiteSpace($password)) { throw '请输入校园网密码。' }
    return [ordered]@{
        GatewayUrl       = $gateway
        Account          = $account
        AccountSuffix    = $suffix
        IntervalMinutes  = $minutes
        EncryptedPassword = Protect-Password $password
        AutoStart        = [bool]$autoStartCheck.Checked
        Password         = $password
    }
}

function Save-UiSettings([System.Collections.IDictionary] $Settings) {
    $saved = [ordered]@{
        GatewayUrl       = $Settings.GatewayUrl
        Account          = $Settings.Account
        AccountSuffix    = $Settings.AccountSuffix
        IntervalMinutes  = $Settings.IntervalMinutes
        EncryptedPassword = $Settings.EncryptedPassword
        AutoStart        = $Settings.AutoStart
    }
    Save-Settings $saved
    Set-AutoStart ([bool]$saved.AutoStart)
    $script:SavedSettings = $saved
    $script:HasUsablePassword = $true
    $passwordBox.Text = ''
}

function Check-Connection {
    if ($script:IsChecking) { return }
    $script:IsChecking = $true
    try {
        try {
            $settings = Get-UiSettings
            Save-UiSettings $settings
        }
        catch {
            Set-UiStatus '配置有误' ([System.Drawing.Color]::Firebrick)
            Add-Log $_.Exception.Message
            return
        }
        Set-UiStatus '正在检查…' ([System.Drawing.Color]::FromArgb(35, 95, 180))

        $publicOnline = Test-PublicInternet
        try {
            $status = Get-DrcomStatus -GatewayUrl $settings.GatewayUrl -TimeoutMilliseconds 2500
        }
        catch {
            if ($publicOnline) {
                Set-UiStatus '公网在线，校园网未确认' ([System.Drawing.Color]::DimGray)
                Add-Log "公网可访问。校园网网关未确认，本轮跳过校园网登录。$($_.Exception.Message)"
            }
            else {
                Set-UiStatus '无法连接校园网网关' ([System.Drawing.Color]::Firebrick)
                Add-Log "公网探测失败。$($_.Exception.Message)"
            }
            return
        }

        try {
            $portal = Get-PortalContext $settings.GatewayUrl $status
            $sessionState = Get-PortalSessionState $portal
        }
        catch {
            Set-UiStatus '校园网认证状态未确认' ([System.Drawing.Color]::DarkOrange)
            Add-Log "本轮未确认校园网认证状态，跳过登录。$($_.Exception.Message)"
            return
        }

        if ($sessionState -eq 'Online') {
            if ($publicOnline) {
                Set-UiStatus '校园网已认证' ([System.Drawing.Color]::FromArgb(18, 125, 68))
                Add-Log '学校门户确认当前会话在线，公网探测通过。'
            }
            else {
                Set-UiStatus '校园网已认证，公网探测失败' ([System.Drawing.Color]::DarkOrange)
                Add-Log '学校门户确认当前会话在线，公网探测失败。'
            }
            return
        }

        Set-UiStatus '校园网未认证，正在登录…' ([System.Drawing.Color]::DarkOrange)
        Add-Log '学校门户确认当前会话未认证，尝试自动登录。'
        $fullAccount = $settings.Account + $settings.AccountSuffix
        $result = Invoke-DrcomLogin -GatewayUrl $settings.GatewayUrl -Account $fullAccount -Password $settings.Password -Status $status -Portal $portal
        if ([string]$result.result -eq '1' -or [string]$result.result -eq 'ok') {
            Set-UiStatus '校园网已重新登录' ([System.Drawing.Color]::FromArgb(18, 125, 68))
            Add-Log '学校门户返回登录成功。'
        }
        else {
            $detail = if ($result.msg) { [string]$result.msg }
            elseif ($result.Message) { [string]$result.Message }
            else { '服务器未返回成功结果。' }
            Set-UiStatus '重新登录失败' ([System.Drawing.Color]::Firebrick)
            Add-Log "登录失败：$detail"
        }
    }
    catch {
        Set-UiStatus '重新登录失败' ([System.Drawing.Color]::Firebrick)
        Add-Log "登录失败：$($_.Exception.Message)"
    }
    finally {
        $script:IsChecking = $false
    }
}

# Window
function New-CampusIcon {
    # Multi-size Windows ICO from assets/campus-wifi.svg. Embed it so the script can still be updated on its own.
    $packed = [System.IO.MemoryStream]::new([Convert]::FromBase64String(@'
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
t6NuV7udrXb/P2BCRmBOSwAA
'@))
    $stream = [System.IO.MemoryStream]::new()
    $gzip = [System.IO.Compression.GZipStream]::new($packed, [System.IO.Compression.CompressionMode]::Decompress)
    try {
        $gzip.CopyTo($stream)
        $stream.Position = 0
        $icon = [System.Drawing.Icon]::new($stream, [System.Windows.Forms.SystemInformation]::SmallIconSize)
        try { return $icon.Clone() }
        finally { $icon.Dispose() }
    }
    finally {
        $gzip.Dispose()
        $stream.Dispose()
    }
}

$appIcon = New-CampusIcon
$form = New-Object System.Windows.Forms.Form
$form.Text = $script:AppName
$form.Icon = $appIcon
$form.Size = New-Object System.Drawing.Size(590, 570)
$form.MinimumSize = New-Object System.Drawing.Size(590, 570)
$form.MaximumSize = New-Object System.Drawing.Size(590, 570)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false

$title = New-Object System.Windows.Forms.Label
$title.Text = '校园网自动登录'
$title.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 16, [System.Drawing.FontStyle]::Bold)
$title.Location = New-Object System.Drawing.Point(24, 18)
$title.AutoSize = $true
$form.Controls.Add($title)

$hint = New-Object System.Windows.Forms.Label
$hint.Text = '定时检查公网和校园网认证状态，未认证时自动登录。'
$hint.ForeColor = [System.Drawing.Color]::DimGray
$hint.Location = New-Object System.Drawing.Point(26, 52)
$hint.AutoSize = $true
$form.Controls.Add($hint)

function Add-Field([string] $Label, [int] $Y, [int] $Width = 390) {
    $caption = New-Object System.Windows.Forms.Label
    $caption.Text = $Label
    $caption.Location = New-Object System.Drawing.Point(26, ($Y + 4))
    $caption.Size = New-Object System.Drawing.Size(92, 24)
    $form.Controls.Add($caption)
    $box = New-Object System.Windows.Forms.TextBox
    $box.Location = New-Object System.Drawing.Point(122, $Y)
    $box.Size = New-Object System.Drawing.Size($Width, 27)
    $form.Controls.Add($box)
    return $box
}

$gatewayBox = Add-Field '认证地址' 88
$accountBox = Add-Field '账号' 124

$suffixLabel = New-Object System.Windows.Forms.Label
$suffixLabel.Text = '账号后缀'
$suffixLabel.Location = New-Object System.Drawing.Point(26, 164)
$suffixLabel.Size = New-Object System.Drawing.Size(92, 24)
$form.Controls.Add($suffixLabel)
$suffixBox = New-Object System.Windows.Forms.ComboBox
$suffixBox.Location = New-Object System.Drawing.Point(122, 160)
$suffixBox.Size = New-Object System.Drawing.Size(160, 27)
$suffixBox.DropDownStyle = 'DropDown'
[void]$suffixBox.Items.AddRange([string[]]@('', '@xyw', '@dx', '@lt'))
$form.Controls.Add($suffixBox)
$suffixNote = New-Object System.Windows.Forms.Label
$suffixNote.Text = '本校登录页默认不加后缀；仅在运营商明确要求时填写。'
$suffixNote.ForeColor = [System.Drawing.Color]::DimGray
$suffixNote.Location = New-Object System.Drawing.Point(292, 164)
$suffixNote.Size = New-Object System.Drawing.Size(250, 24)
$form.Controls.Add($suffixNote)

$passwordBox = Add-Field '密码' 200
$passwordBox.UseSystemPasswordChar = $true
$passwordHint = New-Object System.Windows.Forms.Label
$passwordHint.Text = '首次输入后将使用当前 Windows 账户加密保存；以后可留空。'
$passwordHint.ForeColor = [System.Drawing.Color]::DimGray
$passwordHint.Location = New-Object System.Drawing.Point(122, 230)
$passwordHint.Size = New-Object System.Drawing.Size(390, 22)
$form.Controls.Add($passwordHint)

$intervalBox = Add-Field '检查间隔（分钟）' 258 120
$intervalHint = New-Object System.Windows.Forms.Label
$intervalHint.Text = '建议保持 5 分钟。'
$intervalHint.ForeColor = [System.Drawing.Color]::DimGray
$intervalHint.Location = New-Object System.Drawing.Point(252, 262)
$intervalHint.Size = New-Object System.Drawing.Size(126, 22)
$form.Controls.Add($intervalHint)
$saveButton = New-Object System.Windows.Forms.Button
$saveButton.Text = '保存配置'
$saveButton.Location = New-Object System.Drawing.Point(388, 256)
$saveButton.Size = New-Object System.Drawing.Size(124, 30)
$form.Controls.Add($saveButton)

$autoStartCheck = New-Object System.Windows.Forms.CheckBox
$autoStartCheck.Text = '开机自动启动（登录后自动开启守护）'
$autoStartCheck.Location = New-Object System.Drawing.Point(122, 294)
$autoStartCheck.Size = New-Object System.Drawing.Size(240, 24)
$form.Controls.Add($autoStartCheck)
$autoStartHint = New-Object System.Windows.Forms.Label
$autoStartHint.Text = '取消勾选即关闭，立即生效。'
$autoStartHint.ForeColor = [System.Drawing.Color]::DimGray
$autoStartHint.Location = New-Object System.Drawing.Point(366, 296)
$autoStartHint.Size = New-Object System.Drawing.Size(210, 22)
$form.Controls.Add($autoStartHint)

$statusCaption = New-Object System.Windows.Forms.Label
$statusCaption.Text = '当前状态'
$statusCaption.Location = New-Object System.Drawing.Point(26, 326)
$statusCaption.Size = New-Object System.Drawing.Size(92, 24)
$form.Controls.Add($statusCaption)
$statusValue = New-Object System.Windows.Forms.Label
$statusValue.Text = '未启动'
$statusValue.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9, [System.Drawing.FontStyle]::Bold)
$statusValue.Location = New-Object System.Drawing.Point(122, 326)
$statusValue.Size = New-Object System.Drawing.Size(250, 24)
$form.Controls.Add($statusValue)

$startButton = New-Object System.Windows.Forms.Button
$startButton.Text = '启动守护'
$startButton.Location = New-Object System.Drawing.Point(26, 362)
$startButton.Size = New-Object System.Drawing.Size(90, 34)
$form.Controls.Add($startButton)
$checkButton = New-Object System.Windows.Forms.Button
$checkButton.Text = '立即检查'
$checkButton.Location = New-Object System.Drawing.Point(126, 362)
$checkButton.Size = New-Object System.Drawing.Size(90, 34)
$form.Controls.Add($checkButton)
$stopButton = New-Object System.Windows.Forms.Button
$stopButton.Text = '停止'
$stopButton.Location = New-Object System.Drawing.Point(226, 362)
$stopButton.Size = New-Object System.Drawing.Size(68, 34)
$stopButton.Enabled = $false
$form.Controls.Add($stopButton)
$logoutButton = New-Object System.Windows.Forms.Button
$logoutButton.Text = '注销校园网'
$logoutButton.Location = New-Object System.Drawing.Point(304, 362)
$logoutButton.Size = New-Object System.Drawing.Size(100, 34)
$form.Controls.Add($logoutButton)
$clearButton = New-Object System.Windows.Forms.Button
$clearButton.Text = '清除保存的密码'
$clearButton.Location = New-Object System.Drawing.Point(414, 362)
$clearButton.Size = New-Object System.Drawing.Size(132, 34)
$form.Controls.Add($clearButton)

$logCaption = New-Object System.Windows.Forms.Label
$logCaption.Text = '运行日志'
$logCaption.Location = New-Object System.Drawing.Point(26, 410)
$logCaption.AutoSize = $true
$form.Controls.Add($logCaption)
$logBox = New-Object System.Windows.Forms.TextBox
$logBox.Location = New-Object System.Drawing.Point(26, 434)
$logBox.Size = New-Object System.Drawing.Size(520, 86)
$logBox.Multiline = $true
$logBox.ReadOnly = $true
$logBox.ScrollBars = 'Vertical'
$logBox.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($logBox)

# Notification-area controls: minimizing or closing the window keeps the guardian alive.
$script:AllowExit = $false
$trayMenu = New-Object System.Windows.Forms.ContextMenu
$openMenuItem = New-Object System.Windows.Forms.MenuItem('打开主窗口')
$exitMenuItem = New-Object System.Windows.Forms.MenuItem('退出程序并停止守护')
[void]$trayMenu.MenuItems.Add($openMenuItem)
[void]$trayMenu.MenuItems.Add('-')
[void]$trayMenu.MenuItems.Add($exitMenuItem)
$notifyIcon = New-Object System.Windows.Forms.NotifyIcon
$notifyIcon.Icon = $appIcon
$notifyIcon.Text = $script:AppName
$notifyIcon.ContextMenu = $trayMenu
$notifyIcon.Visible = $true

function Show-MainWindow {
    $form.ShowInTaskbar = $true
    $form.Show()
    $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    $form.TopMost = $true
    $form.Activate()
    $form.BringToFront()
    $form.TopMost = $false
}

function Hide-ToNotificationArea {
    $notifyIcon.Visible = $true
    $form.Hide()
    $form.ShowInTaskbar = $false
}

$script:SavedSettings = Read-Settings
# Respect the saved preference instead of forcing auto-start on at every launch.
Set-AutoStart ([bool]$script:SavedSettings.AutoStart)
Save-Settings $script:SavedSettings
$gatewayBox.Text = $script:SavedSettings.GatewayUrl
$accountBox.Text = $script:SavedSettings.Account
$suffixBox.Text = $script:SavedSettings.AccountSuffix
$intervalBox.Text = [string]$script:SavedSettings.IntervalMinutes
$autoStartCheck.Checked = [bool]$script:SavedSettings.AutoStart
$script:HasUsablePassword = -not [string]::IsNullOrWhiteSpace((Unprotect-Password $script:SavedSettings.EncryptedPassword))
if ($script:SavedSettings.EncryptedPassword) {
    if ($script:HasUsablePassword) {
        Add-Log '已读取加密保存的配置。'
    }
    else {
        Add-Log '旧版密码无法迁移，请重新输入密码后保存配置。'
    }
}

$autoStartCheck.Add_CheckedChanged({
    $enabled = [bool]$autoStartCheck.Checked
    $previous = [bool]$script:SavedSettings.AutoStart
    if ($enabled -eq $previous) { return }

    try {
        Set-AutoStart $enabled
        $script:SavedSettings.AutoStart = $enabled
        try {
            Save-Settings $script:SavedSettings
        }
        catch {
            $script:SavedSettings.AutoStart = $previous
            Set-AutoStart $previous
            throw
        }
    }
    catch {
        $autoStartCheck.Checked = $previous
        Add-Log "修改开机自动启动设置失败：$($_.Exception.Message)"
        return
    }

    if ($enabled) {
        Add-Log '已开启开机自动启动。'
    }
    else {
        Add-Log '已关闭开机自动启动，开机将不再自动运行本程序。'
    }
})

$script:Timer.Add_Tick({
    if ($script:IsRunning) { Check-Connection }
})

$saveButton.Add_Click({
    try {
        $settings = Get-UiSettings
        Save-UiSettings $settings
        if ($script:IsRunning) {
            # Restarting the timer makes the new interval count from this save action.
            $script:Timer.Stop()
            $script:Timer.Interval = $settings.IntervalMinutes * 60 * 1000
            $script:Timer.Start()
            Add-Log "配置已保存，新间隔已生效：$($settings.IntervalMinutes) 分钟后进行下一次检查。"
            [System.Windows.Forms.MessageBox]::Show('配置已保存；新的检查间隔已立即生效。', $script:AppName, 'OK', 'Information') | Out-Null
        }
        else {
            Add-Log "配置已保存，自动启动守护：每 $($settings.IntervalMinutes) 分钟检查一次。"
            $startButton.PerformClick()
            [System.Windows.Forms.MessageBox]::Show('配置已保存，守护已自动启动。', $script:AppName, 'OK', 'Information') | Out-Null
        }
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, $script:AppName, 'OK', 'Warning') | Out-Null
    }
})

$startButton.Add_Click({
    try {
        $settings = Get-UiSettings
        Save-UiSettings $settings
        $script:Timer.Interval = $settings.IntervalMinutes * 60 * 1000
        $script:IsRunning = $true
        $script:Timer.Start()
        $startButton.Enabled = $false
        $stopButton.Enabled = $true
        Add-Log "守护已启动：每 $($settings.IntervalMinutes) 分钟检查一次。"
        Check-Connection
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, $script:AppName, 'OK', 'Warning') | Out-Null
    }
})

$checkButton.Add_Click({ Check-Connection })

$stopButton.Add_Click({
    $script:IsRunning = $false
    $script:Timer.Stop()
    $startButton.Enabled = $true
    $stopButton.Enabled = $false
    Set-UiStatus '已停止' ([System.Drawing.Color]::DimGray)
    Add-Log '守护已停止。'
})

$logoutButton.Add_Click({
    $answer = [System.Windows.Forms.MessageBox]::Show('确定注销当前校园网连接吗？注销后将无法远程访问此电脑。', $script:AppName, 'YesNo', 'Warning')
    if ($answer -ne 'Yes') { return }
    try {
        $settings = Get-UiSettings
        $status = Get-DrcomStatus $settings.GatewayUrl
        $result = Invoke-DrcomLogout -GatewayUrl $settings.GatewayUrl -Status $status
        if ([string]$result.result -eq '1' -or [string]$result.result -eq 'ok') {
            $script:IsRunning = $false
            $script:Timer.Stop()
            $startButton.Enabled = $true
            $stopButton.Enabled = $false
            Set-UiStatus '已注销' ([System.Drawing.Color]::DimGray)
            Add-Log '校园网已注销，自动守护已停止。'
        }
        else {
            $detail = if ($result.msg) { [string]$result.msg } else { '服务器未返回注销成功结果。' }
            Add-Log "注销失败：$detail"
            [System.Windows.Forms.MessageBox]::Show("注销失败：$detail", $script:AppName, 'OK', 'Warning') | Out-Null
        }
    }
    catch {
        Add-Log "注销失败：$($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show("注销失败：$($_.Exception.Message)", $script:AppName, 'OK', 'Warning') | Out-Null
    }
})

$clearButton.Add_Click({
    $answer = [System.Windows.Forms.MessageBox]::Show('确定清除本机已保存的校园网密码吗？', $script:AppName, 'YesNo', 'Question')
    if ($answer -eq 'Yes') {
        $script:SavedSettings.EncryptedPassword = ''
        Save-Settings $script:SavedSettings
        $passwordBox.Text = ''
        Add-Log '已清除保存的密码。'
    }
})

$form.Add_Resize({
    if ($form.Visible -and $form.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        Hide-ToNotificationArea
    }
})

$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($eventArgs.CloseReason -eq [System.Windows.Forms.CloseReason]::WindowsShutDown) {
        $script:AllowExit = $true
    }
    if (-not $script:AllowExit) {
        $eventArgs.Cancel = $true
        Hide-ToNotificationArea
    }
    else {
        $notifyIcon.Visible = $false
        $notifyIcon.Dispose()
    }
})

$openMenuItem.Add_Click({ Show-MainWindow })
$notifyIcon.Add_MouseClick({
    param($sender, $eventArgs)
    if ($eventArgs.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
        Show-MainWindow
    }
})
$exitMenuItem.Add_Click({
    $answer = [System.Windows.Forms.MessageBox]::Show('确定退出程序并停止校园网守护吗？', $script:AppName, 'YesNo', 'Question')
    if ($answer -eq 'Yes') {
        $script:IsRunning = $false
        $script:Timer.Stop()
        $script:AllowExit = $true
        $form.Close()
        [System.Windows.Forms.Application]::ExitThread()
    }
})

$form.Add_Shown({
    if ($script:HasUsablePassword) {
        Add-Log '软件已打开，自动开启守护。'
        $startButton.PerformClick()
        if ($AutoStart) {
            Add-Log '已按开机启动设置缩小到右下角通知区域。'
            Hide-ToNotificationArea
        }
    }
    else {
        Set-UiStatus '请重新保存密码' ([System.Drawing.Color]::DarkOrange)
        [System.Windows.Forms.MessageBox]::Show('密码保存方式已升级。请重新输入一次校园网密码，然后点击“保存配置”。此后将自动登录，不必再次输入。', $script:AppName, 'OK', 'Information') | Out-Null
    }
})

# Show the main form explicitly, then run an application-level message loop.
# This loop remains alive when the form is hidden in the notification area.
try {
    $form.Show()
    [System.Windows.Forms.Application]::Run()
}
finally {
    $appIcon.Dispose()
}

