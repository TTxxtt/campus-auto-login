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
$script:StartupPath = Join-Path ([Environment]::GetFolderPath('Startup')) 'CampusAutoLogin.cmd'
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

    if ($Enabled) {
        # Per-user Startup avoids administrator privileges. It only invokes this local script.
        $launcher = "@echo off`r`npowershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -AutoStart`r`n"
        Set-Content -LiteralPath $script:StartupPath -Value $launcher -Encoding ASCII
    }
    elseif (Test-Path -LiteralPath $script:StartupPath) {
        Remove-Item -LiteralPath $script:StartupPath -Force
    }
}

function Invoke-GetText {
    param(
        [Parameter(Mandatory = $true)][string] $Url,
        [Parameter(Mandatory = $true)][string] $Operation,
        [string] $Referer
    )

    $request = [System.Net.HttpWebRequest]::Create($Url)
    $request.Timeout = 8000
    $request.ReadWriteTimeout = 8000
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

function Get-DrcomStatus([string] $GatewayUrl) {
    $base = $GatewayUrl.TrimEnd('/')
    $text = Invoke-GetText -Url "$base/drcom/chkstatus?callback=campusStatus" -Operation '读取校园网状态'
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
        BaseUrl = $portalBase
        Referer = $referer
        IP      = $ip
        IPv6    = $ipv6
        Mac     = $mac
        Vlan    = $vlan
        Config  = $config
    }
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

    # The portal's wire format XORs each UTF-8 byte with a key derived from the terminal IPv4.
    $key = 0
    foreach ($character in $Portal.IP.ToCharArray()) { $key = $key -bxor [int]$character }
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

function Invoke-DrcomLogin {
    param(
        [string] $GatewayUrl,
        [string] $Account,
        [string] $Password,
        [psobject] $Status
    )

    $portal = Get-PortalContext $GatewayUrl $Status
    $config = $portal.Config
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

        if (Test-PublicInternet) {
            Set-UiStatus '已在线' ([System.Drawing.Color]::FromArgb(18, 125, 68))
            Add-Log '公网可访问，校园网在线，无需重新登录。'
            return
        }

        try {
            # The Portal login API needs the local terminal data returned by this endpoint.
            $status = Get-DrcomStatus $settings.GatewayUrl
        }
        catch {
            Set-UiStatus '无法连接认证服务器' ([System.Drawing.Color]::Firebrick)
            Add-Log "检查失败：$($_.Exception.Message)"
            return
        }

        Set-UiStatus '已掉线，正在登录…' ([System.Drawing.Color]::DarkOrange)
        Add-Log '检测到校园网掉线，尝试自动登录。'
        $fullAccount = $settings.Account + $settings.AccountSuffix
        $result = Invoke-DrcomLogin -GatewayUrl $settings.GatewayUrl -Account $fullAccount -Password $settings.Password -Status $status
        if ([string]$result.result -eq '1' -or [string]$result.result -eq 'ok') {
            Set-UiStatus '已重新登录' ([System.Drawing.Color]::FromArgb(18, 125, 68))
            Add-Log '登录成功。'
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
$form = New-Object System.Windows.Forms.Form
$form.Text = $script:AppName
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
$hint.Text = '手动启动后，每 5 分钟检查一次；掉线时自动重新认证。'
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
$autoStartCheck.Text = '开机自动启动，并自动登录后开启守护（已启用）'
$autoStartCheck.Location = New-Object System.Drawing.Point(122, 294)
$autoStartCheck.Size = New-Object System.Drawing.Size(330, 24)
$autoStartCheck.Enabled = $false
$form.Controls.Add($autoStartCheck)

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
$notifyIcon.Icon = [System.Drawing.SystemIcons]::Application
$notifyIcon.Text = $script:AppName
$notifyIcon.ContextMenu = $trayMenu
$notifyIcon.Visible = $true

# A visible recovery control avoids relying solely on the Windows notification
# area, which may suppress tray icons on some desktop configurations.
$restoreForm = New-Object System.Windows.Forms.Form
$restoreForm.Text = '校园网守护'
$restoreForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedToolWindow
$restoreForm.Size = New-Object System.Drawing.Size(174, 64)
$restoreForm.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
$restoreForm.ShowInTaskbar = $false
$restoreForm.TopMost = $true
$restoreForm.MaximizeBox = $false
$restoreForm.MinimizeBox = $false
$restoreForm.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)
$restoreButton = New-Object System.Windows.Forms.Button
$restoreButton.Text = '打开校园网守护'
$restoreButton.Location = New-Object System.Drawing.Point(9, 7)
$restoreButton.Size = New-Object System.Drawing.Size(144, 29)
$restoreForm.Controls.Add($restoreButton)

function Show-MainWindow {
    $restoreForm.Hide()
    $form.ShowInTaskbar = $true
    $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    $form.Show()
    $form.TopMost = $true
    $form.Activate()
    $form.BringToFront()
    $form.TopMost = $false
}

function Hide-ToNotificationArea {
    $notifyIcon.Visible = $true
    # Keep a normal Windows taskbar button as the primary recovery route.
    # Some Windows builds hide notification-area icons, which could otherwise make
    # a hidden form impossible to reach.
    $restoreForm.Hide()
    $form.ShowInTaskbar = $true
    if ($form.WindowState -ne [System.Windows.Forms.FormWindowState]::Minimized) {
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Minimized
    }
}

$script:SavedSettings = Read-Settings
$script:SavedSettings.AutoStart = $true
Save-Settings $script:SavedSettings
Set-AutoStart $true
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
    if ($form.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
        $notifyIcon.Visible = $true
        $restoreForm.Hide()
        $form.ShowInTaskbar = $true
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
        $restoreForm.Hide()
        $restoreForm.Dispose()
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
$restoreButton.Add_Click({ Show-MainWindow })
$restoreForm.Add_FormClosing({
    param($sender, $eventArgs)
    if (-not $script:AllowExit) {
        $eventArgs.Cancel = $true
        $restoreForm.Hide()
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
$form.Show()
[System.Windows.Forms.Application]::Run()

