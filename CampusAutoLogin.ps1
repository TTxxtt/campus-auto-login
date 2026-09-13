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
        [int] $TimeoutSeconds = 8
    )

    $request = [System.Net.WebRequest]::Create($Url)
    $request.Timeout = $TimeoutSeconds * 1000
    $request.ReadWriteTimeout = $TimeoutSeconds * 1000
    $request.Proxy = $null
    $request.UserAgent = 'CampusAutoLogin/1.0'
    $response = $request.GetResponse()
    try {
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

function ConvertFrom-Jsonp([string] $Text) {
    $match = [regex]::Match($Text.Trim(), '^[^(]*\((?<json>.*)\)\s*$', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $match.Success) { throw '认证服务器返回了无法识别的数据。' }
    return $match.Groups['json'].Value | ConvertFrom-Json
}

function Join-QueryString([System.Collections.IDictionary] $Parameters) {
    return (($Parameters.GetEnumerator() | ForEach-Object {
        '{0}={1}' -f [uri]::EscapeDataString([string]$_.Key), [uri]::EscapeDataString([string]$_.Value)
    }) -join '&')
}

function Get-DrcomStatus([string] $GatewayUrl) {
    $base = $GatewayUrl.TrimEnd('/')
    $text = Invoke-GetText -Url "$base/drcom/chkstatus?callback=campusStatus"
    return ConvertFrom-Jsonp $text
}

function Get-PortalBase([string] $GatewayUrl) {
    $gateway = [uri]$GatewayUrl
    if ($gateway.IsDefaultPort -or $gateway.Port -eq 80) {
        return ('{0}://{1}:801/eportal/' -f $gateway.Scheme, $gateway.Host)
    }
    return ('{0}://{1}:{2}/eportal/' -f $gateway.Scheme, $gateway.Host, $gateway.Port)
}

function Invoke-DrcomLogin {
    param(
        [string] $GatewayUrl,
        [string] $Account,
        [string] $Password,
        [psobject] $Status
    )

    $portalBase = Get-PortalBase $GatewayUrl
    # The campus portal page obtains these values from /drcom/chkstatus before login.
    $userIp = if ($Status.v46ip) { [string]$Status.v46ip } elseif ($Status.ss5) { [string]$Status.ss5 } else { '' }
    $userMac = if ($Status.ss4) { [string]$Status.ss4 } else { '000000000000' }
    $parameters = [ordered]@{
        callback        = 'campusLogin'
        login_method    = '1'
        user_account    = $Account
        user_password   = $Password
        wlan_user_ip    = $userIp
        wlan_user_ipv6  = ''
        wlan_user_mac   = $userMac
        wlan_ac_ip      = ''
        wlan_ac_name    = ''
        jsVersion       = '3.3.2'
        v               = '1476'
    }
    $text = Invoke-GetText -Url ($portalBase + '?c=Portal&a=login&' + (Join-QueryString $parameters))
    return ConvertFrom-Jsonp $text
}

function Invoke-DrcomLogout {
    param(
        [string] $GatewayUrl,
        [psobject] $Status
    )

    $portalBase = Get-PortalBase $GatewayUrl
    $userIp = if ($Status.v46ip) { [string]$Status.v46ip } elseif ($Status.ss5) { [string]$Status.ss5 } else { '' }
    $userMac = if ($Status.ss4) { [string]$Status.ss4 } else { '000000000000' }
    $parameters = [ordered]@{
        callback        = 'campusLogout'
        login_method    = '1'
        user_account    = 'drcom'
        user_password   = '123'
        ac_logout       = '0'
        register_mode   = '1'
        wlan_user_ip    = $userIp
        wlan_user_ipv6  = ''
        wlan_vlan_id    = '0'
        wlan_user_mac   = $userMac
        wlan_ac_ip      = ''
        wlan_ac_name    = ''
        jsVersion       = '3.3.2'
        v               = '4518'
    }
    $text = Invoke-GetText -Url ($portalBase + '?c=Portal&a=logout&' + (Join-QueryString $parameters))
    return ConvertFrom-Jsonp $text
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
    if (-not [uri]::IsWellFormedUriString($gateway, [System.UriKind]::Absolute)) {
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
        $settings = Get-UiSettings
        Save-UiSettings $settings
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
            $detail = if ([string]$result.msg -eq '0' -or [string]$result.msg -eq '1') {
                '账号、密码或账号后缀不正确。'
            }
            elseif ($result.msg) { [string]$result.msg }
            elseif ($result.Message) { [string]$result.Message }
            else { '服务器未返回成功结果。' }
            Set-UiStatus '重新登录失败' ([System.Drawing.Color]::Firebrick)
            Add-Log "登录失败：$detail"
        }
    }
    catch {
        Set-UiStatus '配置有误' ([System.Drawing.Color]::Firebrick)
        Add-Log $_.Exception.Message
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

