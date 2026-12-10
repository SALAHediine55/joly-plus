Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$base = Split-Path -Parent $MyInvocation.MyCommand.Path
$engine = Join-Path $base "joly-orange-win-client.exe"
$config = Join-Path $base "config.json"
$cleanup = Join-Path $base "Cleanup-Routes.ps1"
$serverIP = "s.securecom.store"
$logDir = Join-Path $env:LOCALAPPDATA "JOLYPLUS\logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stdout = Join-Path $logDir "client-out.log"
$stderr = Join-Path $logDir "client-error.log"
$script:proc = $null
$script:checkJob = $null
$script:connected = $false
$script:logOffsetOut = 0
$script:logOffsetErr = 0

$form = New-Object System.Windows.Forms.Form
$form.Text = "JOLY PLUS"
$form.StartPosition = "CenterScreen"
$form.Size = New-Object System.Drawing.Size(470, 390)
$form.MinimumSize = $form.Size
$form.MaximizeBox = $false
$form.BackColor = [System.Drawing.Color]::FromArgb(17, 22, 32)
$form.ForeColor = [System.Drawing.Color]::White
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9)

$brand = New-Object System.Windows.Forms.Label
$brand.Text = "JOLY PLUS"
$brand.Font = New-Object System.Drawing.Font("Segoe UI", 23, [System.Drawing.FontStyle]::Bold)
$brand.ForeColor = [System.Drawing.Color]::FromArgb(230, 190, 90)
$brand.AutoSize = $true
$brand.Location = New-Object System.Drawing.Point(145, 28)
$form.Controls.Add($brand)

$status = New-Object System.Windows.Forms.Label
$status.Text = "READY"
$status.Font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
$status.ForeColor = [System.Drawing.Color]::LightGray
$status.AutoSize = $false
$status.TextAlign = "MiddleCenter"
$status.Location = New-Object System.Drawing.Point(35, 91)
$status.Size = New-Object System.Drawing.Size(385, 30)
$form.Controls.Add($status)

$button = New-Object System.Windows.Forms.Button
$button.Text = "CONNECT"
$button.Location = New-Object System.Drawing.Point(125, 139)
$button.Size = New-Object System.Drawing.Size(205, 55)
$button.FlatStyle = "Flat"
$button.FlatAppearance.BorderSize = 0
$button.BackColor = [System.Drawing.Color]::FromArgb(205, 165, 75)
$button.ForeColor = [System.Drawing.Color]::FromArgb(20, 22, 28)
$button.Font = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($button)

$traffic = New-Object System.Windows.Forms.Label
$traffic.Text = "UP: 0 MB       DOWN: 0 MB"
$traffic.Font = New-Object System.Drawing.Font("Consolas", 11)
$traffic.ForeColor = [System.Drawing.Color]::White
$traffic.TextAlign = "MiddleCenter"
$traffic.Location = New-Object System.Drawing.Point(35, 211)
$traffic.Size = New-Object System.Drawing.Size(385, 28)
$form.Controls.Add($traffic)

$details = New-Object System.Windows.Forms.Label
$details.Text = "Facebook HTTPS check | UDP 19302 | MTU 1420 | 6 FLOWS"
$details.Font = New-Object System.Drawing.Font("Segoe UI", 8)
$details.ForeColor = [System.Drawing.Color]::Silver
$details.TextAlign = "MiddleCenter"
$details.Location = New-Object System.Drawing.Point(18, 260)
$details.Size = New-Object System.Drawing.Size(420, 24)
$form.Controls.Add($details)

$hint = New-Object System.Windows.Forms.Label
$hint.Text = "Run as Administrator is required for VPN routing."
$hint.Font = New-Object System.Drawing.Font("Segoe UI", 8)
$hint.ForeColor = [System.Drawing.Color]::Gray
$hint.TextAlign = "MiddleCenter"
$hint.Location = New-Object System.Drawing.Point(20, 310)
$hint.Size = New-Object System.Drawing.Size(415, 22)
$form.Controls.Add($hint)

function Set-Status([string]$text, [System.Drawing.Color]$color) {
    $status.Text = $text
    $status.ForeColor = $color
}
function Stop-Joly {
    if ($script:proc -and -not $script:proc.HasExited) {
        try { & taskkill.exe /PID $script:proc.Id /T /F | Out-Null } catch {}
        try { $script:proc.WaitForExit(3000) | Out-Null } catch {}
    }
    $script:proc = $null
    try { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $cleanup $serverIP | Out-Null } catch {}
    $script:connected = $false
    $button.Text = "CONNECT"
    Set-Status "DISCONNECTED" ([System.Drawing.Color]::LightGray)
}
function Start-Joly {
    if (-not (Test-Path $engine) -or -not (Test-Path $config)) {
        [System.Windows.Forms.MessageBox]::Show("JOLY files are incomplete. Extract the full JOLY PLUS package and try again.","JOLY PLUS") | Out-Null
        Set-Status "PACKAGE ERROR" ([System.Drawing.Color]::Tomato)
        $button.Enabled = $true
        return
    }
    Remove-Item $stdout,$stderr -Force -ErrorAction SilentlyContinue
    $script:logOffsetOut = 0
    $script:logOffsetErr = 0
    try {
        $script:proc = Start-Process -FilePath $engine -ArgumentList ('-config "' + $config + '"') -WorkingDirectory $base -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        $script:connected = $false
        $button.Text = "DISCONNECT"
        Set-Status "CONNECTING..." ([System.Drawing.Color]::FromArgb(230,190,90))
    } catch {
        Set-Status "START FAILED" ([System.Drawing.Color]::Tomato)
        $button.Text = "CONNECT"
        $button.Enabled = $true
    }
}
$button.Add_Click({
    if ($script:proc -and -not $script:proc.HasExited) {
        Stop-Joly
        return
    }
    $button.Enabled = $false
    Set-Status "CHECKING FACEBOOK..." ([System.Drawing.Color]::FromArgb(230,190,90))
    # Same pre-connect Facebook HTTPS reachability check as Android.
    # A failed check is diagnostic only; the VPN connection still proceeds.
    $script:checkJob = Start-Job -ScriptBlock {
        try {
            $req = [System.Net.HttpWebRequest]::Create("https://www.facebook.com/")
            $req.Method = "GET"
            $req.Timeout = 4000
            $req.ReadWriteTimeout = 4000
            $req.AllowAutoRedirect = $true
            $req.UserAgent = "JOLY-PLUS-Connectivity-Check"
            $req.AddRange(0,0)
            $resp = $req.GetResponse()
            $resp.Close()
        } catch {
            # Facebook may be unavailable on the current network; proceed anyway.
        }
    }
})
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 700
$timer.Add_Tick({
    if ($script:checkJob) {
        if ($script:checkJob.State -in @("Completed","Failed","Stopped")) {
            Receive-Job $script:checkJob -ErrorAction SilentlyContinue | Out-Null
            Remove-Job $script:checkJob -Force -ErrorAction SilentlyContinue
            $script:checkJob = $null
            $button.Enabled = $true
            Start-Joly
        }
    }
    if ($script:proc -and -not $script:proc.HasExited) {
        $combined = ""
        foreach ($path in @($stdout, $stderr)) {
            if (Test-Path $path) {
                try { $combined += [System.IO.File]::ReadAllText($path) } catch {}
            }
        }
        if ($combined -match "Connected: authenticated pong received") {
            $script:connected = $true
            Set-Status "CONNECTED" ([System.Drawing.Color]::LightGreen)
        } elseif (-not $script:connected) {
            Set-Status "CONNECTING..." ([System.Drawing.Color]::FromArgb(230,190,90))
        }
        $up = [regex]::Match($combined, "Traffic UP (\d+) MB / DOWN (\d+) MB")
        if ($up.Success) { $traffic.Text = ("UP: {0} MB       DOWN: {1} MB" -f $up.Groups[1].Value, $up.Groups[2].Value) }
    } elseif ($script:proc) {
        $script:proc = $null
        try { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $cleanup $serverIP | Out-Null } catch {}
        $button.Text = "CONNECT"
        Set-Status "CONNECTION STOPPED" ([System.Drawing.Color]::Tomato)
    }
})
$timer.Start()
$form.Add_FormClosing({
    $timer.Stop()
    if ($script:proc -and -not $script:proc.HasExited) { Stop-Joly }
})
[void]$form.ShowDialog()
