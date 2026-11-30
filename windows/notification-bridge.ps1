<#
.SYNOPSIS
把官方「OPPO 互联 / PC Connect」客户端的手机通知转发到 Linux 上的 oplus-connect 守护进程。

.DESCRIPTION
ColorOS 15 的配件通道需要手机先通过 BLE OOB 完成证书 attestation，Linux 侧复刻成本高。
本脚本让 Windows 官方客户端负责 BLE/P2P/TLS，自己只 tail 客户端日志：
从 C:\Logs\ServiceLog.log 里抓 `{"PkgName":...}` 形态的 JSON，按行通过 TCP 发给 Linux 守护进程
（OPLUS_BRIDGE_LISTEN=0.0.0.0:47600）。

.PARAMETER LogPath   官方客户端日志，默认 C:\Logs\ServiceLog.log
.PARAMETER LinuxHost Linux 机器地址
.PARAMETER Port      守护进程桥接端口，默认 47600
.PARAMETER User      桌面用户（写入桌面通知用的 label，可留空）
#>
param(
    [string]$LogPath = "C:\Logs\ServiceLog.log",
    [Parameter(Mandatory = $true)][string]$LinuxHost,
    [int]$Port = 47600,
    [string]$User = ""
)

$ErrorActionPreference = "Continue"
$client = $null
$stream = $null
$writer = $null

function Connect-Bridge {
    param([string]$HostName, [int]$PortNumber)
    $tcp = [System.Net.Sockets.TcpClient]::new()
    $tcp.Connect($HostName, $PortNumber)
    $stream = $tcp.GetStream()
    $writer = [System.IO.StreamWriter]::new($stream, [System.Text.UTF8Encoding]::new($false))
    $writer.AutoFlush = $true
    return @($tcp, $stream, $writer)
}

function Send-Bridge([string]$Json) {
    try {
        if ($null -eq $script:writer -or $null -eq $script:client -or -not $script:client.Connected) {
            throw "reconnect"
        }
        $script:writer.WriteLine($Json)
    }
    catch {
        try { $script:client.Close() } catch {}
        Write-Host "[bridge] reconnecting to $LinuxHost`:$Port"
        Start-Sleep -Seconds 2
        try {
            $parts = Connect-Bridge -HostName $LinuxHost -PortNumber $Port
            $script:client = $parts[0]; $script:stream = $parts[1]; $script:writer = $parts[2]
            $script:writer.WriteLine($Json)
            Write-Host "[bridge] connected"
        }
        catch {
            Write-Host "[bridge] connect failed: $_"
        }
    }
}

function ConvertTo-BridgeMessage([string]$Line) {
    $start = $Line.IndexOf('{"PkgName"')
    if ($start -lt 0) { return $null }
    $end = $Line.LastIndexOf('}')
    if ($end -le $start) { return $null }
    $raw = $Line.Substring($start, $end - $start + 1)
    try { $json = $raw | ConvertFrom-Json } catch { return $null }
    $key = [string]$json.Key
    if ([string]::IsNullOrWhiteSpace($key)) { return $null }
    $title = if ($json.PSObject.Properties['Title']) { [string]$json.Title } else { [string]$json.PkgName }
    $content = if ($json.PSObject.Properties['ContractedContent']) { [string]$json.ContractedContent } else { "" }
    $message = [ordered]@{
        op      = "add"
        key     = $key
        label   = [string]$json.PkgName
        title   = $title
        content = $content
    }
    return ($message | ConvertTo-Json -Compress)
}

Write-Host "[bridge] watching $LogPath -> $LinuxHost`:$Port"
$parts = Connect-Bridge -HostName $LinuxHost -PortNumber $Port
$script:client = $parts[0]; $script:stream = $parts[1]; $script:writer = $parts[2]
Write-Host "[bridge] connected"

Get-Content -Path $LogPath -Tail 50 -Wait -Encoding UTF8 | ForEach-Object {
    $message = ConvertTo-BridgeMessage $_
    if ($null -ne $message) {
        Write-Host "[bridge] $message"
        Send-Bridge $message
    }
}
