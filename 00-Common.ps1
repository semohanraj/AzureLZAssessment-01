# Shared helpers for the Azure Landing Zone / Sandbox assessment scripts. Dot-sourced by 01 and 02. Read-only.
Set-StrictMode -Off
$script:Summary = [System.Collections.Generic.List[object]]::new()
$script:Errors  = [System.Collections.Generic.List[object]]::new()

function Invoke-Section {
    param([string]$Name, [scriptblock]$Script)
    Write-Host "==> $Name" -ForegroundColor Cyan
    try { & $Script }
    catch {
        Write-Warning "$Name failed: $($_.Exception.Message)"
        $script:Errors.Add([pscustomobject]@{ Section = $Name; Error = $_.Exception.Message })
    }
}
function Add-Metric {
    param([string]$CheckId, [string]$Area, [string]$Metric, $Value, [string]$Flag = '')
    $script:Summary.Add([pscustomobject]@{ CheckId = $CheckId; Area = $Area; Metric = $Metric; Value = "$Value"; Flag = $Flag })
}
function Save-Csv { param($Data, [string]$Name) @($Data) | Export-Csv -Path (Join-Path $script:OutDir "$Name.csv") -NoTypeInformation -Encoding UTF8 }
function Save-Json { param($Data, [string]$Name) $Data | ConvertTo-Json -Depth 30 | Out-File (Join-Path $script:OutDir "$Name.json") -Encoding UTF8 }
function J { param($o) if ($null -eq $o) { '' } else { $o | ConvertTo-Json -Depth 8 -Compress } }

# Azure Resource Graph with paging. Tenant scope unless -Subscription given.
function Invoke-ARG {
    param([Parameter(Mandatory)][string]$Query, [string[]]$Subscription)
    $rows = [System.Collections.Generic.List[object]]::new()
    $skip = $null
    do {
        $p = @{ Query = $Query; First = 1000 }
        if ($Subscription) { $p.Subscription = $Subscription } else { $p.UseTenantScope = $true }
        if ($skip) { $p.SkipToken = $skip }
        $r = Search-AzGraph @p
        if ($r.PSObject.Properties['Data']) { foreach ($x in $r.Data) { $rows.Add($x) }; $skip = $r.SkipToken }
        else { foreach ($x in $r) { $rows.Add($x) }; $skip = $null }
    } while ($skip)
    return ,$rows
}

# ARM GET with paging and one retry on throttling.
function Invoke-ArmGet {
    param([Parameter(Mandatory)][string]$Path)
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Path; $isUri = $false
    while ($next) {
        $resp = if ($isUri) { Invoke-AzRestMethod -Method GET -Uri $next } else { Invoke-AzRestMethod -Method GET -Path $next }
        if ($resp.StatusCode -eq 429) { Start-Sleep -Seconds 20; continue }
        if ($resp.StatusCode -ge 400) { throw "GET $next -> $($resp.StatusCode): $($resp.Content)" }
        $body = $resp.Content | ConvertFrom-Json
        if ($body.PSObject.Properties['value']) { foreach ($v in $body.value) { $items.Add($v) } } else { $items.Add($body) }
        $next = $body.nextLink; $isUri = $true
    }
    return ,$items
}
function Invoke-ArmPost {
    param([string]$Path, $Body)
    for ($i = 0; $i -lt 3; $i++) {
        $resp = Invoke-AzRestMethod -Method POST -Path $Path -Payload ($Body | ConvertTo-Json -Depth 10)
        if ($resp.StatusCode -eq 429) { Start-Sleep -Seconds (20 * ($i + 1)); continue }
        if ($resp.StatusCode -ge 400) { throw "POST $Path -> $($resp.StatusCode): $($resp.Content)" }
        return ($resp.Content | ConvertFrom-Json)
    }
    throw "POST $Path throttled"
}

# Cost (ActualCost) for a subscription over the last N days, grouped by resource type.
function Get-SubscriptionCost {
    param([string]$SubscriptionId, [int]$Days = 30)
    $to = (Get-Date).ToUniversalTime().Date; $from = $to.AddDays(-$Days)
    $body = @{ type = 'ActualCost'; timeframe = 'Custom'; timePeriod = @{ from = $from.ToString('yyyy-MM-ddT00:00:00Z'); to = $to.ToString('yyyy-MM-ddT23:59:59Z') }
               dataset = @{ granularity = 'None'; aggregation = @{ totalCost = @{ name = 'Cost'; function = 'Sum' } }
                            grouping = @(@{ type = 'Dimension'; name = 'ResourceType' }) } }
    $r = Invoke-ArmPost -Path "/subscriptions/$SubscriptionId/providers/Microsoft.CostManagement/query?api-version=2023-11-01" -Body $body
    $cols = $r.properties.columns.name
    foreach ($row in $r.properties.rows) {
        $o = [ordered]@{ SubscriptionId = $SubscriptionId }
        for ($i = 0; $i -lt $cols.Count; $i++) { $o[$cols[$i]] = $row[$i] }
        [pscustomobject]$o
    }
}

# IPv4 CIDR helpers for overlap detection
function ConvertTo-IpRange {
    param([string]$Cidr)
    if (-not $Cidr -or $Cidr -match ':' -or $Cidr -notmatch '/') { return $null }
    $ip, $len = $Cidr.Split('/')
    $b = [Net.IPAddress]::Parse($ip).GetAddressBytes(); [Array]::Reverse($b)
    $n = [double][BitConverter]::ToUInt32($b, 0); $size = [math]::Pow(2, 32 - [int]$len)
    $start = $n - ($n % $size)
    [pscustomobject]@{ Cidr = $Cidr; Start = $start; End = $start + $size - 1 }
}
function Test-PortExposed {
    param([string]$Ports, [int[]]$Sensitive = @(22, 3389, 5985, 5986, 1433, 3306, 5432))
    foreach ($p in ($Ports -split '[,; ]' | Where-Object { $_ })) {
        if ($p -eq '*') { return $true }
        if ($p -match '^(\d+)-(\d+)$') { foreach ($s in $Sensitive) { if ($s -ge [int]$Matches[1] -and $s -le [int]$Matches[2]) { return $true } } }
        elseif ($p -match '^\d+$' -and [int]$p -in $Sensitive) { return $true }
    }
    return $false
}
function Connect-Assessment {
    param([string]$TenantId, [string]$Environment = 'AzureCloud')
    foreach ($m in 'Az.Accounts', 'Az.Resources', 'Az.ResourceGraph') {
        if (-not (Get-Module -ListAvailable $m)) { throw "Module $m is missing. Install-Module $m -Scope CurrentUser" }
        Import-Module $m -ErrorAction Stop
    }
    $ctx = Get-AzContext
    if (-not $ctx -or ($TenantId -and $ctx.Tenant.Id -ne $TenantId)) {
        if ($TenantId) { Connect-AzAccount -TenantId $TenantId -Environment $Environment | Out-Null } else { Connect-AzAccount -Environment $Environment | Out-Null }
    }
    $ctx = Get-AzContext
    Write-Host "Connected as $($ctx.Account.Id) to tenant $($ctx.Tenant.Id)" -ForegroundColor Green
    return $ctx
}
