<#
.SYNOPSIS
    Read-only assessment of Azure SANDBOX subscriptions (CAF "Sandbox" management group archetype).

.DESCRIPTION
    Checks that sandboxes are isolated, cost-controlled, time-bound and not holding production data or exposure:
      - placement under the Sandbox management group, effective policies (Enforce-ALZ-Sandbox or equivalent:
        deny ExpressRoute / VPN / Virtual WAN / cross-subscription peering, allowed locations, allowed VM SKUs)
      - actual hybrid connectivity present (gateways, ER circuits, vWAN, peerings to non-sandbox VNets)
      - budgets, alert thresholds and actual spend (last N days by resource type), expensive SKUs
      - ownership and expiry tags, stale/old resources (created/changed time)
      - internet exposure (public IPs, NSG rules, public storage), RBAC (owners, guests), Defender plans,
        activity log export, locks that block clean-up, orphaned resources.
    Writes CSVs and Sandbox-Summary.csv keyed by SBX-xx check IDs used in the "Sandbox Checklist" tab.

.REQUIREMENTS
    Modules Az.Accounts, Az.Resources, Az.ResourceGraph. Reader on the Sandbox MG, Cost Management Reader on the
    sandbox subscriptions, Directory Readers (optional, -ResolvePrincipals). 00-Common.ps1 in the same folder.

.PARAMETER SandboxManagementGroupId  MG ID (name, not display name). If omitted, the first MG whose name/display name contains "sandbox" is used.
.PARAMETER SandboxSubscriptionIds    Explicit list (overrides MG discovery or adds to it).
.PARAMETER ExpiryTagNames            Tag names holding an expiry / end date (yyyy-MM-dd).
.PARAMETER OwnerTagNames             Tag names identifying the owner.
.PARAMETER StaleDays                 Resources not changed for this many days are "stale" (default 30).
.PARAMETER MaxAgeDays                Resources older than this are flagged against the sandbox lifetime (default 90).
.PARAMETER CostDays                  Cost look-back window (default 30).

.EXAMPLE
    .\02-Export-AzSandbox.ps1 -TenantId <tenant> -SandboxManagementGroupId contoso-sandboxes -ResolvePrincipals
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$SandboxManagementGroupId,
    [string[]]$SandboxSubscriptionIds = @(),
    [string[]]$ExpiryTagNames = @('ExpiryDate', 'Expiry', 'EndDate', 'DeleteAfter', 'expiration'),
    [string[]]$OwnerTagNames = @('Owner', 'owner', 'CreatedBy', 'Contact'),
    [int]$StaleDays = 30,
    [int]$MaxAgeDays = 90,
    [int]$CostDays = 30,
    [switch]$ResolvePrincipals,
    [string]$OutputPath = '.\Sandbox-Export',
    [ValidateSet('AzureCloud', 'AzureUSGovernment', 'AzureChinaCloud')][string]$Environment = 'AzureCloud'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '00-Common.ps1')
$script:OutDir = Join-Path $OutputPath ("Export-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $script:OutDir 'Transcript.log') | Out-Null
$ctx = Connect-Assessment -TenantId $TenantId -Environment $Environment
$Now = Get-Date

# ------------------------------------------------------------------ 1. Scope: sandbox MG and subscriptions
$SbxMG = $null; $Ancestors = @(); $SbxSubs = @(); $AllSubs = @()
Invoke-Section 'Scope' {
    $mgs = Invoke-ARG "resourcecontainers | where type == 'microsoft.management/managementgroups' | project mgId = name, displayName = tostring(properties.displayName), chain = properties.details.managementGroupAncestorsChain"
    if ($SandboxManagementGroupId) { $script:SbxMG = $mgs | Where-Object mgId -eq $SandboxManagementGroupId }
    else { $script:SbxMG = $mgs | Where-Object { $_.mgId -match 'sandbox' -or $_.displayName -match 'sandbox' } | Select-Object -First 1 }
    $script:AllSubs = Invoke-ARG @'
resourcecontainers | where type == 'microsoft.resources/subscriptions'
| project subscriptionId, name, state = tostring(properties.state), quotaId = tostring(properties.subscriptionPolicies.quotaId), chain = properties.managementGroupAncestorsChain, tags
'@
    if ($SbxMG) {
        $script:Ancestors = @($SbxMG.chain | ForEach-Object name)
        Add-Metric 'SBX-01' 'Placement' 'Sandbox management group' "$($SbxMG.displayName) ($($SbxMG.mgId)); parent chain: $((@($SbxMG.chain | ForEach-Object displayName)) -join ' < ')"
        $under = @($AllSubs | Where-Object { @($_.chain | ForEach-Object name) -contains $SbxMG.mgId })
        $script:SbxSubs = @($under.subscriptionId)
        $parentName = @($SbxMG.chain)[0].displayName
        Add-Metric 'SBX-01' 'Placement' 'Sandbox MG parent (should be the intermediate root, not Landing zones/Corp)' $parentName ($(if ($parentName -match 'landing|corp|online|platform') { 'HIGH: sandbox inherits landing-zone/corp policies or connectivity' }))
    } else { Add-Metric 'SBX-01' 'Placement' 'Sandbox management group' 'Not found' 'HIGH: no dedicated Sandbox MG' }
    $script:SbxSubs = @($SbxSubs + $SandboxSubscriptionIds | Select-Object -Unique)
    $outside = @($SandboxSubscriptionIds | Where-Object { $SbxMG -and $_ -notin @($AllSubs | Where-Object { @($_.chain | ForEach-Object name) -contains $SbxMG.mgId }).subscriptionId })
    Add-Metric 'SBX-02' 'Placement' 'Sandbox subscriptions in scope' $SbxSubs.Count
    Add-Metric 'SBX-02' 'Placement' 'Named sandbox subscriptions NOT under the Sandbox MG' $outside.Count ($(if ($outside.Count) { 'HIGH' }))
    $named = @($AllSubs | Where-Object { $_.name -match 'sandbox|sbx|playground|lab|poc|dev-test' -and $_.subscriptionId -notin $SbxSubs })
    Add-Metric 'SBX-02' 'Placement' 'Subscriptions named like sandboxes but outside sandbox scope' (($named | ForEach-Object name) -join '; ') ($(if ($named.Count) { 'REVIEW' }))
    if (-not $SbxSubs.Count) { throw 'No sandbox subscriptions found. Pass -SandboxManagementGroupId or -SandboxSubscriptionIds.' }
    $rows = foreach ($s in ($AllSubs | Where-Object subscriptionId -in $SbxSubs)) {
        $t = @{}; if ($s.tags) { foreach ($p in $s.tags.PSObject.Properties) { $t[$p.Name] = $p.Value } }
        $exp = ($ExpiryTagNames | ForEach-Object { $t[$_] } | Where-Object { $_ } | Select-Object -First 1)
        $own = ($OwnerTagNames | ForEach-Object { $t[$_] } | Where-Object { $_ } | Select-Object -First 1)
        $expDate = $null; if ($exp) { [datetime]$d = 0; if ([datetime]::TryParse($exp, [ref]$d)) { $expDate = $d } }
        [pscustomobject]@{ SubscriptionId = $s.subscriptionId; Name = $s.name; State = $s.state; Offer = $s.quotaId; Owner = $own; Expiry = $exp
            Expired = ($(if ($expDate) { $expDate -lt $Now } else { $null })); MGPath = (@($s.chain | ForEach-Object displayName) -join ' < '); Tags = (J $s.tags) }
    }
    $script:SbxRows = $rows
    Save-Csv $rows 'Sandbox-Subscriptions'
    Add-Metric 'SBX-12' 'Lifecycle' 'Sandbox subscriptions without owner tag' (@($rows | Where-Object { -not $_.Owner }).Count) 'REVIEW'
    Add-Metric 'SBX-13' 'Lifecycle' 'Sandbox subscriptions without expiry tag / already expired' "$(@($rows | Where-Object { -not $_.Expiry }).Count) / $(@($rows | Where-Object Expired).Count)" ($(if (@($rows | Where-Object Expired).Count) { 'HIGH: expired sandboxes still active' } else { 'REVIEW' }))
    Add-Metric 'SBX-14' 'Lifecycle' 'Disabled / warned sandbox subscriptions (decommission pending)' (@($rows | Where-Object { $_.State -ne 'Enabled' }).Count)
}

# ------------------------------------------------------------------ 2. Effective policy guard-rails
Invoke-Section 'Policies' {
    $pa = Invoke-ARG @'
policyresources | where type =~ 'microsoft.authorization/policyassignments'
| project id, name, displayName = tostring(properties.displayName), scope = tostring(properties.scope), enforcementMode = tostring(properties.enforcementMode),
          definitionId = tostring(properties.policyDefinitionId), parameters = tostring(properties.parameters), notScopes = tostring(properties.notScopes)
'@
    $scopes = @(); if ($SbxMG) { $scopes += "/providers/Microsoft.Management/managementGroups/$($SbxMG.mgId)" }
    $scopes += @($Ancestors | ForEach-Object { "/providers/Microsoft.Management/managementGroups/$_" }); $scopes += @($SbxSubs | ForEach-Object { "/subscriptions/$_" })
    $eff = @($pa | Where-Object { $_.scope -in $scopes -or ($_.scope -match '^/subscriptions/([^/]+)' -and $Matches[1] -in $SbxSubs) })
    $excluded = @($eff | Where-Object { $_.notScopes -and $SbxMG -and $_.notScopes -match [regex]::Escape($SbxMG.mgId) })
    $cache = @{}
    function Get-Def([string]$id) { if (-not $cache.ContainsKey($id)) { try { $cache[$id] = (Invoke-ArmGet "$($id)?api-version=2023-04-01")[0] } catch { $cache[$id] = $null } }; $cache[$id] }
    $rows = foreach ($a in $eff) {
        $text = "$($a.name) $($a.displayName) $($a.parameters) $($a.definitionId)"
        $d = Get-Def $a.definitionId
        if ($a.definitionId -match 'policySetDefinitions' -and $d) {
            foreach ($m in $d.properties.policyDefinitions) { $md = Get-Def $m.policyDefinitionId; $text += " $($m.policyDefinitionId) $($md.properties.displayName) $(J $md.properties.policyRule)" }
        } elseif ($d) { $text += " $($d.properties.displayName) $(J $d.properties.policyRule)" }
        [pscustomobject]@{ Assignment = $a.name; DisplayName = $a.displayName; Scope = $a.scope; Enforcement = $a.enforcementMode; ExcludesSandbox = ($a -in $excluded)
            DenyExpressRoute = $text -match 'expressRouteCircuits|expressRouteGateways|ExpressRoute'; DenyVpn = $text -match 'vpnGateways|virtualNetworkGateways|vpnSites|VPN'
            DenyVirtualWan = $text -match 'virtualWans|virtualHubs|Virtual WAN'; DenyPeering = $text -match 'virtualNetworkPeerings|peering'
            AllowedLocations = $text -match 'e56962a6-4747-49cd-b67b-bf8b01975c4c|e765b5de-1225-4ba3-bd56-1ac6695af988|listOfAllowedLocations'
            AllowedVmSkus = $text -match 'cccc23c7-8427-4f53-ad12-b6a63eb452b3|listOfAllowedSKUs'; NotAllowedTypes = $text -match '6c112d4e-5bc7-47ae-a041-ea2d9dccd749|listOfResourceTypesNotAllowed'
            DenyPublicIp = $text -match 'Deny-Public-IP|publicIPAddresses'; Diagnostics = $text -match 'diagnosticSettings|Deploy-AzActivity-Log'; Defender = $text -match 'Microsoft.Security/pricings|MDFC' }
    }
    Save-Csv $rows 'Sandbox-EffectivePolicies'
    $enf = @($rows | Where-Object { $_.Enforcement -ne 'DoNotEnforce' -and -not $_.ExcludesSandbox })
    Add-Metric 'SBX-03' 'Guard-rails' 'Enforce-ALZ-Sandbox (or equivalent) assigned' ([bool]@($enf | Where-Object { $_.Assignment -match 'Enforce-ALZ-Sandbox' -or $_.DisplayName -match 'sandbox' }).Count)
    foreach ($c in @(@('DenyExpressRoute', 'SBX-04', 'Deny ExpressRoute'), @('DenyVpn', 'SBX-04', 'Deny VPN gateways'), @('DenyVirtualWan', 'SBX-04', 'Deny Virtual WAN'), @('DenyPeering', 'SBX-05', 'Deny VNet peering (cross-subscription)'),
                     @('AllowedLocations', 'SBX-06', 'Allowed locations'), @('AllowedVmSkus', 'SBX-07', 'Allowed VM SKUs'), @('NotAllowedTypes', 'SBX-07', 'Not-allowed resource types'), @('Diagnostics', 'SBX-20', 'Activity/diagnostic log policy'), @('Defender', 'SBX-19', 'Defender for Cloud policy'))) {
        $hit = @($enf | Where-Object { $_.($c[0]) })
        Add-Metric $c[1] 'Guard-rails' "Policy enforced: $($c[2])" ($(if ($hit) { ($hit.Assignment | Select-Object -Unique) -join '; ' } else { 'Not found' })) ($(if (-not $hit -and $c[1] -in 'SBX-04', 'SBX-05') { 'HIGH' } elseif (-not $hit) { 'REVIEW' } else { 'OK' }))
    }
    Add-Metric 'SBX-03' 'Guard-rails' 'Assignments on the sandbox path in DoNotEnforce / excluding sandbox (notScopes)' "$(@($rows | Where-Object Enforcement -eq 'DoNotEnforce').Count) / $($excluded.Count)" 'REVIEW'
    $exq = Invoke-ARG "policyresources | where type =~ 'microsoft.authorization/policyexemptions' | project scope = tostring(split(id, '/providers/Microsoft.Authorization/policyExemptions/')[0]), name, category = tostring(properties.exemptionCategory), expiresOn = tostring(properties.expiresOn), assignment = tostring(properties.policyAssignmentId)"
    $sbxEx = @($exq | Where-Object { ($_.scope -match '^/subscriptions/([^/]+)' -and $Matches[1] -in $SbxSubs) -or ($SbxMG -and $_.scope -match $SbxMG.mgId) })
    Save-Csv $sbxEx 'Sandbox-PolicyExemptions'
    Add-Metric 'SBX-03' 'Guard-rails' 'Policy exemptions inside sandbox scope' $sbxEx.Count ($(if ($sbxEx.Count) { 'REVIEW' }))
    $st = Invoke-ARG -Subscription $SbxSubs "policyresources | where type =~ 'microsoft.policyinsights/policystates' and tostring(properties.complianceState) == 'NonCompliant' | summarize Resources = count() by subscriptionId, assignment = tostring(properties.policyAssignmentName), definition = tostring(properties.policyDefinitionName)"
    Save-Csv $st 'Sandbox-NonCompliance'
}

# ------------------------------------------------------------------ 3. Isolation: hybrid connectivity & peering
Invoke-Section 'Isolation' {
    $hy = Invoke-ARG -Subscription $SbxSubs @'
resources | where type in~ ('microsoft.network/virtualnetworkgateways','microsoft.network/expressroutecircuits','microsoft.network/virtualwans','microsoft.network/virtualhubs',
                            'microsoft.network/vpngateways','microsoft.network/expressroutegateways','microsoft.network/localnetworkgateways','microsoft.network/connections','microsoft.network/vpnsites')
| project subscriptionId, resourceGroup, type, name, location
'@
    Save-Csv $hy 'Sandbox-HybridConnectivity'
    Add-Metric 'SBX-04' 'Isolation' 'Hybrid connectivity resources in sandboxes (gateways, ER, vWAN, connections)' @($hy).Count ($(if (@($hy).Count) { 'HIGH: sandbox must not connect to on-premises/corp' } else { 'OK' }))
    $peer = Invoke-ARG -Subscription $SbxSubs @'
resources | where type =~ 'microsoft.network/virtualnetworks'
| mv-expand p = properties.virtualNetworkPeerings | where isnotnull(p)
| project subscriptionId, vnet = name, remote = tostring(p.properties.remoteVirtualNetwork.id), state = tostring(p.properties.peeringState)
'@
    $ext = @($peer | Where-Object { ($_.remote -split '/')[2] -notin $SbxSubs })
    Save-Csv ($peer | Select-Object *, @{n='RemoteSubscription';e={ ($_.remote -split '/')[2] }}, @{n='LeavesSandbox';e={ ($_.remote -split '/')[2] -notin $SbxSubs }}) 'Sandbox-Peerings'
    Add-Metric 'SBX-05' 'Isolation' 'Peerings from sandbox VNets to NON-sandbox subscriptions' $ext.Count ($(if ($ext.Count) { 'HIGH: sandbox reaches corp/platform networks' } else { 'OK' }))
    $pe = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.network/privateendpoints' | mv-expand c = properties.privateLinkServiceConnections | project subscriptionId, name, target = tostring(c.properties.privateLinkServiceId)"
    $peOut = @($pe | Where-Object { $_.target -and ($_.target -split '/')[2] -notin $SbxSubs })
    Save-Csv $peOut 'Sandbox-PrivateEndpointsToNonSandbox'
    Add-Metric 'SBX-05' 'Isolation' 'Private endpoints from sandbox to resources outside sandbox' $peOut.Count ($(if ($peOut.Count) { 'HIGH' } else { 'OK' }))
    $rt = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.network/routetables' | mv-expand r = properties.routes | where tostring(r.properties.nextHopType) in ('VirtualNetworkGateway','VirtualAppliance') | project subscriptionId, name, prefix = tostring(r.properties.addressPrefix), nextHopType = tostring(r.properties.nextHopType), nextHop = tostring(r.properties.nextHopIpAddress)"
    Save-Csv $rt 'Sandbox-RoutesToAppliances'
    Add-Metric 'SBX-05' 'Isolation' 'UDRs pointing to gateways/NVAs (possible route to corp)' @($rt).Count ($(if (@($rt).Count) { 'REVIEW' }))
    $vn = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.network/virtualnetworks' | project subscriptionId, name, location, space = properties.addressSpace.addressPrefixes, dns = properties.dhcpOptions.dnsServers"
    $dns = @($vn | Where-Object { @($_.dns).Count })
    Add-Metric 'SBX-05' 'Isolation' 'Sandbox VNets using custom DNS (possibly corp DNS)' $dns.Count ($(if ($dns.Count) { 'REVIEW' }))
    Save-Csv ($vn | Select-Object subscriptionId, name, location, @{n='AddressSpace';e={ @($_.space) -join ';' }}, @{n='Dns';e={ @($_.dns) -join ';' }}) 'Sandbox-VNets'
}

# ------------------------------------------------------------------ 4. Cost control
Invoke-Section 'Cost' {
    $budgets = [System.Collections.Generic.List[object]]::new(); $cost = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $SbxSubs) {
        try {
            $b = Invoke-ArmGet "/subscriptions/$s/providers/Microsoft.Consumption/budgets?api-version=2023-05-01"
            if (-not @($b).Count) { $budgets.Add([pscustomobject]@{ SubscriptionId = $s; Budget = 'NONE'; Amount = $null; TimeGrain = ''; CurrentSpend = $null; PctUsed = $null; Thresholds = ''; Recipients = ''; ActionGroups = 0 }) }
            foreach ($x in $b) {
                $n = @($x.properties.notifications.PSObject.Properties.Value)
                $budgets.Add([pscustomobject]@{ SubscriptionId = $s; Budget = $x.name; Amount = $x.properties.amount; TimeGrain = $x.properties.timeGrain; CurrentSpend = $x.properties.currentSpend.amount
                    PctUsed = ($(if ($x.properties.amount) { [math]::Round(100 * $x.properties.currentSpend.amount / $x.properties.amount, 1) }))
                    Thresholds = (($n | ForEach-Object { "$($_.threshold)%$(if ($_.thresholdType -eq 'Forecasted') {'F'})" }) -join ','); Recipients = (@($n.contactEmails) | Select-Object -Unique) -join ';'; ActionGroups = @($n.contactGroups | Where-Object { $_ }).Count })
            }
        } catch { $script:Errors.Add([pscustomobject]@{ Section = "Budget $s"; Error = $_.Exception.Message }) }
        try { foreach ($c in (Get-SubscriptionCost -SubscriptionId $s -Days $CostDays)) { $cost.Add($c) } } catch { $script:Errors.Add([pscustomobject]@{ Section = "Cost $s"; Error = $_.Exception.Message }) }
    }
    Save-Csv $budgets 'Sandbox-Budgets'
    Save-Csv ($cost | Sort-Object { [double]$_.Cost } -Descending) "Sandbox-Cost-$($CostDays)d-ByResourceType"
    $noB = @($budgets | Where-Object Budget -eq 'NONE')
    Add-Metric 'SBX-08' 'Cost' 'Sandbox subscriptions without a budget' "$($noB.Count) of $($SbxSubs.Count)" ($(if ($noB.Count) { 'HIGH' } else { 'OK' }))
    Add-Metric 'SBX-09' 'Cost' 'Budgets without a forecast alert / without action group automation' "$(@($budgets | Where-Object { $_.Budget -ne 'NONE' -and $_.Thresholds -notmatch 'F' }).Count) / $(@($budgets | Where-Object { $_.Budget -ne 'NONE' -and -not $_.ActionGroups }).Count)" 'REVIEW'
    Add-Metric 'SBX-09' 'Cost' 'Budgets over 100% used' (@($budgets | Where-Object { $_.PctUsed -gt 100 }).Count) ($(if (@($budgets | Where-Object { $_.PctUsed -gt 100 }).Count) { 'HIGH' }))
    if ($cost.Count) {
        $tot = ($cost | Measure-Object { [double]$_.Cost } -Sum).Sum; $cur = ($cost | Select-Object -First 1).Currency
        Add-Metric 'SBX-10' 'Cost' "Sandbox spend last $CostDays days ($cur)" ([math]::Round($tot, 2))
        $bySub = $cost | Group-Object SubscriptionId | ForEach-Object { [pscustomobject]@{ SubscriptionId = $_.Name; Cost = [math]::Round(($_.Group | Measure-Object { [double]$_.Cost } -Sum).Sum, 2) } } | Sort-Object Cost -Descending
        Save-Csv $bySub "Sandbox-Cost-$($CostDays)d-BySubscription"
        Add-Metric 'SBX-10' 'Cost' 'Top 3 sandbox subscriptions by spend' (($bySub | Select-Object -First 3 | ForEach-Object { "$($_.SubscriptionId)=$($_.Cost)" }) -join '; ')
        $byType = $cost | Group-Object ResourceType | ForEach-Object { [pscustomobject]@{ Type = $_.Name; Cost = ($_.Group | Measure-Object { [double]$_.Cost } -Sum).Sum } } | Sort-Object Cost -Descending | Select-Object -First 5
        Add-Metric 'SBX-10' 'Cost' 'Top 5 resource types by spend' (($byType | ForEach-Object { "$($_.Type)=$([math]::Round($_.Cost,2))" }) -join '; ')
    }
    $exp = Invoke-ARG -Subscription $SbxSubs @'
resources
| where (type =~ 'microsoft.compute/virtualmachines' and tostring(properties.hardwareProfile.vmSize) matches regex '(?i)^Standard_(N|M|H|L|G|E\d{2,}|D\d{2,}|F\d{2,})')
     or (type =~ 'microsoft.compute/virtualmachinescalesets' and toint(sku.capacity) > 5)
     or (type =~ 'microsoft.network/azurefirewalls') or (type =~ 'microsoft.network/ddosprotectionplans') or (type =~ 'microsoft.network/applicationgateways')
     or (type =~ 'microsoft.sql/servers/databases' and (tostring(sku.tier) in ('BusinessCritical','Premium','Hyperscale') or toint(sku.capacity) >= 8))
     or (type =~ 'microsoft.containerservice/managedclusters') or (type =~ 'microsoft.databricks/workspaces') or (type =~ 'microsoft.synapse/workspaces')
     or (type =~ 'microsoft.cognitiveservices/accounts') or (type =~ 'microsoft.machinelearningservices/workspaces') or (type =~ 'microsoft.web/serverfarms' and tostring(sku.tier) startswith 'Premium')
     or (type =~ 'microsoft.compute/disks' and tostring(sku.name) in ('UltraSSD_LRS','PremiumV2_LRS'))
| project subscriptionId, resourceGroup, type, name, location, sku = coalesce(tostring(properties.hardwareProfile.vmSize), tostring(sku.name), tostring(sku.tier)), capacity = tostring(sku.capacity)
'@
    Save-Csv $exp 'Sandbox-HighCostResources'
    Add-Metric 'SBX-11' 'Cost' 'High-cost resources (GPU/large VMs, firewall, DDoS, AKS, Databricks, AI, premium DB/disks)' @($exp).Count ($(if (@($exp).Count) { 'REVIEW' }))
    $vms = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.compute/virtualmachines' | project id = tolower(id), name, subscriptionId, size = tostring(properties.hardwareProfile.vmSize), power = tostring(properties.extended.instanceView.powerState.code)"
    $sched = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.devtestlab/schedules' | project target = tolower(tostring(properties.targetResourceId)), status = tostring(properties.status)"
    $noShut = @($vms | Where-Object { $_.id -notin @($sched | Where-Object status -eq 'Enabled').target })
    Add-Metric 'SBX-11' 'Cost' 'VMs running / VMs without auto-shutdown schedule' "$(@($vms | Where-Object power -eq 'PowerState/running').Count) / $($noShut.Count)" ($(if ($noShut.Count) { 'REVIEW' }))
    Save-Csv ($vms | Select-Object name, subscriptionId, size, power, @{n='AutoShutdown';e={ $_.id -in @($sched | Where-Object status -eq 'Enabled').target }}) 'Sandbox-VMs'
}

# ------------------------------------------------------------------ 5. Lifecycle: age, staleness, tags, orphans, locks
Invoke-Section 'Lifecycle' {
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $SbxSubs) {
        try {
            foreach ($r in (Invoke-ArmGet "/subscriptions/$s/resources?`$expand=createdTime,changedTime&api-version=2021-04-01")) {
                $all.Add([pscustomobject]@{ SubscriptionId = $s; ResourceGroup = ($r.id -split '/')[4]; Type = $r.type; Name = $r.name; Location = $r.location
                    Created = $r.createdTime; Changed = $r.changedTime
                    AgeDays = ($(if ($r.createdTime) { [int]($Now - [datetime]$r.createdTime).TotalDays }))
                    DaysSinceChange = ($(if ($r.changedTime) { [int]($Now - [datetime]$r.changedTime).TotalDays }))
                    HasOwnerTag = [bool]($r.tags -and ($OwnerTagNames | Where-Object { $r.tags.PSObject.Properties.Name -contains $_ })) })
            }
        } catch { $script:Errors.Add([pscustomobject]@{ Section = "Resources $s"; Error = $_.Exception.Message }) }
    }
    Save-Csv $all 'Sandbox-Resources'
    Add-Metric 'SBX-15' 'Lifecycle' 'Sandbox resources total' $all.Count
    Add-Metric 'SBX-15' 'Lifecycle' "Resources older than $MaxAgeDays days" (@($all | Where-Object { $_.AgeDays -gt $MaxAgeDays }).Count) 'REVIEW: exceeds sandbox lifetime'
    Add-Metric 'SBX-15' 'Lifecycle' "Resources unchanged for $StaleDays+ days (stale)" (@($all | Where-Object { $_.DaysSinceChange -gt $StaleDays }).Count) 'REVIEW'
    Add-Metric 'SBX-12' 'Lifecycle' 'Resources without owner tag' (@($all | Where-Object { -not $_.HasOwnerTag }).Count) 'REVIEW'
    $orph = Invoke-ARG -Subscription $SbxSubs @'
resources
| where (type =~ 'microsoft.compute/disks' and tostring(properties.diskState) == 'Unattached')
     or (type =~ 'microsoft.network/publicipaddresses' and isnull(properties.ipConfiguration) and isnull(properties.natGateway))
     or (type =~ 'microsoft.network/networkinterfaces' and isnull(properties.virtualMachine) and isnull(properties.privateEndpoint))
     or (type =~ 'microsoft.compute/snapshots')
| project subscriptionId, resourceGroup, type, name, sku = tostring(sku.name)
'@
    Save-Csv $orph 'Sandbox-OrphanedResources'
    Add-Metric 'SBX-16' 'Lifecycle' 'Orphaned resources (disks, PIPs, NICs, snapshots)' @($orph).Count 'REVIEW'
    $rgs = Invoke-ARG -Subscription $SbxSubs "resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' | project subscriptionId, name"
    $used = @($all | ForEach-Object { "$($_.SubscriptionId)/$($_.ResourceGroup)".ToLower() } | Select-Object -Unique)
    $empty = @($rgs | Where-Object { "$($_.subscriptionId)/$($_.name)".ToLower() -notin $used })
    Add-Metric 'SBX-16' 'Lifecycle' 'Empty resource groups' $empty.Count
    $locks = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $SbxSubs) { try { foreach ($l in (Invoke-ArmGet "/subscriptions/$s/providers/Microsoft.Authorization/locks?api-version=2020-05-01")) { $locks.Add([pscustomobject]@{ SubscriptionId = $s; Lock = $l.name; Level = $l.properties.level; Scope = ($l.id -replace '/providers/Microsoft.Authorization/locks/.*$', '') }) } } catch { } }
    Save-Csv $locks 'Sandbox-Locks'
    Add-Metric 'SBX-17' 'Lifecycle' 'Resource locks in sandboxes (can block automated clean-up)' $locks.Count ($(if ($locks.Count) { 'REVIEW' }))
}

# ------------------------------------------------------------------ 6. Security & exposure
Invoke-Section 'Exposure' {
    $pip = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.network/publicipaddresses' | project subscriptionId, resourceGroup, name, ip = tostring(properties.ipAddress), attachedTo = tostring(properties.ipConfiguration.id), sku = tostring(sku.name)"
    Save-Csv $pip 'Sandbox-PublicIPs'
    Add-Metric 'SBX-18' 'Security' 'Public IPs / attached to VM NICs' "$(@($pip).Count) / $(@($pip | Where-Object attachedTo -match 'networkInterfaces').Count)" 'REVIEW'
    $nsg = Invoke-ARG -Subscription $SbxSubs @'
resources | where type =~ 'microsoft.network/networksecuritygroups'
| mv-expand rule = properties.securityRules | extend a = rule.properties
| where tostring(a.direction) == 'Inbound' and tostring(a.access) == 'Allow' and (tostring(a.sourceAddressPrefix) in ('*','0.0.0.0/0','Internet','Any') or tostring(a.sourceAddressPrefixes) has '0.0.0.0/0')
| project subscriptionId, resourceGroup, nsg = name, rule = tostring(rule.name), port = tostring(a.destinationPortRange), ports = strcat_array(a.destinationPortRanges, ',')
'@
    $risky = @($nsg | Where-Object { Test-PortExposed "$($_.port),$($_.ports)" })
    Save-Csv $risky 'Sandbox-NSG-ManagementPortsExposed'
    Add-Metric 'SBX-18' 'Security' 'NSG rules exposing management/DB ports to the Internet' $risky.Count ($(if ($risky.Count) { 'HIGH' } else { 'OK' }))
    $st = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.storage/storageaccounts' | project subscriptionId, name, blobPublic = tobool(properties.allowBlobPublicAccess), publicNetworkAccess = tostring(properties.publicNetworkAccess), defaultAction = tostring(properties.networkAcls.defaultAction)"
    Add-Metric 'SBX-18' 'Security' 'Storage accounts allowing anonymous blob access' (@($st | Where-Object blobPublic).Count) ($(if (@($st | Where-Object blobPublic).Count) { 'HIGH' }))
    $def = Invoke-ARG -Subscription $SbxSubs "securityresources | where type =~ 'microsoft.security/pricings' | project subscriptionId, plan = name, tier = tostring(properties.pricingTier)"
    $piv = $def | Group-Object subscriptionId | ForEach-Object { $o = [ordered]@{ SubscriptionId = $_.Name }; foreach ($p in $_.Group) { $o[$p.plan] = $p.tier }; [pscustomobject]$o }
    Save-Csv $piv 'Sandbox-DefenderPlans'
    Add-Metric 'SBX-19' 'Security' 'Sandboxes with Defender CSPM / Servers / Storage on' "$(@($def | Where-Object { $_.plan -eq 'CloudPosture' -and $_.tier -eq 'Standard' }).Count) / $(@($def | Where-Object { $_.plan -eq 'VirtualMachines' -and $_.tier -eq 'Standard' }).Count) / $(@($def | Where-Object { $_.plan -eq 'StorageAccounts' -and $_.tier -eq 'Standard' }).Count) of $($SbxSubs.Count)" 'INFO: agree the sandbox security baseline'
    $diag = foreach ($s in $SbxSubs) { try { $d = Invoke-ArmGet "/subscriptions/$s/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"; [pscustomobject]@{ SubscriptionId = $s; Workspaces = (($d.properties.workspaceId | Where-Object { $_ }) -join ';') } } catch { } }
    Save-Csv $diag 'Sandbox-ActivityLogExport'
    Add-Metric 'SBX-20' 'Security' 'Sandboxes NOT exporting activity log to Log Analytics' (@($diag | Where-Object { -not $_.Workspaces }).Count) 'REVIEW'
    $kv = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.keyvault/vaults' | project subscriptionId, name, purge = tobool(properties.enablePurgeProtection)"
    Add-Metric 'SBX-17' 'Lifecycle' 'Key vaults with purge protection (blocks immediate clean-up of names)' (@($kv | Where-Object purge).Count) 'INFO'
}

# ------------------------------------------------------------------ 7. Access
Invoke-Section 'Access' {
    $defs = @{}; foreach ($d in (Get-AzRoleDefinition)) { $defs[$d.Id] = $d.Name }
    $ra = Invoke-ARG -Subscription $SbxSubs @'
authorizationresources | where type =~ 'microsoft.authorization/roleassignments'
| project scope = tostring(properties.scope), roleGuid = tostring(split(tostring(properties.roleDefinitionId), '/')[-1]), principalType = tostring(properties.principalType), principalId = tostring(properties.principalId), subscriptionId
'@
    $names = @{}
    $rows = foreach ($a in $ra) {
        $role = $defs[$a.roleGuid]; if (-not $role) { $role = $a.roleGuid }
        $pn = ''; $guest = $null
        if ($ResolvePrincipals -and $role -in 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator') {
            if (-not $names.ContainsKey($a.principalId)) { $o = $null
                try { $o = Get-AzADUser -ObjectId $a.principalId -ErrorAction Stop } catch { try { $o = Get-AzADGroup -ObjectId $a.principalId -ErrorAction Stop } catch { try { $o = Get-AzADServicePrincipal -ObjectId $a.principalId -ErrorAction Stop } catch { } } }
                $names[$a.principalId] = if ($o) { ($o.UserPrincipalName, $o.DisplayName | Where-Object { $_ } | Select-Object -First 1) } else { 'UNRESOLVED' } }
            $pn = $names[$a.principalId]; $guest = $pn -like '*#EXT#*'
        }
        [pscustomobject]@{ SubscriptionId = $a.subscriptionId; Scope = $a.scope; Role = $role; PrincipalType = $a.principalType; PrincipalId = $a.principalId; PrincipalName = $pn; Guest = $guest }
    }
    Save-Csv $rows 'Sandbox-RoleAssignments'
    $own = @($rows | Where-Object { $_.Role -eq 'Owner' -and $_.Scope -match '^/subscriptions/[^/]+$' })
    Add-Metric 'SBX-21' 'Access' 'Direct Owner assignments on sandbox subscriptions (users / groups / SPs)' "$(@($own | Where-Object PrincipalType -eq 'User').Count) / $(@($own | Where-Object PrincipalType -eq 'Group').Count) / $(@($own | Where-Object PrincipalType -eq 'ServicePrincipal').Count)" 'REVIEW: prefer Contributor + RBAC Admin with conditions, via groups'
    if ($ResolvePrincipals) {
        Add-Metric 'SBX-22' 'Access' 'Guest accounts with Owner/Contributor in sandboxes' (@($rows | Where-Object Guest).Count) ($(if (@($rows | Where-Object Guest).Count) { 'REVIEW' }))
        Add-Metric 'SBX-22' 'Access' 'Privileged assignments to deleted principals' (@($rows | Where-Object PrincipalName -eq 'UNRESOLVED').Count)
    }
    $mi = Invoke-ARG -Subscription $SbxSubs "resources | where isnotnull(identity) and tostring(identity.type) != 'None' | project subscriptionId, type, name, identity = tostring(identity.type)"
    Add-Metric 'SBX-23' 'Access' 'Sandbox resources with managed identities (check none hold rights outside sandbox)' @($mi).Count
    $miIds = Invoke-ARG -Subscription $SbxSubs "resources | where type =~ 'microsoft.managedidentity/userassignedidentities' | project principalId = tostring(properties.principalId), name"
    if (@($miIds).Count) {
        $allRa = Invoke-ARG "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | project scope = tostring(properties.scope), principalId = tostring(properties.principalId)"
        $leak = @($allRa | Where-Object { $_.principalId -in $miIds.principalId -and -not ($_.scope -match '^/subscriptions/([^/]+)' -and $Matches[1] -in $SbxSubs) })
        Save-Csv $leak 'Sandbox-IdentitiesWithRightsOutsideSandbox'
        Add-Metric 'SBX-23' 'Access' 'Sandbox user-assigned identities with role assignments OUTSIDE sandbox' $leak.Count ($(if ($leak.Count) { 'HIGH' } else { 'OK' }))
    }
}

Save-Csv $script:Summary 'Sandbox-Summary'
Save-Csv $script:Errors 'Errors'
Stop-Transcript | Out-Null
Write-Host "`nDone. Results in $($script:OutDir). Open Sandbox-Summary.csv first (CheckId matches the Sandbox Checklist tab)." -ForegroundColor Green
