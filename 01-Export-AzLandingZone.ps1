<#
.SYNOPSIS
    Read-only export of an Azure Landing Zone (platform + application landing zones) for an assessment
    aligned to the Cloud Adoption Framework (CAF) Azure landing zone design areas.

.DESCRIPTION
    Uses Azure Resource Graph and read-only ARM calls to collect: billing/subscriptions, management-group hierarchy,
    RBAC, Azure Policy (assignments, ALZ reference assignments, compliance, exemptions), Defender for Cloud,
    networking (hub/spoke or Virtual WAN, IP overlap, firewall, gateways, DDoS, private DNS, NSGs, routing, flow logs),
    management (Log Analytics, activity log export, agents, patching, alerts, Advisor), BCDR (backup, zones),
    data-service security baselines, cost guard-rails (budgets, locks, orphaned and retiring resources).

    Writes one CSV per area plus Summary.csv. Each Summary row carries the CheckId used in the
    "Landing Zone Checklist" tab of the assessment workbook and a Flag (HIGH / REVIEW / OK).

    The script NEVER changes anything.

.REQUIREMENTS
    - PowerShell 7.x (recommended) or Windows PowerShell 5.1
    - Modules: Az.Accounts, Az.Resources, Az.ResourceGraph
    - Azure RBAC: Reader at the Tenant Root Group (or the top ALZ management group) + Security Reader.
      Cost Management Reader for budgets. Entra Directory Readers if -ResolvePrincipals is used.
    - 00-Common.ps1 in the same folder.

.PARAMETER TenantId          Tenant to assess.
.PARAMETER RequiredTags      Tag names your tagging standard makes mandatory (checked on resource groups).
.PARAMETER PlatformSubscriptionIds  Optional: management, connectivity, identity subscription IDs (enables lock/role checks on platform).
.PARAMETER ResolvePrincipals Resolve Owner/UAA principal IDs to names (needs Entra read; slower).
.PARAMETER SkipPerSubscription  Skip the per-subscription ARM calls (diagnostic settings, contacts, budgets, locks) for very large estates.

.EXAMPLE
    .\01-Export-AzLandingZone.ps1 -TenantId <tenant-guid> -RequiredTags CostCenter,Owner,Environment -ResolvePrincipals
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$OutputPath = '.\ALZ-Export',
    [string[]]$RequiredTags = @('CostCenter', 'Owner', 'Environment'),
    [string[]]$PlatformSubscriptionIds = @(),
    [switch]$ResolvePrincipals,
    [switch]$SkipPerSubscription,
    [ValidateSet('AzureCloud', 'AzureUSGovernment', 'AzureChinaCloud')][string]$Environment = 'AzureCloud'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '00-Common.ps1')
$script:OutDir = Join-Path $OutputPath ("Export-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $script:OutDir 'Transcript.log') | Out-Null
$ctx = Connect-Assessment -TenantId $TenantId -Environment $Environment
$Tenant = $ctx.Tenant.Id
$Now = Get-Date

# ------------------------------------------------------------------ 1. Subscriptions & billing
$Subs = @()
Invoke-Section 'Subscriptions' {
    $q = @'
resourcecontainers
| where type == 'microsoft.resources/subscriptions'
| project subscriptionId, name, state = tostring(properties.state), quotaId = tostring(properties.subscriptionPolicies.quotaId),
          spendingLimit = tostring(properties.subscriptionPolicies.spendingLimit), chain = properties.managementGroupAncestorsChain, tags
'@
    $script:Subs = foreach ($s in (Invoke-ARG $q)) {
        $chain = @($s.chain)
        [pscustomobject]@{
            SubscriptionId = $s.subscriptionId; Name = $s.name; State = $s.state; OfferQuotaId = $s.quotaId; SpendingLimit = $s.spendingLimit
            ParentMG = $chain[0].displayName; ParentMGId = $chain[0].name
            MGPath = (($chain | ForEach-Object displayName)[($chain.Count - 1)..0] -join ' > ')
            Tags = (J $s.tags)
        }
    }
    Save-Csv $script:Subs 'Subscriptions'
    Add-Metric 'BIL-01' 'Billing & tenant' 'Subscriptions (total / enabled)' "$(@($Subs).Count) / $(@($Subs | Where-Object State -eq 'Enabled').Count)"
    $offers = ($Subs | Group-Object OfferQuotaId | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join '; '
    Add-Metric 'BIL-01' 'Billing & tenant' 'Offer types (quotaId)' $offers ($(if ($offers -match 'FreeTrial|MSDN|Sponsored|PayAsYouGo') { 'REVIEW: non-enterprise offers present' }))
    $rootSubs = @($Subs | Where-Object { $_.ParentMGId -eq $Tenant })
    Add-Metric 'ORG-03' 'Resource organisation' 'Subscriptions directly under Tenant Root Group' $rootSubs.Count ($(if ($rootSubs.Count) { 'HIGH: place under an ALZ management group' } else { 'OK' }))
}
Invoke-Section 'TenantSubscriptionPolicy' {
    $p = (Invoke-ArmGet '/providers/Microsoft.Subscription/policies/default?api-version=2021-10-01')[0]
    Save-Json $p 'Tenant-SubscriptionPolicy'
    Add-Metric 'BIL-03' 'Billing & tenant' 'Block subscriptions leaving tenant' $p.properties.blockSubscriptionsLeavingTenant ($(if (-not $p.properties.blockSubscriptionsLeavingTenant) { 'REVIEW' }))
    Add-Metric 'BIL-03' 'Billing & tenant' 'Block subscriptions entering tenant' $p.properties.blockSubscriptionsIntoTenant
}

# ------------------------------------------------------------------ 2. Management groups
$MGs = @()
Invoke-Section 'ManagementGroups' {
    $q = @'
resourcecontainers
| where type == 'microsoft.management/managementgroups'
| project mgId = name, displayName = tostring(properties.displayName), parent = tostring(properties.details.parent.name), chain = properties.details.managementGroupAncestorsChain
'@
    $script:MGs = foreach ($m in (Invoke-ARG $q)) {
        $chain = @($m.chain)
        [pscustomobject]@{ MGId = $m.mgId; DisplayName = $m.displayName; Parent = $m.parent; Depth = $chain.Count
            Path = ((@($chain | ForEach-Object displayName)[($chain.Count - 1)..0] + $m.displayName) -join ' > ')
            Subscriptions = @($Subs | Where-Object ParentMGId -eq $m.mgId).Count }
    }
    Save-Csv ($MGs | Sort-Object Path) 'ManagementGroups'
    Add-Metric 'ORG-01' 'Resource organisation' 'Management groups' @($MGs).Count
    $maxDepth = ($MGs | Measure-Object Depth -Maximum).Maximum
    Add-Metric 'ORG-02' 'Resource organisation' 'Max management-group depth below root' $maxDepth ($(if ($maxDepth -gt 4) { 'REVIEW: keep hierarchy flat (<= 3-4 levels)' } else { 'OK' }))
    $arche = [ordered]@{ Platform = 'platform'; Management = 'management'; Connectivity = 'connectivity'; Identity = 'identity'; 'Landing zones' = 'landing.?zones?|landingzones'; Corp = 'corp'; Online = 'online'; Sandbox = 'sandbox'; Decommissioned = 'decom' }
    foreach ($k in $arche.Keys) {
        $hit = $MGs | Where-Object { $_.DisplayName -match $arche[$k] -or $_.MGId -match $arche[$k] } | Select-Object -First 1
        Add-Metric 'ORG-01' 'Resource organisation' "ALZ archetype MG '$k'" ($(if ($hit) { $hit.Path } else { 'Not found' })) ($(if (-not $hit) { 'REVIEW' }))
    }
    Add-Metric 'ORG-11' 'Resource organisation' 'Empty management groups (no subs, no children)' (@($MGs | Where-Object { $_.Subscriptions -eq 0 -and -not ($MGs.Parent -contains $_.MGId) }).Count)
}
Invoke-Section 'HierarchySettings' {
    $h = Invoke-AzRestMethod -Method GET -Path "/providers/Microsoft.Management/managementGroups/$Tenant/settings/default?api-version=2021-04-01"
    if ($h.StatusCode -eq 200) {
        $p = ($h.Content | ConvertFrom-Json).properties
        Add-Metric 'ORG-04' 'Resource organisation' 'Default MG for new subscriptions' $p.defaultManagementGroup ($(if (-not $p.defaultManagementGroup -or $p.defaultManagementGroup -match $Tenant) { 'REVIEW: new subscriptions land in Tenant Root Group' }))
        Add-Metric 'ORG-04' 'Resource organisation' 'Require write permission to create MGs' $p.requireAuthorizationForGroupCreation ($(if (-not $p.requireAuthorizationForGroupCreation) { 'REVIEW' }))
    } else { Add-Metric 'ORG-04' 'Resource organisation' 'Hierarchy settings' 'Not set (defaults: root MG, anyone can create MGs)' 'REVIEW' }
}

# ------------------------------------------------------------------ 3. RBAC
$RA = @()
Invoke-Section 'RBAC' {
    $defs = @{}
    foreach ($d in (Get-AzRoleDefinition)) { $defs[$d.Id] = $d.Name }
    $cq = @'
authorizationresources
| where type =~ 'microsoft.authorization/roledefinitions' and tostring(properties.type) == 'CustomRole'
| project id, roleName = tostring(properties.roleName), scopes = properties.assignableScopes, perms = properties.permissions
'@
    $custom = Invoke-ARG $cq
    foreach ($c in $custom) { $defs[($c.id -split '/')[-1]] = $c.roleName }
    Save-Csv ($custom | Select-Object roleName, id, @{n='AssignableScopes';e={ @($_.scopes) -join ';' }}, @{n='Permissions';e={ J $_.perms }}) 'RBAC-CustomRoles'
    Add-Metric 'IAM-05' 'Identity & access' 'Custom roles / with wildcard (*) actions' "$(@($custom).Count) / $(@($custom | Where-Object { (J $_.perms) -match '"actions":\[[^\]]*"\*"' }).Count)" 'REVIEW wildcard roles'
    $q = @'
authorizationresources
| where type =~ 'microsoft.authorization/roleassignments'
| project scope = tostring(properties.scope), roleGuid = tostring(split(tostring(properties.roleDefinitionId), '/')[-1]),
          principalType = tostring(properties.principalType), principalId = tostring(properties.principalId),
          createdOn = tostring(properties.createdOn), condition = tostring(properties.condition), subscriptionId
'@
    $raw = Invoke-ARG $q
    $names = @{}
    $script:RA = foreach ($a in $raw) {
        $role = $defs[$a.roleGuid]; if (-not $role) { $role = $a.roleGuid }
        $scopeType = if ($a.scope -eq '/') { 'Root (/)' } elseif ($a.scope -match '/managementGroups/') { 'ManagementGroup' } elseif ($a.scope -match '^/subscriptions/[^/]+$') { 'Subscription' } elseif ($a.scope -match '/resourceGroups/[^/]+$') { 'ResourceGroup' } else { 'Resource' }
        $pn = ''
        if ($ResolvePrincipals -and $role -in 'Owner', 'User Access Administrator', 'Role Based Access Control Administrator') {
            if (-not $names.ContainsKey($a.principalId)) {
                $o = $null
                try { $o = Get-AzADUser -ObjectId $a.principalId -ErrorAction Stop } catch { try { $o = Get-AzADGroup -ObjectId $a.principalId -ErrorAction Stop } catch { try { $o = Get-AzADServicePrincipal -ObjectId $a.principalId -ErrorAction Stop } catch { } } }
                $names[$a.principalId] = if ($o) { ($o.UserPrincipalName, $o.DisplayName | Where-Object { $_ } | Select-Object -First 1) } else { 'UNRESOLVED (deleted?)' }
            }
            $pn = $names[$a.principalId]
        }
        [pscustomobject]@{ ScopeType = $scopeType; Scope = $a.scope; Role = $role; PrincipalType = $a.principalType; PrincipalId = $a.principalId; PrincipalName = $pn; Conditional = [bool]$a.condition; CreatedOn = $a.createdOn }
    }
    Save-Csv $RA 'RBAC-RoleAssignments'
    $priv = 'Owner', 'User Access Administrator', 'Role Based Access Control Administrator'
    $rootOwn = @($RA | Where-Object { $_.Role -in $priv -and ($_.ScopeType -eq 'Root (/)' -or $_.Scope -match "/managementGroups/$Tenant$") })
    Add-Metric 'IAM-01' 'Identity & access' 'Owner/UAA/RBAC Admin at root (/) or Tenant Root Group' $rootOwn.Count ($(if ($rootOwn.Count) { 'HIGH: remove standing root access; use PIM' } else { 'OK' }))
    $elev = @($RA | Where-Object { $_.ScopeType -eq 'Root (/)' -and $_.Role -eq 'User Access Administrator' })
    Add-Metric 'IAM-07' 'Identity & access' 'Elevated access (UAA at /) assignments' $elev.Count ($(if ($elev.Count) { 'HIGH: elevate access left on' }))
    $mgOwn = @($RA | Where-Object { $_.ScopeType -eq 'ManagementGroup' -and $_.Role -in $priv })
    Add-Metric 'IAM-02' 'Identity & access' 'Privileged role assignments at MG scope' $mgOwn.Count 'REVIEW'
    $subOwners = $RA | Where-Object { $_.ScopeType -eq 'Subscription' -and $_.Role -eq 'Owner' } | Group-Object { ($_.Scope -split '/')[2] }
    $many = @($subOwners | Where-Object Count -gt 3)
    Add-Metric 'IAM-02' 'Identity & access' 'Subscriptions with more than 3 direct Owner assignments' $many.Count ($(if ($many.Count) { 'REVIEW' }))
    $users = @($RA | Where-Object { $_.PrincipalType -eq 'User' -and $_.ScopeType -in 'Root (/)', 'ManagementGroup', 'Subscription' })
    Add-Metric 'IAM-03' 'Identity & access' 'Direct user assignments at MG/subscription scope (prefer groups)' $users.Count ($(if ($users.Count -gt 20) { 'REVIEW' }))
    $spOwn = @($RA | Where-Object { $_.PrincipalType -eq 'ServicePrincipal' -and $_.Role -in $priv -and $_.ScopeType -in 'Root (/)', 'ManagementGroup', 'Subscription' })
    Add-Metric 'IAM-09' 'Identity & access' 'Service principals/managed identities with Owner/UAA at MG/sub scope' $spOwn.Count ($(if ($spOwn.Count) { 'REVIEW: least privilege for pipelines/policy identities' }))
    $uaa = @($RA | Where-Object { $_.Role -in 'User Access Administrator', 'Role Based Access Control Administrator' -and -not $_.Conditional })
    Add-Metric 'IAM-04' 'Identity & access' 'UAA / RBAC Admin assignments without conditions' $uaa.Count ($(if ($uaa.Count) { 'REVIEW: constrain with conditions (ABAC delegation)' }))
    if ($ResolvePrincipals) { Add-Metric 'IAM-10' 'Identity & access' 'Privileged assignments to unresolved (deleted) principals' (@($RA | Where-Object PrincipalName -like 'UNRESOLVED*').Count) 'REVIEW' }
    if ($PlatformSubscriptionIds) {
        $pu = @($RA | Where-Object { $_.Role -in 'Owner', 'Contributor' -and $_.PrincipalType -eq 'User' -and (($_.Scope -split '/')[2] -in $PlatformSubscriptionIds) })
        Add-Metric 'IAM-11' 'Identity & access' 'Standing Owner/Contributor user assignments on platform subscriptions' $pu.Count ($(if ($pu.Count) { 'HIGH: use PIM-eligible groups' }))
    }
}

# ------------------------------------------------------------------ 4. Azure Policy
$PA = @()
Invoke-Section 'PolicyAssignments' {
    $q = @'
policyresources
| where type =~ 'microsoft.authorization/policyassignments'
| project id, name, displayName = tostring(properties.displayName), scope = tostring(properties.scope),
          enforcementMode = tostring(properties.enforcementMode), definitionId = tostring(properties.policyDefinitionId),
          identityType = tostring(identity.type), parameters = tostring(properties.parameters), notScopes = tostring(properties.notScopes)
'@
    $script:PA = Invoke-ARG $q
    if (-not @($PA).Count) {
        Write-Warning 'Resource Graph returned no assignments; falling back to ARM per management group'
        $script:PA = foreach ($m in $MGs) {
            foreach ($a in (Invoke-ArmGet "/providers/Microsoft.Management/managementGroups/$($m.MGId)/providers/Microsoft.Authorization/policyAssignments?`$filter=atExactScope()&api-version=2022-06-01")) {
                [pscustomobject]@{ id = $a.id; name = $a.name; displayName = $a.properties.displayName; scope = $a.properties.scope; enforcementMode = $a.properties.enforcementMode; definitionId = $a.properties.policyDefinitionId; identityType = $a.identity.type; parameters = (J $a.properties.parameters); notScopes = (J $a.properties.notScopes) }
            }
        }
    }
    $mgName = @{}; foreach ($m in $MGs) { $mgName[$m.MGId] = $m.DisplayName }
    $rows = $PA | Select-Object name, displayName, @{n='ScopeName';e={ if ($_.scope -match '/managementGroups/([^/]+)$') { 'MG: ' + $mgName[$Matches[1]] } else { $_.scope } }}, scope, enforcementMode,
        @{n='Type';e={ if ($_.definitionId -match 'policySetDefinitions') { 'Initiative' } else { 'Policy' } }}, @{n='BuiltIn';e={ $_.definitionId -like '/providers/Microsoft.Authorization/*' }}, definitionId, identityType, notScopes
    Save-Csv $rows 'Policy-Assignments'
    Add-Metric 'GOV-01' 'Governance' 'Policy assignments (MG / subscription / RG)' "$(@($PA | Where-Object scope -match 'managementGroups').Count) / $(@($PA | Where-Object { $_.scope -match '^/subscriptions/[^/]+$' }).Count) / $(@($PA | Where-Object scope -match 'resourceGroups').Count)"
    $dne = @($PA | Where-Object enforcementMode -eq 'DoNotEnforce')
    Add-Metric 'GOV-02' 'Governance' 'Assignments in DoNotEnforce mode' $dne.Count ($(if ($dne.Count) { 'REVIEW: audit-only by enforcement mode' }))
    $alz = [ordered]@{
        'Deploy-MDFC-Config' = 'Root'; 'Deploy-AzActivity-Log' = 'Root'; 'Deploy-Diag-Logs|Deploy-Resource-Diag' = 'Root'; 'Deploy-MDEndpoints' = 'Root'
        'Deploy-MDFC-OssDb' = 'Root'; 'Deploy-MDFC-SqlAtp' = 'Root'; 'Enforce-ACSB' = 'Root'; 'Audit-UnusedResources' = 'Root'; 'Audit-ResourceRGLocation' = 'Root'
        'Deny-Classic-Resources' = 'Root'; 'Deny-UnmanagedDisk' = 'Root'; 'Audit-TrustedLaunch' = 'Root'; 'Audit-ZoneResiliency' = 'Root'
        'Enable-DDoS-VNET' = 'Connectivity / Landing zones'; 'Deny-Public-IP' = 'Identity'; 'Deny-MgmtPorts-Internet' = 'Identity / Landing zones'
        'Deny-Subnet-Without-Nsg' = 'Identity / Landing zones'; 'Deploy-VM-Backup' = 'Identity / Landing zones'; 'Deny-IP-forwarding' = 'Landing zones'
        'Deny-Storage-http' = 'Landing zones'; 'Enforce-TLS-SSL' = 'Landing zones'; 'Deploy-AzSqlDb-Auditing' = 'Landing zones'; 'Deploy-SQL-TDE' = 'Landing zones'
        'Deploy-SQL-Threat' = 'Landing zones'; 'Deny-Priv-Esc-AKS' = 'Landing zones'; 'Deny-Privileged-AKS' = 'Landing zones'; 'Enforce-AKS-HTTPS' = 'Landing zones'
        'Enforce-GR-KeyVault' = 'Landing zones'; 'Audit-AppGW-WAF' = 'Landing zones'; 'Deny-Public-Endpoints' = 'Corp'; 'Deny-Public-IP-On-NIC' = 'Corp'
        'Deploy-Private-DNS-Zones' = 'Corp'; 'Deny-HybridNetworking' = 'Corp'; 'Audit-PeDnsZones' = 'Corp'; 'Enforce-ALZ-Sandbox' = 'Sandbox'; 'Enforce-ALZ-Decomm' = 'Decommissioned'
        'Deploy-AMBA' = 'Various (Azure Monitor Baseline Alerts)' }
    $ref = foreach ($k in $alz.Keys) {
        $hit = @($PA | Where-Object { $_.name -match "^($k)" })
        [pscustomobject]@{ ReferenceAssignment = $k; ExpectedScope = $alz[$k]; Found = [bool]$hit.Count
            FoundAt = (($hit | ForEach-Object { if ($_.scope -match '/managementGroups/([^/]+)$') { $mgName[$Matches[1]] } else { $_.scope } }) -join '; ')
            Enforcement = (($hit.enforcementMode | Select-Object -Unique) -join ';') }
    }
    Save-Csv $ref 'Policy-ALZReferenceAssignments'
    Add-Metric 'GOV-01' 'Governance' 'ALZ reference assignments found (by name)' "$(@($ref | Where-Object Found).Count) of $(@($ref).Count)" 'REVIEW: names differ by ALZ version / custom builds - check equivalents'
    $defIds = ($PA.definitionId | Select-Object -Unique) -join ' '
    Add-Metric 'GOV-06' 'Governance' 'Allowed locations policy assigned' ($defIds -match 'e56962a6-4747-49cd-b67b-bf8b01975c4c|e765b5de-1225-4ba3-bd56-1ac6695af988' -or ($PA.displayName -match 'allowed locations')) 
    Add-Metric 'GOV-07' 'Governance' 'Tag require/inherit policies assigned' ([bool]@($PA | Where-Object { $_.displayName -match 'tag' }).Count)
    $mi = @($PA | Where-Object { $_.identityType -and $_.identityType -ne 'None' })
    Add-Metric 'GOV-13' 'Governance' 'Assignments with managed identity (DINE/Modify)' $mi.Count
}
Invoke-Section 'PolicyDefinitions' {
    $q = @'
policyresources
| where type in~ ('microsoft.authorization/policydefinitions','microsoft.authorization/policysetdefinitions')
| where tostring(properties.policyType) == 'Custom'
| project type, name, displayName = tostring(properties.displayName), category = tostring(properties.metadata.category), id
'@
    $cd = Invoke-ARG $q
    Save-Csv $cd 'Policy-CustomDefinitions'
    Add-Metric 'GOV-05' 'Governance' 'Custom policy definitions / initiatives' "$(@($cd | Where-Object type -match 'policydefinitions$').Count) / $(@($cd | Where-Object type -match 'policysetdefinitions$').Count)"
}
Invoke-Section 'PolicyCompliance' {
    $q = @'
policyresources
| where type =~ 'microsoft.policyinsights/policystates'
| summarize Resources = count() by subscriptionId, assignment = tostring(properties.policyAssignmentName), assignmentScope = tostring(properties.policyAssignmentScope),
            definition = tostring(properties.policyDefinitionName), reference = tostring(properties.policyDefinitionReferenceId), state = tostring(properties.complianceState)
'@
    $st = Invoke-ARG $q
    Save-Csv ($st | Where-Object state -eq 'NonCompliant' | Sort-Object Resources -Descending) 'Policy-NonCompliance'
    $tot = ($st | Measure-Object Resources -Sum).Sum; $nc = ($st | Where-Object state -eq 'NonCompliant' | Measure-Object Resources -Sum).Sum
    if ($tot) { Add-Metric 'GOV-03' 'Governance' 'Policy compliance (% compliant evaluations)' ([math]::Round(100 * ($tot - $nc) / $tot, 1)) ($(if (($tot - $nc) / $tot -lt 0.8) { 'REVIEW' })) }
    $bySub = $st | Group-Object subscriptionId | ForEach-Object { $t = ($_.Group | Measure-Object Resources -Sum).Sum; $n = ($_.Group | Where-Object state -eq 'NonCompliant' | Measure-Object Resources -Sum).Sum
        [pscustomobject]@{ SubscriptionId = $_.Name; Name = ($Subs | Where-Object SubscriptionId -eq $_.Name).Name; Evaluations = $t; NonCompliant = $n; PctCompliant = [math]::Round(100 * ($t - $n) / [math]::Max($t, 1), 1) } }
    Save-Csv ($bySub | Sort-Object PctCompliant) 'Policy-ComplianceBySubscription'
}
Invoke-Section 'PolicyExemptions' {
    $q = @'
policyresources
| where type =~ 'microsoft.authorization/policyexemptions'
| project name, displayName = tostring(properties.displayName), category = tostring(properties.exemptionCategory),
          expiresOn = tostring(properties.expiresOn), assignment = tostring(properties.policyAssignmentId), id
'@
    $ex = Invoke-ARG $q
    Save-Csv $ex 'Policy-Exemptions'
    $noExp = @($ex | Where-Object { -not $_.expiresOn }); $expired = @($ex | Where-Object { $_.expiresOn -and [datetime]$_.expiresOn -lt $Now })
    Add-Metric 'GOV-04' 'Governance' 'Exemptions total / without expiry / expired' "$(@($ex).Count) / $($noExp.Count) / $($expired.Count)" ($(if ($noExp.Count) { 'REVIEW: set expiry on waivers' }))
}

# ------------------------------------------------------------------ 5. Security (Defender for Cloud + service baselines)
Invoke-Section 'DefenderPlans' {
    $q = @'
securityresources
| where type =~ 'microsoft.security/pricings'
| project subscriptionId, plan = name, tier = tostring(properties.pricingTier), subPlan = tostring(properties.subPlan)
'@
    $pr = Invoke-ARG $q
    $pivot = $pr | Group-Object subscriptionId | ForEach-Object {
        $o = [ordered]@{ SubscriptionId = $_.Name; Name = ($Subs | Where-Object SubscriptionId -eq $_.Name).Name }
        foreach ($p in $_.Group) { $o[$p.plan] = "$($p.tier)$(if ($p.subPlan) { " ($($p.subPlan))" })" }
        [pscustomobject]$o }
    Save-Csv $pivot 'Security-DefenderPlans'
    foreach ($plan in 'CloudPosture', 'VirtualMachines', 'StorageAccounts', 'KeyVaults', 'SqlServers', 'Arm', 'Containers', 'AppServices') {
        $on = @($pr | Where-Object { $_.plan -eq $plan -and $_.tier -eq 'Standard' }).Count
        Add-Metric 'SEC-01' 'Security' "Defender plan '$plan' on (subscriptions)" "$on of $(@($Subs | Where-Object State -eq 'Enabled').Count)" ($(if ($plan -in 'CloudPosture', 'Arm', 'KeyVaults' -and $on -lt @($Subs | Where-Object State -eq 'Enabled').Count) { 'REVIEW' }))
    }
}
Invoke-Section 'SecureScore' {
    $q = @'
securityresources
| where type =~ 'microsoft.security/securescores' and name == 'ascScore'
| project subscriptionId, current = todouble(properties.score.current), max = todouble(properties.score.max), pct = todouble(properties.score.percentage)
'@
    $ss = Invoke-ARG $q
    Save-Csv ($ss | Select-Object subscriptionId, @{n='Name';e={ $id = $_.subscriptionId; ($Subs | Where-Object SubscriptionId -eq $id).Name }}, current, max, @{n='Percent';e={ [math]::Round(100 * $_.pct, 1) }}) 'Security-SecureScore'
    if (@($ss).Count) { Add-Metric 'SEC-02' 'Security' 'Average Defender for Cloud secure score (%)' ([math]::Round(100 * ($ss | Measure-Object pct -Average).Average, 1)) }
    $q2 = @'
securityresources
| where type =~ 'microsoft.security/assessments' and tostring(properties.status.code) == 'Unhealthy'
| summarize UnhealthyResources = count() by Recommendation = tostring(properties.displayName), Severity = tostring(properties.metadata.severity)
| order by UnhealthyResources desc
'@
    $ua = Invoke-ARG $q2
    Save-Csv $ua 'Security-UnhealthyRecommendations'
    Add-Metric 'SEC-04' 'Security' 'High-severity recommendations with unhealthy resources' (@($ua | Where-Object Severity -eq 'High').Count) 'REVIEW'
}
Invoke-Section 'ServiceBaselines' {
    $kv = Invoke-ARG @'
resources | where type =~ 'microsoft.keyvault/vaults'
| project subscriptionId, resourceGroup, name, location, softDelete = tobool(properties.enableSoftDelete), purge = tobool(properties.enablePurgeProtection),
          rbac = tobool(properties.enableRbacAuthorization), publicNetworkAccess = tostring(properties.publicNetworkAccess), defaultAction = tostring(properties.networkAcls.defaultAction)
'@
    Save-Csv $kv 'Security-KeyVaults'
    Add-Metric 'SEC-05' 'Security' 'Key vaults without purge protection' (@($kv | Where-Object { -not $_.purge }).Count) 'REVIEW'
    Add-Metric 'SEC-05' 'Security' 'Key vaults using access policies (not RBAC)' (@($kv | Where-Object { -not $_.rbac }).Count) 'REVIEW'
    Add-Metric 'SEC-05' 'Security' 'Key vaults open to all networks' (@($kv | Where-Object { $_.publicNetworkAccess -ne 'Disabled' -and $_.defaultAction -ne 'Deny' }).Count) 'REVIEW'
    $st = Invoke-ARG @'
resources | where type =~ 'microsoft.storage/storageaccounts'
| project subscriptionId, resourceGroup, name, location, kind, sku = tostring(sku.name), blobPublic = tobool(properties.allowBlobPublicAccess),
          tls = tostring(properties.minimumTlsVersion), httpsOnly = tobool(properties.supportsHttpsTrafficOnly), publicNetworkAccess = tostring(properties.publicNetworkAccess),
          defaultAction = tostring(properties.networkAcls.defaultAction), sharedKey = tostring(properties.allowSharedKeyAccess), crossTenant = tostring(properties.allowCrossTenantReplication)
'@
    Save-Csv $st 'Security-StorageAccounts'
    Add-Metric 'SEC-06' 'Security' 'Storage accounts allowing anonymous blob access' (@($st | Where-Object blobPublic).Count) ($(if (@($st | Where-Object blobPublic).Count) { 'HIGH' }))
    Add-Metric 'SEC-06' 'Security' 'Storage accounts with TLS < 1.2 or HTTP allowed' (@($st | Where-Object { $_.tls -ne 'TLS1_2' -or $_.httpsOnly -eq $false }).Count) 'REVIEW'
    Add-Metric 'SEC-06' 'Security' 'Storage accounts open to all networks' (@($st | Where-Object { $_.publicNetworkAccess -ne 'Disabled' -and $_.defaultAction -ne 'Deny' }).Count) 'REVIEW'
    Add-Metric 'SEC-06' 'Security' 'Storage accounts allowing shared-key access' (@($st | Where-Object { $_.sharedKey -ne 'False' }).Count) 'REVIEW'
    $sql = Invoke-ARG @'
resources | where type =~ 'microsoft.sql/servers'
| project subscriptionId, resourceGroup, name, publicNetworkAccess = tostring(properties.publicNetworkAccess), tls = tostring(properties.minimalTlsVersion),
          entraOnly = tobool(properties.administrators.azureADOnlyAuthentication)
'@
    Save-Csv $sql 'Security-SqlServers'
    Add-Metric 'SEC-07' 'Security' 'SQL servers with public network access / without Entra-only auth' "$(@($sql | Where-Object publicNetworkAccess -ne 'Disabled').Count) / $(@($sql | Where-Object { -not $_.entraOnly }).Count)" 'REVIEW'
    $aks = Invoke-ARG @'
resources | where type =~ 'microsoft.containerservice/managedclusters'
| project subscriptionId, resourceGroup, name, version = tostring(properties.kubernetesVersion), private = tobool(properties.apiServerAccessProfile.enablePrivateCluster),
          authorizedIps = array_length(properties.apiServerAccessProfile.authorizedIPRanges), entra = tobool(properties.aadProfile.managed),
          localAccountsDisabled = tobool(properties.disableLocalAccounts), azurePolicy = tobool(properties.addonProfiles.azurepolicy.enabled), sku = tostring(sku.tier)
'@
    Save-Csv $aks 'Security-AKS'
    Add-Metric 'SEC-08' 'Security' 'AKS clusters public API without authorised IPs' (@($aks | Where-Object { -not $_.private -and -not $_.authorizedIps }).Count) 'REVIEW'
    $sen = Invoke-ARG @'
resources | where type =~ 'microsoft.operationsmanagement/solutions' and name startswith 'SecurityInsights'
| project subscriptionId, resourceGroup, name, workspace = tostring(properties.workspaceResourceId)
'@
    Save-Csv $sen 'Security-Sentinel'
    Add-Metric 'SEC-09' 'Security' 'Microsoft Sentinel workspaces (legacy solution marker)' @($sen).Count ($(if (-not @($sen).Count) { 'REVIEW: confirm SIEM in the Defender portal' }))
}

# ------------------------------------------------------------------ 6. Networking
$VNets = @()
Invoke-Section 'VirtualNetworks' {
    $script:VNets = Invoke-ARG @'
resources | where type =~ 'microsoft.network/virtualnetworks'
| project id, name, subscriptionId, resourceGroup, location, space = properties.addressSpace.addressPrefixes, ddos = tobool(properties.enableDdosProtection),
          ddosPlan = tostring(properties.ddosProtectionPlan.id), dns = properties.dhcpOptions.dnsServers, peerings = array_length(properties.virtualNetworkPeerings),
          subnets = array_length(properties.subnets)
'@
    Save-Csv ($VNets | Select-Object name, subscriptionId, resourceGroup, location, @{n='AddressSpace';e={ @($_.space) -join ';' }}, ddos, ddosPlan, @{n='DnsServers';e={ @($_.dns) -join ';' }}, peerings, subnets, id) 'Network-VNets'
    Add-Metric 'NET-01' 'Network' 'Virtual networks / regions' "$(@($VNets).Count) / $((@($VNets.location) | Select-Object -Unique).Count)"
    $ranges = foreach ($v in $VNets) { foreach ($c in @($v.space)) { $r = ConvertTo-IpRange $c; if ($r) { $r | Add-Member VNet $v.name -PassThru | Add-Member VNetId $v.id -PassThru } } }
    $ranges = @($ranges | Sort-Object Start)
    $ov = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $ranges.Count; $i++) { for ($j = $i + 1; $j -lt $ranges.Count -and $ranges[$j].Start -le $ranges[$i].End; $j++) {
        if ($ranges[$i].VNetId -ne $ranges[$j].VNetId) { $ov.Add([pscustomobject]@{ VNetA = $ranges[$i].VNet; CidrA = $ranges[$i].Cidr; VNetB = $ranges[$j].VNet; CidrB = $ranges[$j].Cidr }) } } }
    Save-Csv $ov 'Network-AddressOverlaps'
    Add-Metric 'NET-02' 'Network' 'Overlapping VNet address spaces (pairs)' $ov.Count ($(if ($ov.Count) { 'HIGH: blocks peering/routing; check IPAM' } else { 'OK' }))
    $customDns = @($VNets | Where-Object { @($_.dns).Count })
    Add-Metric 'NET-21' 'Network' 'VNets using custom DNS servers / Azure default' "$($customDns.Count) / $(@($VNets).Count - $customDns.Count)" 'REVIEW: spokes should use hub DNS (resolver/firewall DNS proxy)'
}
Invoke-Section 'Peerings' {
    $p = Invoke-ARG @'
resources | where type =~ 'microsoft.network/virtualnetworks'
| mv-expand p = properties.virtualNetworkPeerings | where isnotnull(p)
| project subscriptionId, vnet = name, vnetId = id, peering = tostring(p.name), remote = tostring(p.properties.remoteVirtualNetwork.id),
          state = tostring(p.properties.peeringState), sync = tostring(p.properties.peeringSyncLevel), gatewayTransit = tobool(p.properties.allowGatewayTransit),
          useRemoteGateways = tobool(p.properties.useRemoteGateways), forwarded = tobool(p.properties.allowForwardedTraffic)
'@
    Save-Csv $p 'Network-Peerings'
    $bad = @($p | Where-Object { $_.state -ne 'Connected' -or ($_.sync -and $_.sync -ne 'FullyInSync') })
    Add-Metric 'NET-03' 'Network' 'Peerings not Connected / not fully in sync' $bad.Count ($(if ($bad.Count) { 'HIGH' } else { 'OK' }))
    $hubs = $p | Group-Object vnetId | Sort-Object Count -Descending | Select-Object -First 3
    Add-Metric 'NET-01' 'Network' 'Most-peered VNets (likely hubs)' (($hubs | ForEach-Object { "$(($_.Name -split '/')[-1])=$($_.Count)" }) -join '; ')
    $spoke2spoke = @($p | Where-Object { -not $_.useRemoteGateways -and -not $_.gatewayTransit })
    Add-Metric 'NET-03' 'Network' 'Peerings with neither gateway transit nor remote gateway (possible spoke-to-spoke / mesh)' $spoke2spoke.Count 'REVIEW'
}
Invoke-Section 'Subnets' {
    $sn = Invoke-ARG @'
resources | where type =~ 'microsoft.network/virtualnetworks'
| mv-expand s = properties.subnets
| project subscriptionId, vnet = name, location, subnet = tostring(s.name), prefix = coalesce(tostring(s.properties.addressPrefix), tostring(s.properties.addressPrefixes)),
          nsg = tostring(s.properties.networkSecurityGroup.id), routeTable = tostring(s.properties.routeTable.id), natGateway = tostring(s.properties.natGateway.id),
          defaultOutbound = tostring(s.properties.defaultOutboundAccess), delegations = array_length(s.properties.delegations),
          ipConfigs = array_length(s.properties.ipConfigurations), privateEndpoints = array_length(s.properties.privateEndpoints)
'@
    Save-Csv $sn 'Network-Subnets'
    $exempt = 'GatewaySubnet|AzureFirewallSubnet|AzureFirewallManagementSubnet|RouteServerSubnet|AzureBastionSubnet'
    $noNsg = @($sn | Where-Object { -not $_.nsg -and $_.subnet -notmatch "^($exempt)$" })
    Add-Metric 'NET-12' 'Network' 'Subnets without NSG (excluding platform subnets)' $noNsg.Count ($(if ($noNsg.Count) { 'HIGH' } else { 'OK' }))
    $noRt = @($sn | Where-Object { -not $_.routeTable -and $_.subnet -notmatch "^($exempt)$" })
    Add-Metric 'NET-14' 'Network' 'Subnets without a route table (no UDR to firewall/NVA)' $noRt.Count 'REVIEW: expected in hub-spoke with central egress'
    $dob = @($sn | Where-Object { $_.defaultOutbound -ne 'false' -and -not $_.natGateway -and $_.subnet -notmatch "^($exempt)$" })
    Add-Metric 'NET-19' 'Network' 'Subnets relying on default outbound access (no explicit egress)' $dob.Count 'REVIEW: default outbound is retired for new VNets; use NAT GW/firewall'
}
Invoke-Section 'NSGRules' {
    $r = Invoke-ARG @'
resources | where type =~ 'microsoft.network/networksecuritygroups'
| mv-expand rule = properties.securityRules
| extend a = rule.properties
| where tostring(a.direction) == 'Inbound' and tostring(a.access) == 'Allow'
| extend src = tostring(a.sourceAddressPrefix), srcs = tostring(a.sourceAddressPrefixes), port = tostring(a.destinationPortRange), ports = strcat_array(a.destinationPortRanges, ',')
| where src in ('*', '0.0.0.0/0', 'Internet', 'Any') or srcs has '0.0.0.0/0'
| project subscriptionId, resourceGroup, nsg = name, rule = tostring(rule.name), priority = toint(a.priority), src, port, ports, protocol = tostring(a.protocol)
'@
    $risky = @($r | Where-Object { Test-PortExposed ("$($_.port),$($_.ports)") })
    Save-Csv $r 'Network-NSG-InternetInbound'
    Save-Csv $risky 'Network-NSG-ManagementPortsExposed'
    Add-Metric 'NET-13' 'Network' 'NSG rules allowing Internet to management/DB ports (22, 3389, 5985/6, 1433, 3306, 5432, *)' $risky.Count ($(if ($risky.Count) { 'HIGH' } else { 'OK' }))
}
Invoke-Section 'PublicIPs' {
    $pip = Invoke-ARG @'
resources | where type =~ 'microsoft.network/publicipaddresses'
| project subscriptionId, resourceGroup, name, location, sku = tostring(sku.name), ip = tostring(properties.ipAddress), allocation = tostring(properties.publicIPAllocationMethod),
          attachedTo = tostring(properties.ipConfiguration.id), natGateway = tostring(properties.natGateway.id), ddosMode = tostring(properties.ddosSettings.protectionMode), zones = strcat_array(zones, ',')
'@
    Save-Csv $pip 'Network-PublicIPs'
    Add-Metric 'NET-15' 'Network' 'Public IPs total / Basic SKU (retired) / unattached' "$(@($pip).Count) / $(@($pip | Where-Object sku -eq 'Basic').Count) / $(@($pip | Where-Object { -not $_.attachedTo -and -not $_.natGateway }).Count)" ($(if (@($pip | Where-Object sku -eq 'Basic').Count) { 'HIGH: Basic public IP retired' }))
    $vmPip = @($pip | Where-Object { $_.attachedTo -match '/networkInterfaces/' })
    Add-Metric 'NET-16' 'Network' 'Public IPs attached directly to VM NICs' $vmPip.Count ($(if ($vmPip.Count) { 'REVIEW: use Bastion / load balancer / firewall DNAT' }))
    Save-Csv $vmPip 'Network-VMPublicIPs'
}
Invoke-Section 'HubServices' {
    $fw = Invoke-ARG @'
resources | where type =~ 'microsoft.network/azurefirewalls'
| project subscriptionId, resourceGroup, name, location, sku = tostring(properties.sku.name), tier = tostring(properties.sku.tier), policy = tostring(properties.firewallPolicy.id),
          threatIntel = tostring(properties.threatIntelMode), zones = strcat_array(zones, ','), hub = tostring(properties.virtualHub.id)
'@
    Save-Csv $fw 'Network-Firewalls'
    Add-Metric 'NET-04' 'Network' 'Azure Firewalls (Standard/Premium/Basic)' (($fw | Group-Object tier | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join '; ') ($(if (-not @($fw).Count) { 'REVIEW: confirm 3rd-party NVA or other egress control' }))
    Add-Metric 'NET-04' 'Network' 'Firewalls not zone-redundant / using classic rules (no policy)' "$(@($fw | Where-Object { -not $_.zones -and -not $_.hub }).Count) / $(@($fw | Where-Object { -not $_.policy }).Count)" 'REVIEW'
    $fp = Invoke-ARG @'
resources | where type =~ 'microsoft.network/firewallpolicies'
| project subscriptionId, name, tier = tostring(properties.sku.tier), threatIntel = tostring(properties.threatIntelMode), idps = tostring(properties.intrusionDetection.mode),
          dnsProxy = tobool(properties.dnsSettings.enableProxy), tlsInspection = isnotnull(properties.transportSecurity), basePolicy = tostring(properties.basePolicy.id)
'@
    Save-Csv $fp 'Network-FirewallPolicies'
    Add-Metric 'NET-05' 'Network' 'Firewall policies: threat intel Deny / IDPS Deny / DNS proxy on' "$(@($fp | Where-Object threatIntel -eq 'Deny').Count) / $(@($fp | Where-Object idps -eq 'Deny').Count) / $(@($fp | Where-Object dnsProxy).Count) of $(@($fp).Count)" 'REVIEW'
    $gw = Invoke-ARG @'
resources | where type =~ 'microsoft.network/virtualnetworkgateways'
| project subscriptionId, resourceGroup, name, location, gwType = tostring(properties.gatewayType), sku = tostring(properties.sku.name), activeActive = tobool(properties.activeActive),
          bgp = tobool(properties.enableBgp), generation = tostring(properties.vpnGatewayGeneration)
'@
    Save-Csv $gw 'Network-Gateways'
    $nonAz = @($gw | Where-Object { $_.sku -notmatch 'AZ$|^ErGw.*AZ|ErGwScale' -and $_.sku -ne 'Basic' })
    Add-Metric 'NET-06' 'Network' 'Gateways (VPN / ExpressRoute)' "$(@($gw | Where-Object gwType -eq 'Vpn').Count) / $(@($gw | Where-Object gwType -eq 'ExpressRoute').Count)"
    Add-Metric 'NET-06' 'Network' 'Gateways not zone-redundant (non-AZ SKU) / VPN not active-active' "$($nonAz.Count) / $(@($gw | Where-Object { $_.gwType -eq 'Vpn' -and -not $_.activeActive }).Count)" ($(if ($nonAz.Count) { 'REVIEW: non-AZ VPN SKUs are being migrated to AZ' }))
    $er = Invoke-ARG @'
resources | where type =~ 'microsoft.network/expressroutecircuits'
| project subscriptionId, name, location, tier = tostring(sku.tier), family = tostring(sku.family), provider = tostring(properties.serviceProviderProperties.serviceProviderName),
          peeringLocation = tostring(properties.serviceProviderProperties.peeringLocation), bandwidth = toint(properties.serviceProviderProperties.bandwidthInMbps),
          providerState = tostring(properties.serviceProviderProvisioningState)
'@
    Save-Csv $er 'Network-ExpressRouteCircuits'
    Add-Metric 'NET-07' 'Network' 'ExpressRoute circuits / distinct peering locations' "$(@($er).Count) / $((@($er.peeringLocation) | Select-Object -Unique).Count)" ($(if (@($er).Count -eq 1) { 'REVIEW: single circuit/location - no site resilience' }))
    $vh = Invoke-ARG @'
resources | where type =~ 'microsoft.network/virtualhubs'
| project subscriptionId, name, location, sku = tostring(properties.sku), prefix = tostring(properties.addressPrefix), routingPreference = tostring(properties.hubRoutingPreference),
          wan = tostring(properties.virtualWan.id), firewall = tostring(properties.azureFirewall.id), routingIntent = array_length(properties.routingIntent)
'@
    Save-Csv $vh 'Network-VirtualHubs'
    Add-Metric 'NET-01' 'Network' 'Topology' ($(if (@($vh).Count) { "Virtual WAN ($(@($vh).Count) hubs)" } elseif (@($fw).Count -or @($gw).Count) { 'Hub-and-spoke (customer-managed hub)' } else { 'No hub detected' }))
    $bas = Invoke-ARG "resources | where type =~ 'microsoft.network/bastionhosts' | project subscriptionId, name, location, sku = tostring(sku.name)"
    Save-Csv $bas 'Network-Bastion'
    Add-Metric 'NET-09' 'Network' 'Azure Bastion hosts' (($bas | ForEach-Object { "$($_.name) ($($_.sku), $($_.location))" }) -join '; ')
    $dd = Invoke-ARG "resources | where type =~ 'microsoft.network/ddosprotectionplans' | project subscriptionId, name, location, vnets = array_length(properties.virtualNetworks)"
    Save-Csv $dd 'Network-DDoSPlans'
    $vnetsWithPip = @($VNets | Where-Object { -not $_.ddos }).Count
    Add-Metric 'NET-08' 'Network' 'DDoS Network Protection plans / VNets not protected' "$(@($dd).Count) / $vnetsWithPip" ($(if (-not @($dd).Count) { 'REVIEW: consider DDoS Network or IP Protection for internet-facing workloads' }))
}
Invoke-Section 'DNSandPrivateLink' {
    $z = Invoke-ARG @'
resources | where type =~ 'microsoft.network/privatednszones'
| project subscriptionId, resourceGroup, name, links = toint(properties.numberOfVirtualNetworkLinks), records = toint(properties.numberOfRecordSets)
'@
    Save-Csv $z 'Network-PrivateDnsZones'
    $pl = @($z | Where-Object name -like 'privatelink.*')
    $dupes = @($pl | Group-Object name | Where-Object Count -gt 1)
    Add-Metric 'NET-10' 'Network' 'privatelink.* zones / duplicated zone names / subscriptions hosting them' "$($pl.Count) / $($dupes.Count) / $((@($pl.subscriptionId) | Select-Object -Unique).Count)" ($(if ($dupes.Count) { 'HIGH: duplicate privatelink zones break name resolution' }))
    $res = Invoke-ARG "resources | where type =~ 'microsoft.network/dnsresolvers' | project subscriptionId, name, location"
    Add-Metric 'NET-10' 'Network' 'Private DNS Resolvers' @($res).Count
    $pe = Invoke-ARG @'
resources | where type =~ 'microsoft.network/privateendpoints'
| mv-expand c = properties.privateLinkServiceConnections
| project subscriptionId, name, target = tostring(c.properties.privateLinkServiceId), groupIds = strcat_array(c.properties.groupIds, ','), state = tostring(c.properties.privateLinkServiceConnectionState.status)
'@
    Save-Csv $pe 'Network-PrivateEndpoints'
    Add-Metric 'NET-11' 'Network' 'Private endpoints / not Approved' "$(@($pe).Count) / $(@($pe | Where-Object state -ne 'Approved').Count)"
}
Invoke-Section 'RoutingAndMonitoring' {
    $rt = Invoke-ARG @'
resources | where type =~ 'microsoft.network/routetables'
| mv-expand r = properties.routes
| project subscriptionId, routeTable = name, disableBgp = tobool(properties.disableBgpRoutePropagation), subnets = array_length(properties.subnets),
          prefix = tostring(r.properties.addressPrefix), nextHopType = tostring(r.properties.nextHopType), nextHop = tostring(r.properties.nextHopIpAddress)
'@
    Save-Csv $rt 'Network-Routes'
    Add-Metric 'NET-14' 'Network' 'Route tables with 0.0.0.0/0 to VirtualAppliance' (@($rt | Where-Object { $_.prefix -eq '0.0.0.0/0' -and $_.nextHopType -eq 'VirtualAppliance' } | Select-Object -Unique routeTable).Count)
    $nw = Invoke-ARG "resources | where type =~ 'microsoft.network/networkwatchers' | project subscriptionId, location"
    $missing = foreach ($v in ($VNets | Select-Object subscriptionId, location -Unique)) { if (-not ($nw | Where-Object { $_.subscriptionId -eq $v.subscriptionId -and $_.location -eq $v.location })) { "$($v.subscriptionId)/$($v.location)" } }
    Add-Metric 'NET-17' 'Network' 'Subscription/regions with VNets but no Network Watcher' @($missing).Count ($(if (@($missing).Count) { 'REVIEW' }))
    $fl = Invoke-ARG @'
resources | where type =~ 'microsoft.network/networkwatchers/flowlogs'
| project subscriptionId, name, target = tostring(properties.targetResourceId), enabled = tobool(properties.enabled), retention = toint(properties.retentionPolicy.days),
          trafficAnalytics = tobool(properties.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration.enabled)
'@
    Save-Csv $fl 'Network-FlowLogs'
    Add-Metric 'NET-18' 'Network' 'Flow logs: VNet / NSG (NSG flow logs retired) / with traffic analytics' "$(@($fl | Where-Object target -match 'virtualNetworks').Count) / $(@($fl | Where-Object target -match 'networkSecurityGroups').Count) / $(@($fl | Where-Object trafficAnalytics).Count)" 'REVIEW: migrate to VNet flow logs'
    $waf = Invoke-ARG @'
resources | where type in~ ('microsoft.network/applicationgateways','microsoft.cdn/profiles','microsoft.network/frontdoors')
| project subscriptionId, type, name, sku = coalesce(tostring(properties.sku.tier), tostring(sku.name)), wafPolicy = coalesce(tostring(properties.firewallPolicy.id), tostring(properties.webApplicationFirewallConfiguration.enabled))
'@
    Save-Csv $waf 'Network-AppGwFrontDoor'
    Add-Metric 'NET-20' 'Network' 'App Gateways / Front Door profiles without a WAF policy' (@($waf | Where-Object { -not $_.wafPolicy -or $_.wafPolicy -eq 'false' }).Count) 'REVIEW'
}

# ------------------------------------------------------------------ 7. Management & monitoring
$VMs = @()
Invoke-Section 'LogAnalytics' {
    $law = Invoke-ARG @'
resources | where type =~ 'microsoft.operationalinsights/workspaces'
| project id, subscriptionId, resourceGroup, name, location, sku = tostring(properties.sku.name), retention = toint(properties.retentionInDays),
          dailyCapGb = todouble(properties.workspaceCapping.dailyQuotaGb), publicIngestion = tostring(properties.publicNetworkAccessForIngestion),
          localAuthDisabled = tobool(properties.features.disableLocalAuth)
'@
    Save-Csv $law 'Mgmt-LogAnalyticsWorkspaces'
    Add-Metric 'MGT-01' 'Management' 'Log Analytics workspaces / subscriptions hosting them' "$(@($law).Count) / $((@($law.subscriptionId) | Select-Object -Unique).Count)" ($(if (@($law).Count -gt 5) { 'REVIEW: workspace sprawl' }))
    Add-Metric 'MGT-01' 'Management' 'Workspaces with retention < 90 days' (@($law | Where-Object { $_.retention -lt 90 }).Count) 'REVIEW'
}
if (-not $SkipPerSubscription) {
Invoke-Section 'PerSubscription' {
    $diag = [System.Collections.Generic.List[object]]::new(); $contacts = [System.Collections.Generic.List[object]]::new()
    $budgets = [System.Collections.Generic.List[object]]::new(); $locks = [System.Collections.Generic.List[object]]::new()
    $en = @($Subs | Where-Object State -eq 'Enabled'); $i = 0
    foreach ($s in $en) {
        $i++; Write-Progress -Activity 'Per-subscription checks' -Status $s.Name -PercentComplete (100 * $i / $en.Count)
        try {
            $d = Invoke-ArmGet "/subscriptions/$($s.SubscriptionId)/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"
            $diag.Add([pscustomobject]@{ SubscriptionId = $s.SubscriptionId; Name = $s.Name; Settings = @($d).Count
                Workspaces = (($d.properties.workspaceId | Where-Object { $_ }) -join ';'); Storage = (($d.properties.storageAccountId | Where-Object { $_ }) -join ';')
                EventHub = (($d.properties.eventHubAuthorizationRuleId | Where-Object { $_ }) -join ';')
                Categories = (($d.properties.logs | Where-Object enabled | ForEach-Object category | Select-Object -Unique) -join ';') })
        } catch { $script:Errors.Add([pscustomobject]@{ Section = "ActivityLogDiag $($s.Name)"; Error = $_.Exception.Message }) }
        try {
            $c = Invoke-ArmGet "/subscriptions/$($s.SubscriptionId)/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview"
            $contacts.Add([pscustomobject]@{ SubscriptionId = $s.SubscriptionId; Name = $s.Name; Emails = (($c.properties.emails) -join ';')
                NotifyRoles = (J $c.properties.notificationsByRole); Sources = (J $c.properties.notificationsSources) })
        } catch { $contacts.Add([pscustomobject]@{ SubscriptionId = $s.SubscriptionId; Name = $s.Name; Emails = 'n/a'; NotifyRoles = ''; Sources = $_.Exception.Message }) }
        try {
            foreach ($b in (Invoke-ArmGet "/subscriptions/$($s.SubscriptionId)/providers/Microsoft.Consumption/budgets?api-version=2023-05-01")) {
                $budgets.Add([pscustomobject]@{ SubscriptionId = $s.SubscriptionId; Name = $s.Name; Budget = $b.name; Amount = $b.properties.amount; TimeGrain = $b.properties.timeGrain
                    CurrentSpend = $b.properties.currentSpend.amount; Unit = $b.properties.currentSpend.unit
                    Notifications = (($b.properties.notifications.PSObject.Properties | ForEach-Object { "$($_.Value.threshold)% $($_.Value.thresholdType) -> $(@($_.Value.contactEmails) + @($_.Value.contactGroups) -join ',')" }) -join ' | ') })
            }
        } catch { $script:Errors.Add([pscustomobject]@{ Section = "Budgets $($s.Name)"; Error = $_.Exception.Message }) }
        if (-not $PlatformSubscriptionIds -or $s.SubscriptionId -in $PlatformSubscriptionIds) {
            try { foreach ($l in (Invoke-ArmGet "/subscriptions/$($s.SubscriptionId)/providers/Microsoft.Authorization/locks?api-version=2020-05-01")) {
                $locks.Add([pscustomobject]@{ SubscriptionId = $s.SubscriptionId; Name = $s.Name; Lock = $l.name; Level = $l.properties.level; Scope = ($l.id -replace '/providers/Microsoft.Authorization/locks/.*$', '') }) } } catch { }
        }
    }
    Save-Csv $diag 'Mgmt-ActivityLogExport'; Save-Csv $contacts 'Security-Contacts'; Save-Csv $budgets 'Gov-Budgets'; Save-Csv $locks 'Gov-ResourceLocks'
    $noDiag = @($diag | Where-Object { -not $_.Workspaces })
    Add-Metric 'MGT-02' 'Management' 'Subscriptions NOT exporting activity log to Log Analytics' "$($noDiag.Count) of $($diag.Count)" ($(if ($noDiag.Count) { 'HIGH' } else { 'OK' }))
    $wsTargets = @($diag.Workspaces -split ';' | Where-Object { $_ } | Select-Object -Unique)
    Add-Metric 'MGT-02' 'Management' 'Distinct workspaces receiving activity logs' $wsTargets.Count ($(if ($wsTargets.Count -gt 2) { 'REVIEW: expected a central platform workspace' }))
    $noC = @($contacts | Where-Object { -not $_.Emails -or $_.Emails -eq 'n/a' })
    Add-Metric 'SEC-03' 'Security' 'Subscriptions without Defender security contact email' "$($noC.Count) of $($contacts.Count)" ($(if ($noC.Count) { 'REVIEW' }))
    $withBudget = @($budgets.SubscriptionId | Select-Object -Unique).Count
    Add-Metric 'GOV-08' 'Governance' 'Subscriptions with at least one budget' "$withBudget of $($en.Count)" ($(if ($withBudget -lt $en.Count) { 'REVIEW' }))
    Add-Metric 'GOV-09' 'Governance' 'Resource locks (in scope subscriptions)' $locks.Count ($(if (-not $locks.Count) { 'REVIEW: protect platform resources (hub, gateways, workspaces)' }))
}
}
Invoke-Section 'VMsAgentsPatching' {
    $script:VMs = Invoke-ARG @'
resources | where type =~ 'microsoft.compute/virtualmachines'
| project id = tolower(id), name, subscriptionId, resourceGroup, location, size = tostring(properties.hardwareProfile.vmSize), os = tostring(properties.storageProfile.osDisk.osType),
          zones = strcat_array(zones, ','), avset = tostring(properties.availabilitySet.id),
          patchMode = coalesce(tostring(properties.osProfile.windowsConfiguration.patchSettings.patchMode), tostring(properties.osProfile.linuxConfiguration.patchSettings.patchMode)),
          assessMode = coalesce(tostring(properties.osProfile.windowsConfiguration.patchSettings.assessmentMode), tostring(properties.osProfile.linuxConfiguration.patchSettings.assessmentMode)),
          bootDiag = tobool(properties.diagnosticsProfile.bootDiagnostics.enabled), unmanaged = isnotnull(properties.storageProfile.osDisk.vhd),
          securityType = tostring(properties.securityProfile.securityType), power = tostring(properties.extended.instanceView.powerState.code)
'@
    $ext = Invoke-ARG @'
resources | where type =~ 'microsoft.compute/virtualmachines/extensions'
| project vmId = tolower(tostring(split(id, '/extensions/')[0])), ext = tostring(properties.type)
'@
    $byVm = @{}; foreach ($e in $ext) { if (-not $byVm[$e.vmId]) { $byVm[$e.vmId] = @() }; $byVm[$e.vmId] += $e.ext }
    $bk = Invoke-ARG @'
recoveryservicesresources
| where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems'
| project src = tolower(tostring(properties.sourceResourceId)), workload = tostring(properties.workloadType), lastBackup = tostring(properties.lastBackupStatus), health = tostring(properties.healthStatus)
'@
    $bkIdx = @{}; foreach ($b in $bk) { if ($b.src) { $bkIdx[$b.src] = $b } }
    $rows = foreach ($v in $VMs) {
        $e = @($byVm[$v.id])
        [pscustomobject]@{ Name = $v.name; SubscriptionId = $v.subscriptionId; ResourceGroup = $v.resourceGroup; Location = $v.location; Size = $v.size; OS = $v.os; Power = $v.power
            Zones = $v.zones; AvailabilitySet = [bool]$v.avset; SecurityType = $v.securityType; PatchMode = $v.patchMode; AssessmentMode = $v.assessMode; BootDiagnostics = $v.bootDiag; UnmanagedDisk = $v.unmanaged
            AMA = [bool]($e -match 'AzureMonitor(Windows|Linux)Agent'); MMA = [bool]($e -match '^MicrosoftMonitoringAgent$|^OmsAgentForLinux$'); MDE = [bool]($e -match '^MDE\.')
            Backup = [bool]$bkIdx[$v.id]; LastBackup = $bkIdx[$v.id].lastBackup }
    }
    Save-Csv $rows 'Mgmt-VirtualMachines'
    $n = [math]::Max(@($rows).Count, 1)
    Add-Metric 'MGT-04' 'Management' 'VMs total / with AMA / still with legacy MMA' "$(@($rows).Count) / $(@($rows | Where-Object AMA).Count) / $(@($rows | Where-Object MMA).Count)" ($(if (@($rows | Where-Object MMA).Count) { 'HIGH: MMA retired - migrate to AMA' }))
    Add-Metric 'MGT-06' 'Management' 'VMs with periodic patch assessment (AutomaticByPlatform)' "$(@($rows | Where-Object AssessmentMode -eq 'AutomaticByPlatform').Count) of $(@($rows).Count)" 'REVIEW'
    Add-Metric 'MGT-06' 'Management' 'VMs with platform-orchestrated patching (AutomaticByPlatform)' "$(@($rows | Where-Object PatchMode -eq 'AutomaticByPlatform').Count) of $(@($rows).Count)"
    Add-Metric 'MGT-13' 'Management' 'VMs without boot diagnostics' (@($rows | Where-Object { -not $_.BootDiagnostics }).Count)
    Add-Metric 'BCD-01' 'BCDR' 'VMs protected by Azure Backup (%)' ([math]::Round(100 * @($rows | Where-Object Backup).Count / $n, 1)) ($(if (@($rows | Where-Object Backup).Count / $n -lt 0.8) { 'REVIEW: confirm non-backed-up VMs are stateless' }))
    Add-Metric 'BCD-06' 'BCDR' 'Protected items with last backup not Completed' (@($bk | Where-Object { $_.lastBackup -and $_.lastBackup -ne 'Completed' }).Count) 'REVIEW'
    Add-Metric 'BCD-03' 'BCDR' 'VMs in availability zones / availability sets / neither' "$(@($rows | Where-Object Zones).Count) / $(@($rows | Where-Object AvailabilitySet).Count) / $(@($rows | Where-Object { -not $_.Zones -and -not $_.AvailabilitySet }).Count)"
    Add-Metric 'SEC-10' 'Security' 'VMs with Defender for Endpoint extension' "$(@($rows | Where-Object MDE).Count) of $(@($rows).Count)"
    Add-Metric 'SEC-12' 'Security' 'VMs using Trusted Launch / Confidential' "$(@($rows | Where-Object { $_.SecurityType -match 'TrustedLaunch|Confidential' }).Count) of $(@($rows).Count)"
    $arc = Invoke-ARG "resources | where type =~ 'microsoft.hybridcompute/machines' | project name, subscriptionId, status = tostring(properties.status), os = tostring(properties.osName), agent = tostring(properties.agentVersion)"
    Save-Csv $arc 'Mgmt-ArcServers'
    Add-Metric 'MGT-11' 'Management' 'Azure Arc servers (connected / disconnected-expired)' "$(@($arc | Where-Object status -eq 'Connected').Count) / $(@($arc | Where-Object status -ne 'Connected').Count)"
}
Invoke-Section 'AlertsAndAdvisor' {
    $sh = Invoke-ARG @'
resources | where type =~ 'microsoft.insights/activitylogalerts'
| extend cond = tostring(properties.condition)
| project subscriptionId, name, enabled = tobool(properties.enabled), serviceHealth = cond has 'ServiceHealth', resourceHealth = cond has 'ResourceHealth', scopes = strcat_array(properties.scopes, ';')
'@
    Save-Csv $sh 'Mgmt-ActivityLogAlerts'
    $covered = @($sh | Where-Object { $_.serviceHealth -and $_.enabled } | ForEach-Object { $_.scopes -split ';' } | ForEach-Object { ($_ -split '/')[2] } | Select-Object -Unique)
    Add-Metric 'MGT-07' 'Management' 'Subscriptions with an enabled Service Health alert' "$($covered.Count) of $(@($Subs | Where-Object State -eq 'Enabled').Count)" 'REVIEW'
    $ag = Invoke-ARG "resources | where type =~ 'microsoft.insights/actiongroups' | project subscriptionId, name, enabled = tobool(properties.enabled), emails = array_length(properties.emailReceivers), webhooks = array_length(properties.webhookReceivers), itsm = array_length(properties.itsmReceivers), logicApps = array_length(properties.logicAppReceivers)"
    Save-Csv $ag 'Mgmt-ActionGroups'
    $ma = Invoke-ARG "resources | where type in~ ('microsoft.insights/metricalerts','microsoft.insights/scheduledqueryrules') | summarize count() by type, subscriptionId"
    Add-Metric 'MGT-08' 'Management' 'Action groups / metric + log alert rules' "$(@($ag).Count) / $(($ma | Measure-Object count_ -Sum).Sum)"
    $amba = @($PA | Where-Object { $_.name -match 'AMBA|Alerting' -or $_.displayName -match 'Azure Monitor Baseline|AMBA' })
    Add-Metric 'MGT-10' 'Management' 'Azure Monitor Baseline Alerts (AMBA) assignments' $amba.Count ($(if (-not $amba.Count) { 'REVIEW' }))
    $dcr = Invoke-ARG "resources | where type =~ 'microsoft.insights/datacollectionrules' | project subscriptionId, name, location, kind"
    Add-Metric 'MGT-05' 'Management' 'Data collection rules' @($dcr).Count
    $adv = Invoke-ARG @'
advisorresources | where type =~ 'microsoft.advisor/recommendations'
| summarize Resources = count() by Category = tostring(properties.category), Impact = tostring(properties.impact), Problem = tostring(properties.shortDescription.problem)
| order by Resources desc
'@
    Save-Csv $adv 'Mgmt-AdvisorRecommendations'
    Add-Metric 'MGT-09' 'Management' 'Advisor recommendations (High impact) by category' (($adv | Where-Object Impact -eq 'High' | Group-Object Category | ForEach-Object { "$($_.Name)=$(($_.Group | Measure-Object Resources -Sum).Sum)" }) -join '; ')
}
Invoke-Section 'BackupVaults' {
    $rv = Invoke-ARG @'
resources | where type in~ ('microsoft.recoveryservices/vaults','microsoft.dataprotection/backupvaults')
| project subscriptionId, type, name, location, redundancy = coalesce(tostring(properties.redundancySettings.standardTierStorageRedundancy), tostring(properties.storageSettings[0].type)),
          crossRegionRestore = tostring(properties.redundancySettings.crossRegionRestore), softDelete = coalesce(tostring(properties.securitySettings.softDeleteSettings.softDeleteState), tostring(properties.securitySettings.softDeleteSettings.state)),
          immutability = tostring(properties.securitySettings.immutabilitySettings.state), publicNetworkAccess = tostring(properties.publicNetworkAccess)
'@
    Save-Csv $rv 'BCDR-Vaults'
    Add-Metric 'BCD-02' 'BCDR' 'Backup vaults / without immutability / soft delete not AlwaysOn' "$(@($rv).Count) / $(@($rv | Where-Object { $_.immutability -notin 'Unlocked', 'Locked' }).Count) / $(@($rv | Where-Object { $_.softDelete -ne 'AlwaysON' }).Count)" 'REVIEW'
    Add-Metric 'BCD-02' 'BCDR' 'Vaults using LRS' (@($rv | Where-Object redundancy -match 'Locally').Count) 'REVIEW'
}

# ------------------------------------------------------------------ 8. Tagging, regions, hygiene & retirements
Invoke-Section 'TagsRegionsHygiene' {
    $rg = Invoke-ARG "resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' | project subscriptionId, name, location, tags"
    $miss = foreach ($g in $rg) { $t = @(); if ($g.tags) { $t = $g.tags.PSObject.Properties.Name }
        $m = @($RequiredTags | Where-Object { $_ -notin $t }); if ($m) { [pscustomobject]@{ SubscriptionId = $g.subscriptionId; ResourceGroup = $g.name; MissingTags = ($m -join ';') } } }
    Save-Csv $miss 'Gov-ResourceGroupsMissingTags'
    Add-Metric 'ORG-07' 'Resource organisation' "Resource groups missing required tags ($($RequiredTags -join ','))" "$(@($miss).Count) of $(@($rg).Count)" ($(if (@($miss).Count) { 'REVIEW' }))
    $loc = Invoke-ARG "resources | summarize Resources = count() by location | order by Resources desc"
    Save-Csv $loc 'Org-ResourcesByRegion'
    Add-Metric 'ORG-08' 'Resource organisation' 'Regions in use (resources)' (($loc | Select-Object -First 8 | ForEach-Object { "$($_.location)=$($_.Resources)" }) -join '; ')
    $cnt = Invoke-ARG "resources | summarize Resources = count() by subscriptionId | order by Resources desc"
    Save-Csv $cnt 'Org-ResourcesBySubscription'
    $orph = Invoke-ARG @'
resources
| where (type =~ 'microsoft.compute/disks' and tostring(properties.diskState) == 'Unattached')
     or (type =~ 'microsoft.network/networkinterfaces' and isnull(properties.virtualMachine) and isnull(properties.privateEndpoint) and isnull(properties.privateLinkService))
     or (type =~ 'microsoft.network/publicipaddresses' and isnull(properties.ipConfiguration) and isnull(properties.natGateway))
     or (type =~ 'microsoft.network/networksecuritygroups' and isnull(properties.networkInterfaces) and isnull(properties.subnets))
     or (type =~ 'microsoft.web/serverfarms' and toint(properties.numberOfSites) == 0)
| project subscriptionId, resourceGroup, type, name, location, sku = tostring(sku.name)
'@
    Save-Csv $orph 'Gov-OrphanedResources'
    Add-Metric 'GOV-10' 'Governance' 'Orphaned resources (unattached disks/NICs/PIPs/NSGs, empty App Service plans)' (($orph | Group-Object type | ForEach-Object { "$(($_.Name -split '/')[-1])=$($_.Count)" }) -join '; ')
    $ret = Invoke-ARG @'
resources
| where type startswith 'microsoft.classic'
     or (type =~ 'microsoft.network/loadbalancers' and tostring(sku.name) == 'Basic')
     or (type =~ 'microsoft.network/publicipaddresses' and tostring(sku.name) == 'Basic')
     or (type =~ 'microsoft.compute/virtualmachines' and isnotnull(properties.storageProfile.osDisk.vhd))
     or (type =~ 'microsoft.compute/virtualmachines/extensions' and tostring(properties.type) in ('MicrosoftMonitoringAgent','OmsAgentForLinux'))
     or (type =~ 'microsoft.network/applicationgateways' and tostring(properties.sku.tier) in ('Standard','WAF'))
| project subscriptionId, resourceGroup, type, name, sku = coalesce(tostring(sku.name), tostring(properties.sku.tier), tostring(properties.type))
'@
    Save-Csv $ret 'Gov-RetiringServices'
    Add-Metric 'GOV-11' 'Governance' 'Resources on retired/retiring services (classic, Basic LB/IP, unmanaged disks, MMA, App GW v1)' (($ret | Group-Object type | ForEach-Object { "$(($_.Name -split '/')[-1])=$($_.Count)" }) -join '; ') ($(if (@($ret).Count) { 'HIGH' } else { 'OK' }))
}

# ------------------------------------------------------------------ Output
Save-Csv $script:Summary 'Summary'
Save-Csv $script:Errors 'Errors'
Stop-Transcript | Out-Null
Write-Host "`nDone. Results in $($script:OutDir). Open Summary.csv first (CheckId matches the Landing Zone Checklist tab)." -ForegroundColor Green
if ($script:Errors.Count) { Write-Warning "$($script:Errors.Count) section(s) not collected - see Errors.csv (usually permissions)." }
