<#
.SYNOPSIS
    Pre-flight: confirms the assessor account can see the whole estate before running scripts 01 and 02. Read-only.
.EXAMPLE
    .\03-Test-AssessmentAccess.ps1 -TenantId <tenant> -SandboxSubscriptionIds <id1>,<id2>
#>
[CmdletBinding()]
param([string]$TenantId, [string[]]$SandboxSubscriptionIds = @())
. (Join-Path $PSScriptRoot '00-Common.ps1')
$R = [System.Collections.Generic.List[object]]::new()
function Add-R($Id, $Check, $Status, $Detail) { $R.Add([pscustomobject]@{ CheckId = $Id; Check = $Check; Status = $Status; Detail = "$Detail" }) }

Add-R 'PRE-01' 'PowerShell version' ($(if ($PSVersionTable.PSVersion.Major -ge 7) { 'PASS' } else { 'WARN' })) "$($PSVersionTable.PSVersion) (7.x recommended)"
foreach ($m in 'Az.Accounts', 'Az.Resources', 'Az.ResourceGraph') {
    $v = Get-Module -ListAvailable $m | Sort-Object Version -Descending | Select-Object -First 1
    Add-R 'PRE-02' "Module $m" ($(if ($v) { 'PASS' } else { 'FAIL' })) ($(if ($v) { $v.Version } else { "Install-Module $m -Scope CurrentUser" }))
}
try { $ctx = Connect-Assessment -TenantId $TenantId; Add-R 'PRE-03' 'Signed in' 'PASS' "$($ctx.Account.Id) / tenant $($ctx.Tenant.Id)" } catch { Add-R 'PRE-03' 'Signed in' 'FAIL' $_.Exception.Message; $R | Format-Table -Wrap; return }
$tid = $ctx.Tenant.Id
$armSubs = @(Get-AzSubscription -TenantId $tid)
$argSubs = Invoke-ARG "resourcecontainers | where type == 'microsoft.resources/subscriptions' | project subscriptionId"
Add-R 'PRE-04' 'Subscriptions visible (ARM / Resource Graph)' ($(if ($armSubs.Count -and $armSubs.Count -eq @($argSubs).Count) { 'PASS' } else { 'WARN' })) "$($armSubs.Count) / $(@($argSubs).Count) - ask the customer for the total; a gap means missing Reader"
$root = Invoke-AzRestMethod -Method GET -Path "/providers/Microsoft.Management/managementGroups/$($tid)?api-version=2021-04-01"
Add-R 'PRE-05' 'Read Tenant Root Group' ($(if ($root.StatusCode -eq 200) { 'PASS' } else { 'FAIL' })) "HTTP $($root.StatusCode) - Reader at Tenant Root Group (or top ALZ MG) needed"
$mgs = Invoke-ARG "resourcecontainers | where type == 'microsoft.management/managementgroups' | project name"
Add-R 'PRE-06' 'Management groups visible' ($(if (@($mgs).Count) { 'PASS' } else { 'FAIL' })) @($mgs).Count
$me = $ctx.Account.Id
try {
    $ra = Get-AzRoleAssignment -Scope "/providers/Microsoft.Management/managementGroups/$tid" -SignInName $me -ErrorAction Stop
    Add-R 'PRE-07' 'Your roles at Tenant Root Group' 'INFO' (($ra.RoleDefinitionName | Select-Object -Unique) -join ', ')
} catch { Add-R 'PRE-07' 'Your roles at Tenant Root Group' 'INFO' 'Could not read (normal for guest/SP sign-in)' }
$pol = Invoke-ARG "policyresources | where type =~ 'microsoft.authorization/policyassignments' | summarize count()"
Add-R 'PRE-08' 'Policy assignments visible' ($(if ($pol.count_) { 'PASS' } else { 'WARN' })) $pol.count_
$sec = Invoke-ARG "securityresources | where type =~ 'microsoft.security/pricings' | summarize count()"
Add-R 'PRE-09' 'Defender for Cloud data visible (Security Reader)' ($(if ($sec.count_) { 'PASS' } else { 'WARN' })) $sec.count_
$test = @($SandboxSubscriptionIds + @($armSubs | Select-Object -First 1 -ExpandProperty Id)) | Where-Object { $_ } | Select-Object -Unique
foreach ($s in $test) {
    try { $null = Get-SubscriptionCost -SubscriptionId $s -Days 7; Add-R 'PRE-10' "Cost Management read on $s" 'PASS' 'Cost query OK' }
    catch { Add-R 'PRE-10' "Cost Management read on $s" 'WARN' "Cost Management Reader needed: $($_.Exception.Message.Substring(0, [Math]::Min(150, $_.Exception.Message.Length)))" }
}
try { $null = Get-AzADUser -First 1 -ErrorAction Stop; Add-R 'PRE-11' 'Entra directory read (for -ResolvePrincipals)' 'PASS' '' } catch { Add-R 'PRE-11' 'Entra directory read (for -ResolvePrincipals)' 'WARN' 'Run 01/02 without -ResolvePrincipals' }
$R | Format-Table -AutoSize -Wrap
$R | Export-Csv (".\AccessCheck-{0}.csv" -f (Get-Date -Format yyyyMMdd-HHmmss)) -NoTypeInformation -Encoding UTF8
