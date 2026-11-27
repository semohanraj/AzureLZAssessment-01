Azure Landing Zone & Sandbox assessment - data-extraction scripts (ALL READ-ONLY)

Run from an admin workstation (PowerShell 7 recommended) with Az.Accounts, Az.Resources, Az.ResourceGraph.
Keep all files in the same folder (01 and 02 dot-source 00-Common.ps1).

Access the assessor needs: Reader at Tenant Root Group (or top ALZ MG), Security Reader,
Cost Management Reader on sandbox subscriptions, Entra Directory Readers (optional, for -ResolvePrincipals).

1. 03-Test-AssessmentAccess.ps1 -TenantId <tid> [-SandboxSubscriptionIds ...]   -> confirm visibility before you start
2. 01-Export-AzLandingZone.ps1 -TenantId <tid> -RequiredTags CostCenter,Owner,Environment -PlatformSubscriptionIds <mgmt>,<conn>,<id> -ResolvePrincipals
      -> ALZ-Export\Export-<time>\Summary.csv (CheckIds BIL/ORG/IAM/GOV/SEC/NET/MGT/BCD) + ~50 detail CSVs
3. 02-Export-AzSandbox.ps1 -TenantId <tid> -SandboxManagementGroupId <mg-id> -ResolvePrincipals
      -> Sandbox-Export\Export-<time>\Sandbox-Summary.csv (CheckIds SBX-xx) + detail CSVs
4. 04-ALZ-Sandbox-ResourceGraph-Queries.kql -> paste into Azure portal > Resource Graph Explorer (numbered ARG #1-#29)

Large estates: use 01 -SkipPerSubscription to skip per-subscription calls (diagnostics, contacts, budgets, locks).
Missing permissions or features show up in Errors.csv. They don't stop the run.
Review the scripts and test them in a non-production tenant before running them in a customer environment.
