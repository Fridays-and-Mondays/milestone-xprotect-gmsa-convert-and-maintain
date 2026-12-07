<#
  Grant-GmsactlDelegation.ps1 -- one-time delegation so a non-Domain-Admin account can run every
  gmsactl Active Directory step: create the per-host groups and gMSAs, add each recorder's computer
  account to its group, and move the VideoOS Kerberos SPNs (apply phase 6).

  Run once by a Domain Admin (or whoever owns the OUs), from any computer with the ActiveDirectory
  module. The rights go to a GROUP; put the gmsactl operators in it.

  Rights granted (nothing else; no rights on the domain root, Domain Controllers or other OUs):
    On -GmsaOu (the OU passed to gmsactl as -OuDn), this OU only:
      1. Create / delete group objects
      2. Create / delete msDS-GroupManagedServiceAccount objects (gMSAs)
    On objects inside -GmsaOu:
      3. Write the 'member' attribute of groups (add a recorder's computer account to its group)
      4. Write 'servicePrincipalName' of gMSAs (phase 6 adds the VideoOS SPNs)
    On each -ServiceAccountOu (where the recorders' current service accounts are), objects inside:
      5. Write 'servicePrincipalName' of user objects (phase 6 removes the VideoOS SPNs from them)
  Optional -ComputerOu: write 'servicePrincipalName' of computer objects there, only needed when VideoOS
  SPNs sit on computer accounts (services that ran as NETWORK SERVICE).

  Item 5 lets the group change the SPNs of EVERY user account in those OUs. Point -ServiceAccountOu
  at an OU that holds only service accounts.

  Add the operators to the group before they first use the AD tools against a domain controller: a DC's
  AD Web Services (which the ActiveDirectory cmdlets use) has been seen to keep an account's old group list
  until ADWS on that DC was restarted.

  Shows the current delegation and the change, and asks before writing. -Remove takes the same
  entries away. Tested (Server 2022 domain): with exactly these rights, an account that is not a
  Domain Admin ran gmsactl apply end to end, phase 6 included.
#>
param(
  [Parameter(Mandatory)] [string]$Group,              # group that receives the rights, e.g. 'Milestone gMSA Operators' (created if missing, in -GroupOu)
  [Parameter(Mandatory)] [string]$GmsaOu,             # DN of the OU for the gMSAs and groups (gmsactl -OuDn)
  [Parameter(Mandatory)] [string[]]$ServiceAccountOu, # DN(s) of the OU(s) holding the current recorder service accounts
  [string[]]$ComputerOu = @(),                        # optional: DN(s) of OUs whose computer accounts hold VideoOS SPNs
  [string]$GroupOu,                                   # where to create -Group if missing (default: -GmsaOu)
  [string]$Server,                                    # a WRITABLE domain controller (default: located)
  [switch]$Remove
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -WarningAction SilentlyContinue
$u = Read-Host 'Domain Admin account (DOMAIN\user)'
$cred = New-Object System.Management.Automation.PSCredential($u, (Read-Host "Password for $u" -AsSecureString))
if (-not $Server) { $Server = (Get-ADDomainController -Discover -Writable -Service ADWS -ForceDiscover).HostName | Select-Object -First 1 }
$A = @{ Server = $Server; Credential = $cred }
Write-Host "domain controller: $Server"

# schema GUIDs (fixed in every AD forest)
$G = @{
  group       = [guid]'bf967a9c-0de6-11d0-a285-00aa003049e2'
  gmsa        = [guid]'7b8b558a-93a5-4af7-adca-c017e67f1057'   # msDS-GroupManagedServiceAccount
  user        = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'
  computer    = [guid]'bf967a86-0de6-11d0-a285-00aa003049e2'
  member      = [guid]'bf9679c0-0de6-11d0-a285-00aa003049e2'   # attribute
  spn         = [guid]'f3a64788-5306-11d1-a9c5-0000f80367c1'   # servicePrincipalName attribute
}
$R = [System.DirectoryServices.ActiveDirectoryRights]; $I = [System.DirectoryServices.ActiveDirectorySecurityInheritance]
$Allow = [System.Security.AccessControl.AccessControlType]::Allow

$grp = Get-ADGroup -Filter "Name -eq '$Group'" @A
if (-not $grp) {
  if ($Remove) { throw "group '$Group' not found" }
  $path = if ($GroupOu) { $GroupOu } else { $GmsaOu }
  Write-Host "group '$Group' does not exist; it will be created in $path (global security)"
}
$sid = if ($grp) { $grp.SID } else { $null }

# the entries: OU DN -> list of @{ Rights; ObjectType; Inheritance; InheritedType; Text }
$plan = [ordered]@{}
$plan[$GmsaOu] = @(
  @{ Rights = $R::CreateChild -bor $R::DeleteChild; Obj = $G.group; Inh = $I::None;        InhT = [guid]::Empty; Text = 'create/delete groups (this OU)' },
  @{ Rights = $R::CreateChild -bor $R::DeleteChild; Obj = $G.gmsa;  Inh = $I::None;        InhT = [guid]::Empty; Text = 'create/delete gMSAs (this OU)' },
  @{ Rights = $R::WriteProperty;                    Obj = $G.member; Inh = $I::Descendents; InhT = $G.group;      Text = 'write member of groups (inside)' },
  @{ Rights = $R::WriteProperty;                    Obj = $G.spn;    Inh = $I::Descendents; InhT = $G.gmsa;       Text = 'write servicePrincipalName of gMSAs (inside)' })
foreach ($ou in $ServiceAccountOu) { $plan[$ou] = @(@{ Rights = $R::WriteProperty; Obj = $G.spn; Inh = $I::Descendents; InhT = $G.user; Text = 'write servicePrincipalName of users (inside)' }) }
foreach ($ou in $ComputerOu) { $plan[$ou] = @(@{ Rights = $R::WriteProperty; Obj = $G.spn; Inh = $I::Descendents; InhT = $G.computer; Text = 'write servicePrincipalName of computers (inside)' }) }

$verb = if ($Remove) { 'REMOVE' } else { 'ADD' }
Write-Host "`n$verb for group '$Group':"
foreach ($ou in $plan.Keys) {
  [void](Get-ADObject -Identity $ou @A)   # fails early on a wrong DN
  Write-Host "  $ou"; foreach ($e in $plan[$ou]) { Write-Host "    - $($e.Text)" }
}
if ((Read-Host "`nType YES to $($verb.ToLower()) these entries") -cne 'YES') { Write-Host 'nothing changed'; return }

if (-not $grp) {
  $grp = New-ADGroup -Name $Group -GroupScope Global -GroupCategory Security -Path $(if ($GroupOu) { $GroupOu } else { $GmsaOu }) -Description 'gmsactl operators: create gMSAs and groups, move VideoOS SPNs (delegated)' -PassThru @A
  Write-Host "created group $($grp.DistinguishedName)"
}
$sid = $grp.SID

New-PSDrive -Name GMSADELEG -PSProvider ActiveDirectory -Server $Server -Credential $cred -Root '//RootDSE/' | Out-Null
try {
  foreach ($ou in $plan.Keys) {
    $acl = Get-Acl "GMSADELEG:\$ou"
    foreach ($e in $plan[$ou]) {
      $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule $sid, $e.Rights, $Allow, $e.Obj, $e.Inh, $e.InhT
      if ($Remove) { [void]$acl.RemoveAccessRule($rule) } else { $acl.AddAccessRule($rule) }
    }
    Set-Acl "GMSADELEG:\$ou" $acl
    Write-Host "  ${ou}: done"
  }
} finally { Remove-PSDrive GMSADELEG -ErrorAction SilentlyContinue }

Write-Host "`nNow:"
Write-Host "  Add-ADGroupMember -Identity '$Group' -Members <gmsactl operator account>"
Write-Host '  Add the operator BEFORE it first uses the AD tools against a domain controller. A DC''s AD Web Services keeps an account''s'
Write-Host '  group list from its first use there (a member added afterwards can stay refused until ADWS on that DC is restarted).'
Write-Host '  If that happens: wait, point gmsactl at another writable DC (-AdServer), or restart ADWS on that DC (a DC change).'
Write-Host "  Run gmsactl with -OuDn '$GmsaOu'. At phase 6 enter the same account (gmsactl warns that the phase is then not a two-person change)."
