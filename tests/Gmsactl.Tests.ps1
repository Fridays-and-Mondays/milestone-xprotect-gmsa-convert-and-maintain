# Pester 5 -- gmsactl (deploy/gmsa/gmsactl): planner rules, matching permissions, failover-first order,
# pool capacity, and a full apply against the simulated fleet (no network, no AD).
BeforeAll {
  $root = Join-Path $PSScriptRoot '..'
  foreach ($f in 'Ui', 'Journal', 'Planner', 'Brief', 'Connect', 'Support', 'Status', 'Provider.Mock', 'Engine', 'Permissions', 'WinRmDiag', 'Retire', 'Rollback', 'Registration', 'Kerberos', 'Storage', 'Notify', 'Ntlm', 'Aliases') { . (Join-Path $root "lib\$f.ps1") }
  $script:FleetPath = Join-Path $root 'samples\mock-fleet.json'
  function New-TestWork { $d = Join-Path ([IO.Path]::GetTempPath()) ("gmsactl-" + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $d | Out-Null; return $d }
  function Get-Fleet { return (Get-Content -Raw $script:FleetPath | ConvertFrom-Json) }
  # discover -> plan -> apply against a fleet object; returns the mock state and plan
  function Invoke-Rehearsal {
    param([object]$Fleet, [hashtable]$PlanArgs = @{}, [string[]]$FailOn = @(), [string]$Work = (New-TestWork), [switch]$StopOnError, [scriptblock]$Setup = $null)
    $env:NO_COLOR = '1'
    $state = New-GmsaMockState $Fleet; $state.FailWorkerOn = $FailOn
    if ($Setup) { & $Setup $state }
    $p = Get-GmsaMockProvider $state
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $Work $Fleet.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $Fleet.ManagementServer -WorkDir $Work -Domain $Fleet.Domain -DnsDomain $Fleet.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv @PlanArgs
    $res = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $Work -Yes -SettleSec 0 -StopOnError:$StopOnError 6>$null
    return [pscustomobject]@{ State = $state; Plan = $plan; Inventory = $inv; Result = $res; Work = $Work; Provider = $p }
  }
}

Describe 'gMSA naming' {
  It 'names <h> as <g>' -ForEach @(
    @{ h = 'FO11'; g = 'safo11$' }, @{ h = 'REC11.example.local'; g = 'sarec11$' },
    @{ h = 'a-very-long-legacy-hostname-01'; g = 'saaverylongcc62$' }, @{ h = 'REC_01'; g = 'sarec01$' }, @{ h = 'x'; g = 'sax$' }) {
    Get-GmsactlGmsaName $h | Should -Be $g
  }
  It 'never exceeds the 15-character sAMAccountName cap' {
    (Get-GmsactlGmsaName 'a-very-long-legacy-hostname-01').TrimEnd('$').Length | Should -BeLessOrEqual 15
  }
  It 'uses another prefix: <h> with <p> as <g>' -ForEach @(
    @{ h = 'REC-01.example.local'; p = 'gmsa'; g = 'gmsarec01$' }, @{ h = 'Site_A-NVR.02'; p = 'g'; g = 'gsiteanvr$' },
    @{ h = 'a-very-long-legacy-hostname-01'; p = 'abcdef'; g = 'abcdefaverycc62$' }) {
    Get-GmsactlGmsaName $h $p | Should -Be $g
  }
  It 'refuses a prefix that is not 1-6 letters and digits starting with a letter: <p>' -ForEach @(@{ p = '1ab' }, @{ p = 'toolong' }, @{ p = 'a-b' }, @{ p = 'AB' }, @{ p = '' }) {
    { Get-GmsactlGmsaName 'REC-01' $p } | Should -Throw
  }
}

Describe 'gMSA name prefix setting' {
  AfterEach { $script:GmsaNamePrefix = 'sa'; $script:GmsaEarlierPrefixes = @() }
  It 'is sa until set, then saved; a change keeps the earlier prefix' {
    $w = New-TestWork
    Initialize-GmsaNamePrefix -WorkDir $w -ManagementServer 'ms10'
    $script:GmsaNamePrefix | Should -Be 'sa'
    Initialize-GmsaNamePrefix -WorkDir $w -ManagementServer 'ms10' -Prefix 'GM' 3>$null 6>$null
    $script:GmsaNamePrefix | Should -Be 'gm'
    $s = Read-GmsaSettings $w 'ms10'; $s.GmsaPrefix | Should -Be 'gm'; @($s.EarlierGmsaPrefixes) | Should -Be @('sa')
    $script:GmsaNamePrefix = 'sa'; Initialize-GmsaNamePrefix -WorkDir $w -ManagementServer 'ms10'
    $script:GmsaNamePrefix | Should -Be 'gm'
    { Initialize-GmsaNamePrefix -WorkDir $w -ManagementServer 'ms10' -Prefix 'bad-1' } | Should -Throw
  }
  It 'still treats a host converted under an earlier prefix as done' {
    $script:GmsaNamePrefix = 'gm'; $script:GmsaEarlierPrefixes = @('sa')
    $h = [pscustomobject]@{ Host = 'REC-01'; Roles = @('RecordingServer'); Reachable = $true; ColocatedMgmt = $false
      Services = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartName = 'EXAMPLE\sarec01$'; State = 'Running' }) }
    $d = Get-GmsaHostDecision $h 'EXAMPLE' 'P'
    $d.Action | Should -Be 'Done'; $d.Gmsa | Should -Be 'sarec01$'
    $script:GmsaEarlierPrefixes = @()
    (Get-GmsaHostDecision $h 'EXAMPLE' 'P').Action | Should -Be 'Report'
  }
}

Describe 'Account classification' {
  It 'classifies <s> as <k>' -ForEach @(
    @{ s = 'LocalSystem'; k = 'BuiltIn' }, @{ s = 'NT AUTHORITY\NetworkService'; k = 'BuiltIn' }, @{ s = 'NT AUTHORITY\NETWORK SERVICE'; k = 'BuiltIn' },
    @{ s = 'NetworkService'; k = 'BuiltIn' }, @{ s = 'NT SERVICE\MSSQLSERVER'; k = 'Virtual' }, @{ s = 'EXAMPLE\sarec001$'; k = 'Managed' },
    @{ s = '.\milestone'; k = 'LocalUser' }, @{ s = 'REC-01\milestone'; k = 'LocalUser' }, @{ s = 'EXAMPLE\svc-milestone'; k = 'DomainUser' },
    @{ s = 'svc@example.local'; k = 'DomainUser' }) {
    Get-GmsaAccountKind $s 'REC-01' | Should -Be $k
  }
  It 'treats NETWORK SERVICE as the computer account on the network' {
    Get-GmsaNetworkIdentity 'NT AUTHORITY\NetworkService' 'REC-01.example.local' 'EXAMPLE' | Should -Be 'EXAMPLE\REC-01$'
    Get-GmsaNetworkIdentity 'EXAMPLE\svc' 'REC-01' 'EXAMPLE' | Should -Be 'EXAMPLE\svc'
  }
}

Describe 'Host decisions' {
  BeforeAll {
    function New-H { param($svcAcct, [switch]$Mgmt, [bool]$Reach = $true)
      $s = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartName = $svcAcct; State = 'Running' })
      [pscustomobject]@{ Host = 'REC-01'; Roles = @('RecordingServer'); Reachable = $Reach; ColocatedMgmt = [bool]$Mgmt; Services = $s } }
  }
  It 'converts a user-account recorder' { (Get-GmsaHostDecision (New-H 'EXAMPLE\svc') 'EXAMPLE' 'P').Action | Should -Be 'Convert' }
  It 'reports a built-in recorder unless -IncludeBuiltIn' {
    (Get-GmsaHostDecision (New-H 'NT AUTHORITY\NetworkService') 'EXAMPLE' 'P').Action | Should -Be 'Report'
    (Get-GmsaHostDecision (New-H 'NT AUTHORITY\NetworkService') 'EXAMPLE' 'P' -IncludeBuiltIn).Action | Should -Be 'Convert'
  }
  It 'never converts a recorder on the Management Server host' { (Get-GmsaHostDecision (New-H 'EXAMPLE\svc' -Mgmt) 'EXAMPLE' 'P').Action | Should -Be 'Skip' }
  It 'is Done when already on its own gMSA' { (Get-GmsaHostDecision (New-H 'EXAMPLE\sarec01$') 'EXAMPLE' 'P').Action | Should -Be 'Done' }
  It 'leaves a host on some other managed account alone' { (Get-GmsaHostDecision (New-H 'EXAMPLE\gmsa-other$') 'EXAMPLE' 'P').Action | Should -Be 'Report' }
  It 'blocks an unreachable host' { (Get-GmsaHostDecision (New-H 'EXAMPLE\svc' -Reach $false) 'EXAMPLE' 'P').Action | Should -Be 'Blocked' }
}

Describe 'Matching file-server permissions' {
  It 'copies the outgoing account''s share right and NTFS rights' {
    $g = Get-GmsaMirrorGrant -Gmsa 'EXAMPLE\sa1$' -OldIdentities @('EXAMPLE\svc') `
      -ShareAces @([pscustomobject]@{ Account = 'EXAMPLE\svc'; Right = 'Read'; Type = 'Allow' }) `
      -NtfsAces @([pscustomobject]@{ Identity = 'EXAMPLE\svc'; Rights = 'ReadAndExecute, Synchronize'; Type = 'Allow' })
    $g.ShareRight | Should -Be 'Read'; $g.NtfsRights | Should -Be 'ReadAndExecute, Synchronize'; $g.Flags | Should -BeNullOrEmpty
  }
  It 'takes the highest share right when there are several' {
    $g = Get-GmsaMirrorGrant -Gmsa 'X\g$' -OldIdentities @('X\svc') -ShareAces @(
      [pscustomobject]@{ Account = 'X\svc'; Right = 'Read'; Type = 'Allow' }, [pscustomobject]@{ Account = 'X\svc'; Right = 'Full'; Type = 'Allow' })
    $g.ShareRight | Should -Be 'Full'
  }
  It 'does not copy a DENY and says so' {
    $g = Get-GmsaMirrorGrant -Gmsa 'X\g$' -OldIdentities @('X\svc') -NtfsAces @([pscustomobject]@{ Identity = 'X\svc'; Rights = 'Delete'; Type = 'Deny' })
    $g.Flags | Should -Contain 'old-account-ntfs-deny'; $g.NtfsRights | Should -Not -Match 'Delete'
  }
  It 'falls back to Change/Modify and flags review when access is only through a group' {
    $g = Get-GmsaMirrorGrant -Gmsa 'X\g$' -OldIdentities @('X\svc') -ShareAces @([pscustomobject]@{ Account = 'X\Recorders'; Right = 'Change'; Type = 'Allow' })
    $g.ShareRight | Should -Be 'Change'; $g.Flags | Should -Contain 'no-share-entry-for-old-account'; $g.Flags | Should -Contain 'no-ntfs-entry-for-old-account'
  }
  It 'needs nothing when the gMSA already has the rights (re-run)' {
    $aces = @([pscustomobject]@{ Account = 'X\svc'; Right = 'Change'; Type = 'Allow' }, [pscustomobject]@{ Account = 'X\g$'; Right = 'Change'; Type = 'Allow' })
    $nt = @([pscustomobject]@{ Identity = 'X\svc'; Rights = 'Modify, Synchronize'; Type = 'Allow' }, [pscustomobject]@{ Identity = 'X\g$'; Rights = 'Modify, Synchronize'; Type = 'Allow' })
    $g = Get-GmsaMirrorGrant -Gmsa 'X\g$' -OldIdentities @('X\svc') -ShareAces $aces -NtfsAces $nt
    $g.NeedShare | Should -BeFalse; $g.NeedNtfs | Should -BeFalse
  }
}

Describe 'Pool capacity' {
  It 'keeps one failover in reserve for a pool of two or more' { Get-GmsaPoolCapacity -Members 3 | Should -Be 2; Get-GmsaPoolCapacity -Members 2 | Should -Be 1 }
  It 'allows one at a time for a single-member pool' { Get-GmsaPoolCapacity -Members 1 | Should -Be 1 }
  It 'subtracts primaries already failed over, down to zero' { Get-GmsaPoolCapacity -Members 3 -AlreadyDown 2 | Should -Be 0; Get-GmsaPoolCapacity -Members 4 -AlreadyDown 1 | Should -Be 2 }
  It 'honours -Reserve and -MaxWave' { Get-GmsaPoolCapacity -Members 5 -Reserve 0 | Should -Be 5; Get-GmsaPoolCapacity -Members 5 -Reserve 0 -MaxWave 2 | Should -Be 2 }
}

Describe 'Plan for the sample fleet' {
  BeforeAll { $r = Invoke-Rehearsal (Get-Fleet) -FailOn @(); $script:P = $r.Plan; $script:Ids = @($P.Steps | ForEach-Object { $_.Id }) }
  It 'skips the recorder on the Management Server host and reports the built-in one' {
    ($P.Decisions | Where-Object Host -eq 'MS10').Action | Should -Be 'Skip'
    ($P.Decisions | Where-Object Host -eq 'REC15').Action | Should -Be 'Report'
  }
  It 'blocks a primary no failover covers, and creates no gMSA for it' {
    ($P.Decisions | Where-Object Host -eq 'REC16').Action | Should -Be 'Blocked'
    $Ids | Should -Not -Contain 'ad:REC16'
  }
  It 'orders AD, file servers, failovers, then primaries' {
    $phase = @($P.Steps | ForEach-Object { [int]$_.Phase })
    for ($i = 1; $i -lt $phase.Count; $i++) { $phase[$i] | Should -BeGreaterOrEqual $phase[$i - 1] }
    $lastFo = [array]::LastIndexOf([object[]]@($P.Steps.Kind), 'convert-failover'); $firstWave = [array]::IndexOf([object[]]@($P.Steps.Kind), 'convert-wave')
    $lastFo | Should -BeLessThan $firstWave
  }
  It 'grants file-server rights for every UNC archive path of a converting primary' {
    @($P.Steps | Where-Object Kind -eq 'fs-grant').Count | Should -Be 4
  }
  It 'converts pool members one at a time' {
    (@($P.Steps | Where-Object Id -eq 'fo:FO13').After) | Should -Contain 'fo:FO12'
  }
}

Describe 'Apply against the simulated fleet' {
  It 'never leaves a primary without cover and never exceeds pool capacity' {
    $r = Invoke-Rehearsal (Get-Fleet)
    $r.Result.failed | Should -Be 0
    @($r.State.Uncovered) | Should -BeNullOrEmpty
    $r.State.MaxOfflinePerPool['POOL-A'] | Should -BeLessOrEqual 1
  }
  It 'converts every failover recorder before any primary' {
    $r = Invoke-Rehearsal (Get-Fleet)
    $h = @($r.State.History | Where-Object { $_ -like 'convert *' })
    $fo = @('FO11', 'FO12', 'FO13')
    $lastFo = -1; $firstPrimary = 999
    for ($i = 0; $i -lt $h.Count; $i++) { $n = ($h[$i] -split ' ')[1]; if ($fo -contains $n) { $lastFo = $i } elseif ($i -lt $firstPrimary) { $firstPrimary = $i } }
    $lastFo | Should -BeLessThan $firstPrimary
  }
  It 'grants file-server rights before converting the recorder that uses them' {
    $r = Invoke-Rehearsal (Get-Fleet)
    $h = @($r.State.History)
    [array]::IndexOf($h, ($h | Where-Object { $_ -like 'grant *REC12 *' })) | Should -BeLessThan ([array]::IndexOf($h, ($h | Where-Object { $_ -like 'convert REC12 *' })))
  }
  It 'takes a 3-member pool down two primaries at a time, never more' {
    $f = Get-Fleet
    $f.Pools[0].Members += 'FO14'
    $f.Failovers += [pscustomobject]@{ Host = 'FO14'; Pool = 'POOL-A' }
    $f.Hosts += [pscustomobject]@{ Host = 'FO14'; Services = @(
      [pscustomobject]@{ Name = 'r'; DisplayName = 'Milestone XProtect Recording Server'; StartName = 'EXAMPLE\svc-milestone'; State = 'Running' },
      [pscustomobject]@{ Name = 'f'; DisplayName = 'Milestone XProtect Failover Server'; StartName = 'EXAMPLE\svc-milestone'; State = 'Running' }) }
    $r = Invoke-Rehearsal $f
    @($r.Plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Pool -eq 'POOL-A' } | ForEach-Object { @($_.Detail.Primaries).Count }) | Should -Be @(2, 1)
    $r.State.MaxOfflinePerPool['POOL-A'] | Should -Be 2
    @($r.State.Uncovered) | Should -BeNullOrEmpty
  }
  It 'with -StopOnError, stops after a failed conversion and leaves that primary recording' {
    $r = Invoke-Rehearsal (Get-Fleet) -FailOn @('REC12') -StopOnError
    $r.Result.failed | Should -Be 1
    ($r.State.Hosts['REC12'].Services | Where-Object DisplayName -eq 'Milestone XProtect Recording Server').State | Should -Be 'Running'
    @($r.State.History | Where-Object { $_ -like 'convert REC13*' }) | Should -BeNullOrEmpty
  }
  It 'checks the on-host task start before rebooting a host, and stops without a reboot when it cannot start' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $first = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-failover' })[0].Target
    $st.HostTaskFail = @((Get-GmsaShortName $first).ToUpper())
    $res = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    $res.failed | Should -BeGreaterThan 0
    @($st.History | Where-Object { $_ -like "reboot $first*" }) | Should -BeNullOrEmpty    # no reboot, so no lost standby
    @($st.History | Where-Object { $_ -like "convert $first*" }) | Should -BeNullOrEmpty
    @($st.History | Where-Object { $_ -like 'convert *' }) | Should -Not -BeNullOrEmpty      # the other hosts went ahead
    (Get-Content (Get-GmsaJournalPath $w $f.ManagementServer) -Raw) | Should -Match 'A specified logon session does not exist'
  }
  It 'checks a primary can start the worker before failing it over, and every pending host before apply starts' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $prim = [string](@(@($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' })[0].Detail.Primaries)[0].Host)
    $st.HostTaskFail = @((Get-GmsaShortName $prim).ToUpper())
    { Test-GmsaHostTasks -Provider $p -Plan $plan -WorkDir $w -StopOnError 6>$null } | Should -Throw '*Nothing was changed*'
    $ex = Test-GmsaHostTasks -Provider $p -Plan $plan -WorkDir $w 6>$null
    @($ex.Keys) | Should -Be @((Get-GmsaShortName $prim))
    $res = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 -Excluded $ex 6>$null
    $res.failed | Should -BeGreaterThan 0
    @($st.History | Where-Object { $_ -like "rec Stop $prim*" }) | Should -BeNullOrEmpty    # never failed over
  }
  It 'makes an existing gMSA allow its group before converting (the AD step found it already there)' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $fo = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-failover' })[0]
    $st.RetrievalMissing = @((([string]$fo.Detail.Gmsa -split '\\')[-1]).TrimEnd('$'))
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>&1 | Out-String
    $out | Should -Match "now allows group $([regex]::Escape([string]$fo.Detail.Group)) to retrieve its password"
    @($st.History | Where-Object { $_ -like 'retrieval *' }).Count | Should -Be 1
    $i = [array]::IndexOf(@($st.History), @($st.History | Where-Object { $_ -like 'retrieval *' })[0])
    $c = [array]::IndexOf(@($st.History), @($st.History | Where-Object { $_ -like "convert $($fo.Target)*" })[0])
    $i | Should -BeLessThan $c                                                    # fixed before the conversion
  }
  It 'resumes: a second apply of the same plan changes nothing' {
    $r = Invoke-Rehearsal (Get-Fleet)
    $before = $r.State.History.Count
    $again = Invoke-GmsaApply -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Yes -SettleSec 0 6>$null
    $again.ok | Should -Be 0; $again.failed | Should -Be 0
    $r.State.History.Count | Should -Be $before
  }
  It 'writes an intent before every result and never a password' {
    $r = Invoke-Rehearsal (Get-Fleet)
    $recs = Read-GmsaJournal (Get-GmsaJournalPath $r.Work 'MS10')
    foreach ($res in @($recs | Where-Object { $_.event -eq 'result' -and $_.status -ne 'SKIPPED' })) {
      @($recs | Where-Object { $_.event -eq 'intent' -and $_.step -eq $res.step }).Count | Should -BeGreaterThan 0
    }
    (Get-Content -Raw (Get-GmsaJournalPath $r.Work 'MS10')) | Should -Not -Match '(?i)password'
  }
  It 'dry run changes nothing' {
    $env:NO_COLOR = '1'; $w = New-TestWork; $f = Get-Fleet
    $s = New-GmsaMockState $f; $p = Get-GmsaMockProvider $s
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @())
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    [void](Invoke-GmsaApply -Provider $p -Plan (New-GmsaPlan -Inventory $inv) -Inventory $inv -WorkDir $w -DryRun 6>$null)
    @($s.History | Where-Object { $_ -notlike 'connect *' }) | Should -BeNullOrEmpty
  }
}

Describe 'Audit' {
  It 'flags uses the conversion does not replace (scheduled task, VMS role, mobile server)' {
    $env:NO_COLOR = '1'; $w = New-TestWork; $f = Get-Fleet
    $p = Get-GmsaMockProvider (New-GmsaMockState $f)
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @())
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $rows = Invoke-GmsaAudit -Provider $p -Inventory $inv -WorkDir $w 6>$null
    $stay = @($rows | Where-Object { $_.AfterConversion -like 'stays*' } | ForEach-Object { $_.Kind })
    $stay | Should -Contain 'scheduled-task'; $stay | Should -Contain 'vms-role'
    @($rows | Where-Object { $_.Account -eq 'EXAMPLE\svc-mobile' -and $_.AfterConversion -like 'stays*' }) | Should -Not -BeNullOrEmpty
    @($rows | Where-Object { $_.Host -eq 'REC12' -and $_.AfterConversion -like 'moves*' }) | Should -Not -BeNullOrEmpty
  }
}

Describe 'Audit run on its own' {
  It 'logs in to the Management Server before reading VMS roles (audit alone used to hang)' {
    $env:NO_COLOR = '1'; $w = New-TestWork; $f = Get-Fleet
    $p1 = Get-GmsaMockProvider (New-GmsaMockState $f)
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @())
    $inv = Invoke-GmsaDiscover -Provider $p1 -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $s2 = New-GmsaMockState $f; $p2 = Get-GmsaMockProvider $s2      # a new run: nothing connected yet
    $rows = Invoke-GmsaAudit -Provider $p2 -Inventory $inv -WorkDir $w -ManagementServer $f.ManagementServer 6>$null
    @($s2.History)[0] | Should -Be "connect $($f.ManagementServer)"
    @($rows | Where-Object { $_.Kind -eq 'vms-role' }) | Should -Not -BeNullOrEmpty
  }
}

Describe 'One file server under two names' {
  It 'keys short, full and IP names correctly' {
    Get-GmsaServerKey 'fs01.example.org' | Should -Be 'FS01'
    Get-GmsaServerKey 'FS01' | Should -Be 'FS01'
    Get-GmsaServerKey '10.1.2.3' | Should -Be '10.1.2.3'
  }
  It 'discover counts \\SHORT and \\short.domain as one file server, contacted by its full name' {
    $env:NO_COLOR = '1'; $w = New-TestWork; $f = Get-Fleet
    $full = '\\fs10.example.org\Archive\REC12'
    ($f.Recorders | Where-Object { $_.Host -eq 'REC12' }).Storage[0].Path = $full
    $e = @($f.FileServers[0].Paths | Where-Object { $_.Path -like '*REC12' })[0]; if ($e) { $e.Path = $full }
    $p = Get-GmsaMockProvider (New-GmsaMockState $f)
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @())
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    @($inv.FileServers).Count | Should -Be 1
    $inv.FileServers[0].Host | Should -Be 'fs10.example.org'
    @($inv.FileServers[0].Paths).Count | Should -Be 4
    $rows = Invoke-GmsaAudit -Provider $p -Inventory $inv -WorkDir $w 6>$null
    $share = @($rows | Where-Object { $_.Kind -eq 'share' -and $_.Account -eq 'EXAMPLE\svc-milestone' -and $_.Detail -like 'Allow*' })
    $share.Count | Should -Be 1   # one share, listed once whatever name each path uses
  }
}

Describe 'Verify rule for services' {
  It 'accepts a stopped Manual service (a failover host''s own Recording Server) on the gMSA' {
    $acc = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Failover Server'; StartName = 'CORP\safo$'; State = 'Running'; StartMode = 'Auto' },
             [pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartName = 'CORP\safo$'; State = 'Stopped'; StartMode = 'Manual' })
    (Test-GmsaOnAccount $acc 'CORP\safo$').Ok | Should -BeTrue
  }
  It 'still fails a stopped automatic service, and a service on another account' {
    $stopped = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartName = 'CORP\sarec$'; State = 'Stopped'; StartMode = 'Auto' })
    (Test-GmsaOnAccount $stopped 'CORP\sarec$').Ok | Should -BeFalse
    $other = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartName = 'CORP\svc'; State = 'Stopped'; StartMode = 'Manual' })
    (Test-GmsaOnAccount $other 'CORP\sarec$').Ok | Should -BeFalse
  }
}

Describe 'Change report wording' {
  It 'does not promise other members cover when the failover group has one member' {
    $step = [pscustomobject]@{ Kind = 'convert-failover'; Target = 'FO1'; Detail = [pscustomobject]@{ Pool = 'POOL-X'; Members = 'FO1' } }
    $t = Get-GmsaRecordingImpact $step
    $t | Should -Not -Match 'other members'
    $t | Should -Match 'only this member'
  }
}

Describe 'Hosts that cannot be read' {
  It 'discover prints one TrustedHosts command with full names, and audit says it is incomplete instead of all clear' {
    $env:NO_COLOR = '1'; $w = New-TestWork; $f = Get-Fleet
    $p = Get-GmsaMockProvider (New-GmsaMockState $f)
    $p.HostFacts = { param($c) [pscustomobject]@{ Reachable = $false; Fqdn = "$c.example.org".ToLower(); Services = @(); AppPools = @(); ServiceRoles = @()
                     Error = 'The WinRM client cannot process the request ... must be added to the TrustedHosts configuration setting.' } }
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @())
    $out = (Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>&1 | Out-String)
    $out | Should -Match 'could not be read'
    $cmd = @($out -split "`n" | Where-Object { $_ -match 'Set-Item WSMan:' })
    $cmd.Count | Should -Be 1
    $cmd[0] | Should -Match "rec11\.example\.org"
    $inv = Get-Content -Raw (Get-GmsaFile $w (Get-GmsaShortName $f.ManagementServer) '.inventory.json') | ConvertFrom-Json
    $a = (Invoke-GmsaAudit -Provider $p -Inventory $inv -WorkDir $w 6>&1 | Out-String)
    $a | Should -Match 'audit incomplete'
    $a | Should -Not -Match 'no user or managed accounts run any Milestone service'
  }
}

Describe 'Release bundle' {
  It 'has one version: gmsactl.ps1 and requirements.psd1 agree' {
    $root = Join-Path $PSScriptRoot '..'
    $line = Get-Content (Join-Path $root 'gmsactl.ps1') | Where-Object { $_ -match "^\`$GmsactlVersion = '([^']+)'" } | Select-Object -First 1
    $ver = $line -replace "^\`$GmsactlVersion = '([^']+)'.*$", '$1'
    $req = Import-PowerShellDataFile (Join-Path $root 'requirements.psd1')
    $req.GmsactlVersion | Should -Be $ver
    $req.Modules[0].Name | Should -Be 'MilestonePSTools'
    $req.Modules[0].RequiredVersion | Should -Match '^\d+\.\d+\.\d+$'
  }
  It 'builds one single-file gmsactl.ps1 with the libraries and the worker inlined, plus a matching SHA-256' {
    $root = Join-Path $PSScriptRoot '..'
    $out = Join-Path ([IO.Path]::GetTempPath()) ("gmsactl-dist-" + [guid]::NewGuid().ToString('N'))
    $b = & (Join-Path $root 'New-GmsactlBundle.ps1') -OutDir $out 6>$null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($b.Zip); $names = @($z.Entries | ForEach-Object { $_.FullName -replace '\\', '/' }); $z.Dispose()
    foreach ($f in 'gmsactl.ps1', 'requirements.psd1', 'Install-GmsactlPrerequisites.ps1', 'RELEASE-NOTES.md', 'README.md', 'KERBEROS-SPN.md', 'samples/mock-fleet.json', 'docs/GETTING-STARTED.md', 'docs/feature-request-letters/README.md') {
      @($names | Where-Object { $_ -like "gmsactl-$($b.Version)/$f" }).Count | Should -Be 1 -Because "$f must be in the bundle"
    }
    @($names | Where-Object { $_ -like '*/lib/*' -or $_ -like '*/worker/*' }).Count | Should -Be 0
    (Get-Content "$($b.Zip).sha256").Split(' ')[0] | Should -Be (Get-FileHash $b.Zip -Algorithm SHA256).Hash.ToLower()
    $single = Get-Content -Raw (Join-Path $b.Folder 'gmsactl.ps1')
    $single | Should -Match 'GmsaEmbeddedWorker = @'''
    $single | Should -Match 'function Connect-GmsaDomain'
    $single | Should -Match "GmsaBuild = 'single-file "
    $single | Should -Not -Match 'lib\\\$f\.ps1'
    $err = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($single, [ref]$null, [ref]$err); @($err).Count | Should -Be 0
    $script:SingleDir = $b.Folder
  }
  It 'runs assess and support from the single file against the simulated fleet' {
    $work = New-TestWork; Push-Location $work
    try {
      $env:NO_COLOR = '1'
      $exe = (Get-Process -Id $PID).Path
      & $exe -NoProfile -File (Join-Path $SingleDir 'gmsactl.ps1') assess -Mock (Join-Path $SingleDir 'samples/mock-fleet.json') -WorkDir $work *> $null
      $LASTEXITCODE | Should -Be 0
      Test-Path (Join-Path $work 'gmsactl-logs/ms10.plan.json') | Should -BeTrue
      & $exe -NoProfile -File (Join-Path $SingleDir 'gmsactl.ps1') support -Mock (Join-Path $SingleDir 'samples/mock-fleet.json') -WorkDir $work *> $null
      $LASTEXITCODE | Should -Be 0
      $zip = @(Get-ChildItem (Join-Path $work 'gmsactl-logs/support') -Filter '*.zip')[0]
      $x = Join-Path $work 'x'; Expand-Archive $zip.FullName $x
      $all = (Get-ChildItem $x -File | ForEach-Object { Get-Content -Raw $_.FullName }) -join "`n"
      foreach ($v in 'example', 'REC1', 'FO1', 'MS10', 'svc-milestone', 'sarec', 'safo', 'POOL-A', 'MilestoneHosts-') { $all | Should -Not -Match ([regex]::Escape($v)) -Because "$v must be hidden" }
      $all | Should -Match 'Milestone XProtect Recording Server'
    } finally { Pop-Location }
  }
}

Describe 'Accounts: Milestone login, AD, server admin and file servers are separate' {
  BeforeAll {
    function New-AcctNet { param([string[]]$Answers = @(), [string]$Password = 'right')
      $st = @{ Prompts = New-Object System.Collections.ArrayList; CredPrompts = New-Object System.Collections.ArrayList; Answers = [System.Collections.ArrayList]@($Answers) }
      @{ State = $st
         Prompt = { param($t) [void]$st.Prompts.Add($t); if ($st.Answers.Count) { $v = $st.Answers[0]; $st.Answers.RemoveAt(0); $v } else { '' } }.GetNewClosure()
         PromptCred = { param($t, $u) [void]$st.CredPrompts.Add("$t|$u"); $n = if ($u) { $u } else { 'opsuser' }
                        New-Object Management.Automation.PSCredential($n, (ConvertTo-SecureString $Password -AsPlainText -Force)) }.GetNewClosure()
         Srv = { param($d, $dns) @('dc02.corp.example.org') }; Address = { param($h, $dns) '10.0.0.5' }
         Probe = { param($h) [pscustomobject]@{ Adws = $true; Ldap = $true } }; DomainOf = { param($h) 'corp.example.org' }
         Bind = { param($s, $c) [pscustomobject]@{ DnsRoot = 'corp.example.org'; NetBIOS = 'CORP'; HostName = 'dc02.corp.example.org' } } }
    }
    function New-C { param($u) New-Object Management.Automation.PSCredential($u, (ConvertTo-SecureString 'x' -AsPlainText -Force)) }
  }
  It 'asks for the Milestone account and qualifies a bare name with the domain' {
    $n = New-AcctNet
    $c = Get-GmsaMilestoneCredential -NetBIOS 'CORP' -Interactive -Net $n
    $c.UserName | Should -Be 'CORP\opsuser'; $n.State.CredPrompts[0] | Should -Match 'Milestone account'
  }
  It 'needs -Credential when unattended' {
    { Get-GmsaMilestoneCredential -NetBIOS 'CORP' -Net (New-AcctNet) } | Should -Throw '*-Credential*'
  }
  It 'keeps the logged-on user for AD on a joined console when Enter is pressed' {
    $n = New-AcctNet -Answers @('')
    $c = Connect-GmsaDomain -JoinedDomain 'corp.example.org' -Interactive -AskAccount -CurrentUser 'CORP\me' -Net $n 6>$null
    $c.Credential | Should -BeNullOrEmpty; $n.State.Prompts[0] | Should -Match 'AD account.*CORP\\me'; $n.State.CredPrompts.Count | Should -Be 0
  }
  It 'asks for the password of another AD account typed on a joined console' {
    $n = New-AcctNet -Answers @('CORP\adadmin')
    $c = Connect-GmsaDomain -JoinedDomain 'corp.example.org' -Interactive -AskAccount -CurrentUser 'CORP\me' -Net $n 6>$null
    $c.Credential.UserName | Should -Be 'CORP\adadmin'; $n.State.CredPrompts[0] | Should -Match '\|CORP\\adadmin$'
  }
  It 'asks for a DC and an AD account on a console outside the domain' {
    $n = New-AcctNet -Answers @('10.0.0.5')
    $c = Connect-GmsaDomain -Interactive -AskAccount -Net $n 6>$null
    $c.Credential.UserName | Should -Be 'opsuser@corp.example.org'; $c.NetBIOS | Should -Be 'CORP'
    { Connect-GmsaDomain -Net (New-AcctNet) 6>$null } | Should -Throw '*-AdServer*'
  }
  It 'moves off a read-only DC (RODC) to the writable DC the locator returns' {
    $n = New-AcctNet -Answers @('10.0.0.5')
    $n.Bind = { param($s, $c) [pscustomobject]@{ DnsRoot = 'corp.example.org'; NetBIOS = 'CORP'; HostName = $s; ReadOnly = ($s -eq '10.0.0.5') } }
    $n.Writable = { param($d) 'dc09.corp.example.org' }
    (Connect-GmsaDomain -Interactive -AskAccount -Net $n 6>$null).Server | Should -Be 'dc09.corp.example.org'
    $n2 = New-AcctNet -Answers @('10.0.0.5')
    $n2.Bind = { param($s, $c) [pscustomobject]@{ DnsRoot = 'corp.example.org'; NetBIOS = 'CORP'; HostName = $s; ReadOnly = $true } }
    $n2.Writable = { param($d) '' }
    { Connect-GmsaDomain -Interactive -AskAccount -Net $n2 6>$null } | Should -Throw '*read-only domain controller*'
    (Get-Command Get-GmsaNetLive).ScriptBlock.ToString() | Should -Match '-Discover[^\r\n]*-Writable'
  }
  It 'recognizes an RODC from the rootDSE capabilities as Get-ADRootDSE returns them' {
    # live Get-ADRootDSE text: OID followed by its name (seen on a Server 2022 RODC); plain OIDs from LDAP
    $rodc = @('1.2.840.113556.1.4.800 (LDAP_CAP_ACTIVE_DIRECTORY_OID)', '1.2.840.113556.1.4.1935 (LDAP_CAP_ACTIVE_DIRECTORY_V61_OID)',
              '1.2.840.113556.1.4.1920 (LDAP_CAP_ACTIVE_DIRECTORY_PARTIAL_SECRETS_OID)')
    Test-GmsaRodcCapability $rodc | Should -BeTrue
    Test-GmsaRodcCapability @('1.2.840.113556.1.4.800', '1.2.840.113556.1.4.1920') | Should -BeTrue
    Test-GmsaRodcCapability @('1.2.840.113556.1.4.800 (LDAP_CAP_ACTIVE_DIRECTORY_OID)', '1.2.840.113556.1.4.19200') | Should -BeFalse
    Test-GmsaRodcCapability @() | Should -BeFalse
    (Get-Command Get-GmsaNetLive).ScriptBlock.ToString() | Should -Match 'Test-GmsaRodcCapability \$rd\.supportedCapabilities'
  }
  It 'uses the AD account as the server admin by default, the Milestone login only when chosen' {
    $m = New-C 'OTHER\vmslogin'; $a = New-C 'CORP\adadmin'
    (Select-GmsaHostCredential -Milestone $m -Ad $a -Interactive -Net (New-AcctNet -Answers @(''))).Credential.UserName | Should -Be 'CORP\adadmin'
    (Select-GmsaHostCredential -Milestone $m -Ad $a -Net (New-AcctNet)).Credential.UserName | Should -Be 'CORP\adadmin'
    (Select-GmsaHostCredential -Milestone $m -Ad $a -Interactive -Net (New-AcctNet -Answers @('m'))).Credential.UserName | Should -Be 'OTHER\vmslogin'
    (Select-GmsaHostCredential -HostCredential (New-C 'srvadmin') -Milestone $m -Ad $a -NetBIOS 'CORP' -Net (New-AcctNet)).Credential.UserName | Should -Be 'CORP\srvadmin'
  }
  It 'a server admin account typed by name is that account, its password asked (not the AD account)' {
    $m = New-C 'OTHER\vmslogin'; $a = New-C 'CORP\adadmin'
    $n = New-AcctNet -Answers @('CORP\srvadmin2')
    $r = Select-GmsaHostCredential -Milestone $m -Ad $a -NetBIOS 'CORP' -Interactive -Net $n 6>$null
    $r.Credential.UserName | Should -Be 'CORP\srvadmin2'
    @($n.State.CredPrompts) | Should -Be @('Server admin account: local administrator on the Milestone servers (DOMAIN\user; not stored)|CORP\srvadmin2')
    $n2 = New-AcctNet -Answers @('x', 'o')
    (Select-GmsaHostCredential -Milestone $m -Ad $a -NetBIOS 'CORP' -Interactive -Net $n2 6>$null).Credential.UserName | Should -Be 'CORP\opsuser'   # 'x' asked again
    @($n2.State.Prompts).Count | Should -Be 2
    $n3 = New-AcctNet -Answers @('fsadmin@corp.example.org')
    (Select-GmsaFileServerCredential -Milestone $m -Ad $a -HostAccount (New-C 'CORP\srv') -NetBIOS 'CORP' -Interactive -Net $n3 6>$null).Credential.UserName | Should -Be 'fsadmin@corp.example.org'
  }
  It 'uses the server admin account for file servers by default (Enter, or unattended)' {
    $m = New-C 'CORP\milestone'; $a = New-C 'CORP\adadmin'; $h = New-C 'CORP\srvadmin'
    (Select-GmsaFileServerCredential -Milestone $m -Ad $a -HostAccount $h -Interactive -Net (New-AcctNet -Answers @(''))).Credential.UserName | Should -Be 'CORP\srvadmin'
    (Select-GmsaFileServerCredential -Milestone $m -Ad $a -HostAccount $h -Net (New-AcctNet)).Credential.UserName | Should -Be 'CORP\srvadmin'
    (Select-GmsaFileServerCredential -Milestone $m -Ad $a -HostAccount $h -Interactive -Net (New-AcctNet -Answers @('m'))).Credential.UserName | Should -Be 'CORP\milestone'
  }
  It 'uses the AD account or another account for file servers when chosen' {
    $m = New-C 'CORP\milestone'; $a = New-C 'CORP\adadmin'
    (Select-GmsaFileServerCredential -Milestone $m -Ad $a -Interactive -Net (New-AcctNet -Answers @('a'))).Credential.UserName | Should -Be 'CORP\adadmin'
    (Select-GmsaFileServerCredential -Milestone $m -Ad $a -NetBIOS 'CORP' -Interactive -Net (New-AcctNet -Answers @('o'))).Credential.UserName | Should -Be 'CORP\opsuser'
    (Select-GmsaFileServerCredential -FileServerCredential (New-C 'fsadmin') -Milestone $m -NetBIOS 'CORP' -Net (New-AcctNet)).Credential.UserName | Should -Be 'CORP\fsadmin'
  }
}

Describe 'Domain controller location (console outside the domain)' {
  BeforeAll {
    function New-FakeNet { param([hashtable]$Answers = @{})
      $ports = @{ 'dc01.corp.example.org' = @{ Adws = $false; Ldap = $true }; 'dc02.corp.example.org' = @{ Adws = $true; Ldap = $true }; '10.0.0.5' = @{ Adws = $true; Ldap = $true }; '10.0.0.9' = @{ Adws = $false; Ldap = $true } }
      @{ Srv = { param($d, $dns) if ($d -eq 'corp.example.org') { @('dc01.corp.example.org', 'dc02.corp.example.org') } else { @() } }
         Address = { param($h, $dns) '' }
         Probe = { param($h) $p = $ports[$h]; if (-not $p) { $p = @{ Adws = $false; Ldap = $false } }; [pscustomobject]$p }.GetNewClosure()
         DomainOf = { param($h) '' } }
    }
  }
  It 'uses a DC answering ADWS as given, and locates one through SRV for a domain name' {
    (Resolve-GmsaServer -Target '10.0.0.5' -Net (New-FakeNet)).Source | Should -Be 'as given'
    (Resolve-GmsaServer -Target 'corp.example.org' -Net (New-FakeNet)).Server | Should -Be 'dc02.corp.example.org'
  }
  It 'reports LDAP open with ADWS closed as a 9389 problem' {
    (Resolve-GmsaServer -Target '10.0.0.9' -Net (New-FakeNet)).Error | Should -Match '9389'
  }
  It 'takes the domain from a typed DC name when LDAP gives none, and asks for the account in the console' {
    $n = New-FakeNet; $seen = @{ Cred = '' }
    $n.Prompt = { param($t) '' }
    $n.PromptCred = { param($t, $u) $seen.Cred = $t; New-Object Management.Automation.PSCredential('admin', (ConvertTo-SecureString 'x' -AsPlainText -Force)) }.GetNewClosure()
    $n.Bind = { param($s, $c) [pscustomobject]@{ DnsRoot = 'corp.example.org'; NetBIOS = 'CORP'; HostName = $s } }
    $c = Connect-GmsaDomain -Server 'dc02.corp.example.org' -Interactive -Net $n 6>$null
    $seen.Cred | Should -Match 'corp\.example\.org'
    $c.Credential.UserName | Should -Be 'admin@corp.example.org'
  }
  It 'reads accounts in the console, never the Get-Credential window' {
    (Get-Command Get-GmsaNetLive).ScriptBlock.ToString() | Should -Not -Match 'Get-Credential'
  }
}

Describe 'Change-management report' {
  BeforeAll {
    $script:R = Invoke-Rehearsal -Fleet (Get-Fleet)
    $audit = @(Invoke-GmsaAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work 6>$null)
    $script:Txt = (Get-GmsaChangeReportLines -Plan $R.Plan -Inventory $R.Inventory -Audit $audit -Version 't') -join "`n"
  }
  It 'opens in plain English and covers every plan step in order' {
    $Txt | Should -Match '## In plain English'
    $Txt | Should -Match 'group managed service account'
    $i = 0; foreach ($s in @($R.Plan.Steps)) { $i++; $Txt | Should -Match ("#### {0}\. {1}" -f $i, [regex]::Escape($s.Id)) }
  }
  It 'gives every change its operation, impact, recording, back-out and verify rows' {
    foreach ($row in 'What', 'Operation', 'Scope', 'Impact', 'Recording', 'Back-out', 'Verify', 'Needs first', 'Status') {
      ([regex]::Matches($Txt, "(?m)^\| $row \|")).Count | Should -Be @($R.Plan.Steps).Count -Because "$row on every step"
    }
  }
  It 'lists every server with its decision and what is not changed' {
    foreach ($d in @($R.Plan.Decisions)) { $Txt | Should -Match ([regex]::Escape("| $($d.Host) |")) }
    $Txt | Should -Match '(?s)## Not changed by apply.*MS10.*REC16'
    $Txt | Should -Match 'NightlyExport'
  }
  It 'states recording impact per recorder and keeps markdown tables intact' {
    $Txt | Should -Match '## Recording during the change'
    $Txt | Should -Match 'fails over to FO11'
    foreach ($l in ($Txt -split "`n" | Where-Object { $_ -match '^\| (What|Operation|Back-out|Verify) \|' })) { ([regex]::Matches($l, '(?<!\\)\|')).Count | Should -Be 3 -Because $l }
  }
  It 'shows journal status for the same plan, and plan writes the report plus a timestamped copy' {
    $state = @{ ($R.Plan.Steps[0].Id) = 'OK' }
    ((Get-GmsaChangeReportLines -Plan $R.Plan -Inventory $R.Inventory -StepState $state) -join "`n") | Should -Match '\| Status \| OK \|'
    $w = New-TestWork
    [void](Invoke-GmsaPlanCmd -Inventory $R.Inventory -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null)
    @(Get-ChildItem (Join-Path $w 'gmsactl-logs') -Filter '*.change-report.md').Count | Should -Be 2
  }
  It 'warns in bold when a recorder without failover is included' {
    $plan = New-GmsaPlan -Inventory $R.Inventory -AllowRecordingGap
    ((Get-GmsaChangeReportLines -Plan $plan -Inventory $R.Inventory) -join "`n") | Should -Match 'RECORDING STOPS on REC16'
  }
}

Describe 'Live topology tolerates MilestonePSTools object shapes' {
  BeforeAll { . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1') }
  It 'completes a short host name for WinRM and leaves full names and addresses alone' {
    $script:LiveMsName = 'mgt01.corp.example.org'; $script:LiveDnsDomain = 'corp.example.org'; $script:LiveTargets = @{ 'REC01' = 'rec01.corp.example.org' }
    Resolve-GmsaTarget 'rec01' | Should -Be 'rec01.corp.example.org'
    Resolve-GmsaTarget 'rec02.other.example.org' | Should -Be 'rec02.other.example.org'
    Resolve-GmsaTarget '10.0.0.5' | Should -Be '10.0.0.5'
    (Get-GmsaCimArgs 'rec01').ComputerName | Should -Be 'rec01.corp.example.org'
  }
  It 'reads a missing property as empty instead of failing under StrictMode' {
    $o = [pscustomobject]@{ Name = 'MS'; ComputerName = 'mgt01.corp.example.org' }
    Get-GmsaProp $o 'HostName' | Should -Be ''
    Get-GmsaProp $o 'HostName', 'ComputerName' | Should -Be 'mgt01.corp.example.org'
    Get-GmsaProp $null 'Name' | Should -Be ''
  }
  It 'falls back to the name typed to connect when the ManagementServer item has no host name' {
    $script:LiveMsName = 'mgt01.corp.example.org'
    Get-GmsaLiveMsHost ([pscustomobject]@{ Name = 'MS' }) | Should -Be 'mgt01.corp.example.org'
    Get-GmsaLiveMsHost ([pscustomobject]@{ HostName = 'https://mgt02.corp.example.org:443/' }) | Should -Be 'mgt02.corp.example.org'
  }
  It 'finds the KDS root key with a one-level search that a delegated (non-Domain Admin) account can see' {
    function Get-ADObject { param($SearchBase, $SearchScope, $Filter, $LDAPFilter, $ErrorAction, $Server, $Credential)
      $script:KdsCall = @{ SearchBase = $SearchBase; SearchScope = $SearchScope; Filter = $Filter; LDAPFilter = $LDAPFilter; Server = $Server }
      [pscustomobject]@{ Name = 'c764034d-7690-5875-e0ec-1baf35913d31' } }
    @(Get-GmsaKdsRootKeyEntry -ConfigNc 'CN=Configuration,DC=corp,DC=example,DC=org' -Common @{ ErrorAction = 'Stop'; Server = 'dc01' }).Count | Should -Be 1
    $script:KdsCall.SearchBase | Should -Be 'CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,DC=corp,DC=example,DC=org'
    $script:KdsCall.SearchScope | Should -Be 'OneLevel'
    $script:KdsCall.Filter | Should -Be '*'
    $script:KdsCall.LDAPFilter | Should -BeNullOrEmpty
    $script:KdsCall.Server | Should -Be 'dc01'
    (Get-Command New-GmsaLiveAccount).ScriptBlock.ToString() | Should -Not -Match 'msKds-ProvRootKey'
  }
}

Describe 'WinRM diagnosis' {
  BeforeAll {
    function New-Probe { param([hashtable]$Over = @{})
      $ok = [pscustomobject]@{ Ok = $true; Detail = '' }
      $p = @{
        Resolve = { param($h) @('10.0.0.21') }; Tcp = { param($h, $port) $port -eq 5985 }
        WsmanAnon = { param($h) [pscustomobject]@{ Ok = $true; Detail = 'stack 3.0' } }
        WsmanAuth = { param($h) [pscustomobject]@{ Ok = $true; Detail = '' } }
        Invoke = { param($h) if ($h -like 'rec03*') { [pscustomobject]@{ Ok = $false; Detail = 'Connecting to remote server failed: Access is denied.' } } else { [pscustomobject]@{ Ok = $true; Detail = 'ok' } } }
        Dcom = { param($h) if ($h -like 'rec03*') { [pscustomobject]@{ Ok = $false; Detail = 'Access is denied. (0x80070005)'; Administrators = @(); RemoteManagementUsers = @(); WinRmService = ''; RootSddl = ''; EndpointSddl = ''; WinRmPolicy = @() } }
                 else { [pscustomobject]@{ Ok = $true; Detail = ''; Administrators = @('CORP\Server Admins', 'REC01\Administrator'); RemoteManagementUsers = @(); WinRmService = 'Running, Auto'; RootSddl = ''; EndpointSddl = ''; WinRmPolicy = @() } } }
        AdminShare = { param($h) if ($h -like 'rec03*') { [pscustomobject]@{ Ok = $false; Detail = 'Access is denied' } } else { [pscustomobject]@{ Ok = $true; Detail = '' } } }
        Computer = { param($s) $ou = if ($s -eq 'rec03') { 'OU=Legacy,DC=corp,DC=example,DC=org' } else { 'OU=Servers,DC=corp,DC=example,DC=org' }; [pscustomobject]@{ Found = $true; DN = "CN=$s,$ou"; OU = $ou; OS = 'Windows Server 2022'; Enabled = $true } }
        Spns = { param($s, $f) @() }
        Account = { param($n) [pscustomobject]@{ Found = $true; Name = 'CORP\admin'; Enabled = $true; LockedOut = $false; Workstations = ''; Groups = @('CORP\Domain Users', 'CORP\Server Admins') } }
        Gpos = { param($ou) if ($ou -like 'OU=Legacy*') { [pscustomobject]@{ Read = $true; Links = @([pscustomobject]@{ Name = 'Legacy Admins'; Id = 'g-legacy'; Enforced = $false; Order = 1 }) } } else { [pscustomobject]@{ Read = $true; Links = @([pscustomobject]@{ Name = 'Server Admins'; Id = 'g-servers'; Enforced = $false; Order = 1 }) } } }
        GpoReport = { param($id) if ($id -eq 'g-legacy') { $script:LegacyXml } else { '<GPO/>' } }
      }
      foreach ($k in $Over.Keys) { $p[$k] = $Over[$k] }
      return $p
    }
    $script:LegacyXml = @'
<GPO xmlns="http://www.microsoft.com/GroupPolicy/Settings"><Computer><ExtensionData><Extension xmlns:q1="http://www.microsoft.com/GroupPolicy/Settings/Security">
<q1:RestrictedGroups><q1:GroupName><Name xmlns="http://www.microsoft.com/GroupPolicy/Types">BUILTIN\Administrators</Name></q1:GroupName>
<q1:Member><Name xmlns="http://www.microsoft.com/GroupPolicy/Types">CORP\Legacy Admins</Name></q1:Member></q1:RestrictedGroups>
</Extension></ExtensionData></Computer></GPO>
'@
    function Get-Dx { param([hashtable]$Probe, [string]$Target = 'rec03.corp.example.org')
      $acct = & $Probe.Account ''; $c = @{}
      $base = Get-GmsaWinRmFacts -HostName 'rec01.corp.example.org' -Probe $Probe -GpoCache $c
      return Get-GmsaWinRmDiagnosis -Facts (Get-GmsaWinRmFacts -HostName $Target -Probe $Probe -GpoCache $c) -Account $acct -Baseline $base }
  }
  It 'reads Restricted Groups, deny-network and preference settings from a GPO report' {
    $s = Get-GmsaGpoWinRmSettings $script:LegacyXml
    $s.RestrictedAdmins | Should -Be @('CORP\Legacy Admins')
    $x = '<GPO><q1:UserRightsAssignment xmlns:q1="u"><q1:Name>SeDenyNetworkLogonRight</q1:Name><q1:Member><Name>CORP\Server Admins</Name></q1:Member></q1:UserRightsAssignment></GPO>'
    (Get-GmsaGpoWinRmSettings $x).DenyNetwork | Should -Be @('CORP\Server Admins')
  }
  It 'names "not a local administrator" when DCOM and admin$ are refused too, and the GPO that sets Administrators' {
    $d = Get-Dx (New-Probe)
    $d.Cause | Should -Match 'not a local administrator on REC03'
    ($d.Fix -join ' ') | Should -Match 'Legacy Admins'
    @($d.Findings | Where-Object { $_.Stage -eq 'compare' -and $_.Message -match 'Legacy Admins' }) | Should -Not -BeNullOrEmpty
  }
  It 'names a GPO that denies network logon to one of the account''s groups' {
    $x = '<GPO><q1:UserRightsAssignment xmlns:q1="u"><q1:Name>SeDenyNetworkLogonRight</q1:Name><q1:Member><Name>CORP\Server Admins</Name></q1:Member></q1:UserRightsAssignment></GPO>'
    $p = New-Probe @{ GpoReport = { param($id) if ($id -eq 'g-legacy') { $x } else { '<GPO/>' } }.GetNewClosure() }
    $d = Get-Dx $p
    $d.Cause | Should -Match 'denies CORP\\admin network logon'
  }
  It 'names the account''s Log On To list when the host is not in it' {
    $p = New-Probe @{ Account = { param($n) [pscustomobject]@{ Found = $true; Name = 'CORP\admin'; Enabled = $true; LockedOut = $false; Workstations = 'REC01,REC02'; Groups = @('CORP\Server Admins') } } }
    (Get-Dx $p).Cause | Should -Match 'Log On To'
  }
  It 'names a listener that does not answer, and a closed port' {
    $p = New-Probe @{ WsmanAnon = { param($h) if ($h -like 'rec03*') { [pscustomobject]@{ Ok = $false; Detail = 'The client cannot connect' } } else { [pscustomobject]@{ Ok = $true; Detail = '' } } } }
    (Get-Dx $p).Cause | Should -Match 'listener does not answer'
    $p = New-Probe @{ Tcp = { param($h, $port) -not ($h -like 'rec03*') -and $port -eq 5985 } }
    (Get-Dx $p).Cause | Should -Match 'TCP 5985'
  }
  It 'names an HTTP SPN registered on another account' {
    $p = New-Probe @{ Spns = { param($s, $f) if ($s -eq 'rec03') { @([pscustomobject]@{ Owner = 'svc-web'; Class = 'user' }) } else { @() } }
                     Dcom = { param($h) [pscustomobject]@{ Ok = $true; Detail = ''; Administrators = @('CORP\Server Admins'); RemoteManagementUsers = @(); WinRmService = 'Running, Auto'; RootSddl = ''; EndpointSddl = ''; WinRmPolicy = @() } }
                     GpoReport = { param($id) '<GPO/>' } }
    $d = Get-Dx $p
    $d.Cause | Should -Match 'SPN'; ($d.Fix -join ' ') | Should -Match 'setspn -D HTTP/REC03 svc-web'
  }
  It 'names the network logon right when Windows says the logon type is not granted' {
    $deny = 'Logon failure: the user has not been granted the requested logon type at this computer.'
    $p = New-Probe @{ AdminShare = { param($h) if ($h -like 'rec03*') { [pscustomobject]@{ Ok = $false; Detail = $deny } } else { [pscustomobject]@{ Ok = $true; Detail = '' } } }.GetNewClosure()
                     GpoReport = { param($id) '<GPO/>' } }
    $d = Get-Dx $p
    $d.Cause | Should -Match 'does not grant CORP\\admin network logon'
    ($d.Fix -join ' ') | Should -Match 'SeDenyNetworkLogonRight'
  }
  It 'runs the live probes from another scope (the helpers are functions, not local variables)' {
    $script:LiveHostCred = New-Object Management.Automation.PSCredential('CORP\srv', (ConvertTo-SecureString 'x' -AsPlainText -Force))
    $script:LiveAdServer = 'dc01.corp.example.org'; $script:LiveAdCred = $null
    $script:seen = @{}
    function Test-WSMan { param($ComputerName, $Credential, $Authentication, $ErrorAction) $script:seen.Wsman = "$ComputerName as $($Credential.UserName)"; [pscustomobject]@{ ProductVersion = 'Stack: 3.0' } }
    function Get-ADUser { param($Identity, $Properties, $Server, $Credential, $ErrorAction) $script:seen.Ad = "$Identity on $Server"; [pscustomobject]@{ DistinguishedName = "CN=$Identity,DC=corp"; Enabled = $true; LockedOut = $false; userWorkstations = $null } }
    function Get-ADObject { param($Identity, $LDAPFilter, $Properties, $Server, $Credential, $ErrorAction) [pscustomobject]@{ tokenGroups = @() } }
    function Get-ADComputer { param($Identity, $Properties, $Server, $Credential, $ErrorAction) [pscustomobject]@{ DistinguishedName = "CN=$Identity,OU=Servers,DC=corp,DC=example,DC=org"; OperatingSystem = 'Windows Server 2022'; Enabled = $true } }
    $p = Get-GmsaWinRmProbeLive
    (& $p.WsmanAuth 'rec03.corp.example.org').Ok | Should -BeTrue
    $script:seen.Wsman | Should -Be 'rec03.corp.example.org as CORP\srv'
    $a = & $p.Account 'jdoe-admin@corp.example.org'
    $a.Found | Should -BeTrue; $script:seen.Ad | Should -Be 'jdoe-admin on dc01.corp.example.org'
    (& $p.Computer 'rec03').OU | Should -Be 'OU=Servers,DC=corp,DC=example,DC=org'
  }
  It 'reads the account''s groups when one group SID does not resolve' {
    $good = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-512' }; $good | Add-Member -MemberType ScriptMethod -Name Translate -Value { param($t) [pscustomobject]@{ Value = 'CORP\Domain Admins' } }
    $bad = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-99999' }; $bad | Add-Member -MemberType ScriptMethod -Name Translate -Value { param($t) throw 'could not be translated' }
    $script:tg = @($good, $bad)
    # Like AD: tokenGroups comes back only from a base search (reading the object by its DN), never from Get-ADUser by name.
    function Get-ADUser { param($Identity, $Properties, $Server, $Credential, $ErrorAction)
      if (@($Properties) -contains 'tokenGroups') { throw 'The requested search operation is only supported for base searches' }
      [pscustomobject]@{ DistinguishedName = 'CN=admin,CN=Users,DC=corp'; Enabled = $true; LockedOut = $false; userWorkstations = $null } }
    function Get-ADObject { param($Identity, $LDAPFilter, $Properties, $Server, $Credential, $ErrorAction)
      if ($Identity -ne 'CN=admin,CN=Users,DC=corp') { throw 'not a base search' }; [pscustomobject]@{ tokenGroups = $script:tg } }
    $a = & (Get-GmsaWinRmProbeLive).Account 'CORP\admin'
    $a.Found | Should -BeTrue
    $a.Groups | Should -Be @('CORP\Domain Admins', 'S-1-5-21-1-2-3-99999')
  }
  It 'names a sign-in older than the admin group membership (groups in AD, not in the token)' {
    $pr = New-Probe @{ Account = { param($n) [pscustomobject]@{ Found = $true; Name = 'CORP\admin'; Enabled = $true; LockedOut = $false; Workstations = ''
                                                               Groups = @('CORP\Domain Users', 'CORP\Server Admins', 'CORP\Legacy Admins'); StaleGroups = @('CORP\Legacy Admins') } } }
    $d = Get-Dx $pr
    $d.Cause | Should -Match 'console sign-in predates .*Legacy Admins'
    ($d.Fix -join ' ') | Should -Match 'Sign out of this console and sign in again'
  }
  It 'reports no cause when WinRM works' {
    (Get-Dx (New-Probe) 'rec01.corp.example.org').Cause | Should -Match '^none'
  }
  It 'writes the diagnosis report' {
    $w = New-TestWork
    [void](Invoke-GmsaWinRmDiag -Hosts @('rec03.corp.example.org') -Baseline 'rec01.corp.example.org' -WorkDir $w -Key 'ms01' -Probe (New-Probe) 6>$null)
    Get-Content -Raw (Get-GmsaFile $w 'ms01' '.winrm-diagnosis.md') | Should -Match 'Most likely cause'
  }
}

Describe 'Kerberos SPNs (VideoOS)' {
  BeforeAll {
    function Get-SpnFleet {
      $f = Get-Fleet
      $f | Add-Member -NotePropertyName Spns -NotePropertyValue @(
        [pscustomobject]@{ Spn = 'VideoOS/rec11:7609'; Account = 'svc-milestone' },                       # on the old account: moves
        [pscustomobject]@{ Spn = 'VideoOS/ms10.example.local.example.local:8080'; Account = 'svc-mgt' },  # malformed
        [pscustomobject]@{ Spn = 'VideoOS/gone-rec-09:7609'; Account = 'svc-old' },                             # host not in inventory
        [pscustomobject]@{ Spn = 'VideoOS/fo13:8990'; Account = 'svc-milestone' },
        [pscustomobject]@{ Spn = 'VideoOS/fo13:8990'; Account = 'svc-other' }) -Force                    # duplicate
      return $f
    }
  }
  It 'derives the SPNs of a host from its Milestone services (short and full name, Milestone ports)' {
    $h = [pscustomobject]@{ Host = 'REC-01'; Fqdn = 'REC-01.corp.example.org'; Services = @(
        [pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartName = 'EXAMPLE\svc' },
        [pscustomobject]@{ DisplayName = 'Milestone XProtect Data Collector Server'; StartName = 'EXAMPLE\svc' },
        [pscustomobject]@{ DisplayName = 'Milestone XProtect Failover Server'; StartName = 'EXAMPLE\svc' }) }
    $set = @(Get-GmsaHostSpns -HostRec $h -DnsDomain 'ignored.example')
    @($set | ForEach-Object { $_.Spns } | ForEach-Object { $_ }) | Should -Be @('VideoOS/rec-01:7609', 'VideoOS/rec-01.corp.example.org:7609', 'VideoOS/rec-01:8990', 'VideoOS/rec-01.corp.example.org:8990')
    $h2 = [pscustomobject]@{ Host = 'REC-02'; Services = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Data Collector Server'; StartName = 'X' }) }
    @(Get-GmsaHostSpns -HostRec $h2 -DnsDomain 'Corp.Example.org')[0].Spns | Should -Be @('VideoOS/rec-02:7609', 'VideoOS/rec-02.corp.example.org:7609')
  }
  It 'recognizes a VideoOS SPN whose DNS domain is repeated' {
    Test-GmsaMalformedSpn 'VideoOS/ms01.corp.example.net.corp.example.net:80' | Should -BeTrue
    Test-GmsaMalformedSpn 'VideoOS/ms01.corp.example.net:80' | Should -BeFalse
    Test-GmsaMalformedSpn 'VideoOS/ms01:80' | Should -BeFalse
    Test-GmsaMalformedSpn 'VideoOS/a.b.a.b:80' | Should -BeFalse   # a single repeated label pair is a real name pattern; two or more labels count
  }
  It 'plans an SPN step per converted host after its conversion, in its own phase before verify' {
    $w = New-TestWork; $f = Get-SpnFleet
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st; $env:NO_COLOR = '1'
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $spn = @($plan.Steps | Where-Object { $_.Kind -eq 'ad-spn' })
    @($spn | ForEach-Object { $_.Target } | Sort-Object) | Should -Be @('FO11', 'FO12', 'FO13', 'REC11')
    @($spn | ForEach-Object { $_.Phase } | Sort-Object -Unique) | Should -Be @(7)
    $r1 = @($spn | Where-Object { $_.Target -eq 'REC11' })[0]
    @($r1.Detail.Spns) | Should -Be @('VideoOS/rec11:7609', 'VideoOS/rec11.example.local:7609')
    $r1.Detail.From | Should -Be 'EXAMPLE\svc-milestone'
    $conv = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | ForEach-Object { $_.Host }) -contains 'REC11' })[0].Id
    @($r1.After) | Should -Contain $conv
    @($spn | Where-Object { $_.Target -eq 'FO12' })[0].After | Should -Contain 'fo:FO12'
    $v = @($plan.Steps | Where-Object { $_.Kind -eq 'verify' })[0]
    $v.Phase | Should -Be 8; @($v.After) | Should -Contain $r1.Id
    $shown = (Show-GmsaPlan $plan 6>&1 | Out-String)
    $shown | Should -Match 'Phase 7: Active Directory: Kerberos SPNs'
    $shown | Should -Match 'Phase 8: Verify'
    $shown | Should -Match 'spn:REC11: move 2 VideoOS SPN'
  }
  It 'apply asks for the SPN account once, moves the SPNs to the gMSAs, and verify passes' {
    $r = Invoke-Rehearsal -Fleet (Get-SpnFleet)
    $r.Result.failed | Should -Be 0
    $r.State.SpnConnects | Should -Be 1
    $r.State.Spns['videoos/rec11:7609'] | Should -Be @((Get-GmsactlGmsaName 'REC11'))
    $r.State.Spns['videoos/rec11.example.local:7609'] | Should -Be @((Get-GmsactlGmsaName 'REC11'))
    $r.State.Spns['videoos/fo13:8990'] | Should -Be @((Get-GmsactlGmsaName 'FO13'))
    $j = Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)
    $j | Should -Match 'VideoOS/rec11:7609 removed from svc-milestone'
    $v = Invoke-GmsaVerify -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory 6>$null
    $v.Failed | Should -Be 0
  }
  It 'stops before the SPN phase when the SPN account is refused; the converted hosts stay converted and verify reports the missing SPNs' {
    $f = Get-SpnFleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $st.SpnDenied = $true; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $res = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    $res.failed | Should -Be 1
    @($st.History | Where-Object { $_ -like 'convert REC11 *' }).Count | Should -Be 1
    @($st.History | Where-Object { $_ -like 'spn *' }).Count | Should -Be 0
    $v = Invoke-GmsaVerify -Provider $p -Plan $plan -Inventory $inv 6>$null
    $v.Failed | Should -BeGreaterThan 0
  }
  It 'audit reports missing, misplaced, duplicate, malformed and unknown-host VideoOS SPNs' {
    $f = Get-SpnFleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $rows = @(Invoke-GmsaAudit -Provider $p -Inventory $inv -WorkDir $w 6>$null | Where-Object { $_.Kind -eq 'spn' })
    $d = { param($spn) @($rows | Where-Object { $_.Item -ieq $spn })[0].Detail }
    & $d 'VideoOS/rec11:7609' | Should -Match '^registered on svc-milestone'
    & $d 'VideoOS/rec11.example.local:7609' | Should -Match '^missing'
    & $d 'VideoOS/fo13:8990' | Should -Match '^duplicate'
    & $d 'VideoOS/ms10.example.local.example.local:8080' | Should -Match '^malformed'
    & $d 'VideoOS/gone-rec-09:7609' | Should -Match 'not in this Milestone inventory'
    & $d 'VideoOS/ms10:8080' | Should -Match '^missing'
    @($rows | Where-Object { $_.Item -ieq 'VideoOS/rec11:7609' })[0].AfterConversion | Should -Match '^moves to'
  }
  It 'audit after apply reads the accounts the services run as now, not the stale inventory' {
    $r = Invoke-Rehearsal -Fleet (Get-SpnFleet)
    $rows = @(Invoke-GmsaAudit -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work 6>$null | Where-Object { $_.Kind -eq 'spn' -and $_.Host -eq 'REC11' })
    @($rows).Count | Should -Be 2
    @($rows | Where-Object { $_.Detail -notlike 'registered on*' }) | Should -BeNullOrEmpty
  }
  It 'the change report names the SPN phase and the separate SPN account' {
    $r = Invoke-Rehearsal -Fleet (Get-SpnFleet)
    $text = (Get-GmsaChangeReportLines -Plan $r.Plan -Inventory $r.Inventory) -join "`n"
    $text | Should -Match 'Phase 7\. Active Directory: Kerberos SPNs'
    $text | Should -Match 'menu 11'
    $text | Should -Match 'cannot write these SPNs'
  }
  It 'the live SPN write checks rights on every object before the first change, and removes before it adds' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $body = (Get-Command Set-GmsaLiveSpn).ScriptBlock.ToString()
    $body.IndexOf('Test-GmsaLiveSpnWritable') | Should -BeLessThan $body.IndexOf('Set-ADObject')
    $body.IndexOf('-Remove') | Should -BeLessThan $body.IndexOf('ServicePrincipalNames @{ Add')
    ConvertTo-GmsaLdapValue 'VideoOS/a*b(c):1' | Should -Be 'VideoOS/a\2ab\28c\29:1'
    $body | Should -Match "servicePrincipalName = \[string\[\]\]"   # AD rejects PSObject-wrapped values ('Invalid type System.Management.Automation.PSObject')
  }
}

Describe 'Permissions: the operator group''s AD rights' {
  BeforeAll {
    $script:G = 'S-1-5-21-9-1101'
    function New-Rule { param($Rights, $Obj = '', $Inh = '', [switch]$Cont, [switch]$Only, [switch]$Deny, $Sid = $script:G)
      [pscustomobject]@{ Sid = $Sid; Allow = -not $Deny; Rights = $Rights; ObjectType = $Obj; InheritedType = $Inh; InheritOnly = [bool]$Only; ContainerInherit = [bool]$Cont } }
  }
  It 'finds the parent of a DN, escaped commas included' {
    Get-GmsaParentDn 'CN=svc-rec01,OU=Service Accounts,DC=example,DC=local' | Should -Be 'OU=Service Accounts,DC=example,DC=local'
    Get-GmsaParentDn 'CN=Smith\, John,OU=People,DC=example,DC=local' | Should -Be 'OU=People,DC=example,DC=local'
  }
  It 'matches an entry only when rights, object type, scope and group all fit' {
    $create = New-GmsaRightSpec 'create-gmsa' 'OU=gMSAs,DC=example,DC=local' 'x' $script:GmsaAdGuid.ou
    Test-GmsaRightGranted $create @(New-Rule 0x3 $script:GmsaAdGuid.gmsa) @($script:G) | Should -BeTrue
    Test-GmsaRightGranted $create @(New-Rule 0x1 $script:GmsaAdGuid.gmsa) @($script:G) | Should -BeFalse        # create only, no delete
    Test-GmsaRightGranted $create @(New-Rule 0x3 $script:GmsaAdGuid.group) @($script:G) | Should -BeFalse      # other class
    Test-GmsaRightGranted $create @(New-Rule 0x3 $script:GmsaAdGuid.gmsa -Only -Cont) @($script:G) | Should -BeFalse   # inherit-only: not on the OU itself
    Test-GmsaRightGranted $create @(New-Rule 983551) @($script:G) | Should -BeTrue                              # GenericAll
    Test-GmsaRightGranted $create @(New-Rule 0x3 $script:GmsaAdGuid.gmsa -Sid 'S-1-5-21-9-999') @($script:G) | Should -BeFalse
    Test-GmsaRightGranted $create @(New-Rule 0x3 $script:GmsaAdGuid.gmsa -Deny) @($script:G) | Should -BeFalse
    $spn = New-GmsaRightSpec 'spn-user' 'OU=Service Accounts,DC=example,DC=local' 'x'
    Test-GmsaRightGranted $spn @(New-Rule 0x20 $script:GmsaAdGuid.spn $script:GmsaAdGuid.user -Cont -Only) @($script:G) | Should -BeTrue
    Test-GmsaRightGranted $spn @(New-Rule 0x20 $script:GmsaAdGuid.spn $script:GmsaAdGuid.user) @($script:G) | Should -BeFalse    # not inherited to children
    Test-GmsaRightGranted $spn @(New-Rule 0x20 $script:GmsaAdGuid.spn $script:GmsaAdGuid.computer -Cont) @($script:G) | Should -BeFalse
    Test-GmsaRightGranted $spn @(New-Rule 0x20028 '' '' -Cont) @($script:G) | Should -BeTrue                    # GenericWrite on all descendants
  }
  It 'asks for rights where the plan works: new-object OU, existing gMSAs, old accounts (single account when in a container or protected)' {
    $hosts = @(
      [pscustomobject]@{ Host = 'REC01'; Convert = $true; GmsaDn = ''; Spns = @('VideoOS/rec01:7609'); Holders = @([pscustomobject]@{ Dn = 'CN=svc-rec01,OU=Svc,DC=example,DC=local'; Class = 'user'; Account = 'svc-rec01'; Spn = 'VideoOS/rec01:7609'; Protected = $false }) },
      [pscustomobject]@{ Host = 'REC02'; Convert = $false; GmsaDn = 'CN=sarec02,OU=Old gMSAs,DC=example,DC=local'; Spns = @('VideoOS/rec02:7609'); Holders = @([pscustomobject]@{ Dn = 'CN=svc-rec02,CN=Users,DC=example,DC=local'; Class = 'user'; Account = 'svc-rec02'; Spn = 'VideoOS/rec02:7609'; Protected = $false }) },
      [pscustomobject]@{ Host = 'REC03'; Convert = $true; GmsaDn = ''; Spns = @(); Holders = @() })
    $r = @(Get-GmsaRequiredAdRights -GroupContainer 'OU=gMSAs,DC=example,DC=local' -GmsaContainer 'OU=gMSAs,DC=example,DC=local' -Hosts $hosts)
    @($r | ForEach-Object { "$($_.Kind)@$($_.Target)" }) | Should -Be @(
      'create-group@OU=gMSAs,DC=example,DC=local', 'create-gmsa@OU=gMSAs,DC=example,DC=local', 'member@OU=gMSAs,DC=example,DC=local',
      'spn-gmsa@OU=gMSAs,DC=example,DC=local', 'spn-user@OU=Svc,DC=example,DC=local',
      'spn-gmsa@OU=Old gMSAs,DC=example,DC=local', 'spn-object@CN=svc-rec02,CN=Users,DC=example,DC=local')
    @($r | Where-Object { $_.Kind -eq 'create-group' })[0].Why | Should -Match 'REC01, REC03'
  }
  It 'plans recorders without a failover, and built-in recorders, only when chosen per host' {
    $inv = (Invoke-Rehearsal -Fleet (Get-Fleet)).Inventory
    (@((New-GmsaPlan -Inventory $inv).Decisions | Where-Object { $_.Host -eq 'REC16' })[0]).Action | Should -Be 'Blocked'
    (@((New-GmsaPlan -Inventory $inv -GapHosts 'REC16').Decisions | Where-Object { $_.Host -eq 'REC16' })[0]).Action | Should -Not -Be 'Blocked'
    $bi = @((New-GmsaPlan -Inventory $inv).Decisions | Where-Object { $_.Action -eq 'Report' -and @($_.OldKinds) -contains 'BuiltIn' } | ForEach-Object { $_.Host })
    $bi | Should -Not -BeNullOrEmpty
    (@((New-GmsaPlan -Inventory $inv -BuiltInHosts $bi[0]).Decisions | Where-Object { $_.Host -eq $bi[0] })[0]).Action | Should -Not -Be 'Report'
  }
  It 'interactive plan asks per host and remembers the answer; an unattended plan reuses it' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet); $env:NO_COLOR = '1'
    $script:Answers = New-Object System.Collections.Queue; foreach ($a in '', '', 'n', '1', 'n') { $script:Answers.Enqueue($a) }   # gMSA name prefix (Enter = sa), file-server access (Enter = per share), NETWORK SERVICE (none), no-failover (1), built-in (none)
    function Read-Host { param($Prompt, [switch]$AsSecureString) $script:Answers.Dequeue() }
    $p1 = Invoke-GmsaPlanCmd -Inventory $r.Inventory -WorkDir $r.Work -GroupPrefix 'MilestoneHosts' -Interactive 6>$null
    (@($p1.Decisions | Where-Object { $_.Host -eq 'REC16' })[0]).Action | Should -Not -Be 'Blocked'
    (Read-GmsaSettings $r.Work $r.Inventory.ManagementServer).GapHosts | Should -Be @('REC16')
    Remove-Item Function:\Read-Host
    $p2 = Invoke-GmsaPlanCmd -Inventory $r.Inventory -WorkDir $r.Work -GroupPrefix 'MilestoneHosts' 6>$null
    (@($p2.Decisions | Where-Object { $_.Host -eq 'REC16' })[0]).Action | Should -Not -Be 'Blocked'
  }
  It 'the permissions step: picks the OU and group, finds missing rights, sets them with the typed account, and checks again' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet); $env:NO_COLOR = '1'
    $r.State.Gmsas.Clear(); $r.State.Members.Clear()   # nothing created in AD yet: the create rights are needed
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer) -Op 'test' -Argv @('test'))
    $env:GMSACTL_FORCE_INTERACTIVE = '1'
    $script:Answers = New-Object System.Collections.Queue
    foreach ($a in 't', 'OU=gMSAs,DC=example,DC=local', '2', 'YES', 'EXAMPLE\da', 'pw') { $script:Answers.Enqueue($a) }
    function Read-Host { param($Prompt, [switch]$AsSecureString) $v = $script:Answers.Dequeue(); if ($AsSecureString) { ConvertTo-SecureString $v -AsPlainText -Force } else { $v } }
    try { $res = Invoke-GmsaPermissions -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null }
    finally { Remove-Item Function:\Read-Host; $env:GMSACTL_FORCE_INTERACTIVE = $null }
    $res.Group | Should -Be 'Milestone Operators'
    $res.Granted | Should -BeGreaterThan 0
    $res.Missing | Should -Be 0
    $r.State.Ou | Should -Be 'OU=gMSAs,DC=example,DC=local'
    @($r.State.PermGrants) | Should -Contain 'create-gmsa@OU=gMSAs,DC=example,DC=local'
    $set = Read-GmsaSettings $r.Work $r.Plan.ManagementServer
    $set.GmsaOu | Should -Be 'OU=gMSAs,DC=example,DC=local'; $set.OperatorGroup | Should -Be 'Milestone Operators'
    # unattended re-check uses the saved choices, changes nothing
    $n = $r.State.PermGrants.Count
    $res2 = Invoke-GmsaPermissions -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work 6>$null
    $res2.Missing | Should -Be 0; $r.State.PermGrants.Count | Should -Be $n
  }
  It 'does not ask for rights whose work is already done in AD (group with its computer, gMSA allowing it)' {
    $hosts = @([pscustomobject]@{ Host = 'REC1'; Convert = $true; GmsaDn = 'CN=sarec1,OU=gMSAs,DC=example,DC=local'; Spns = @(); Holders = @(); NeedGroup = $false; NeedMember = $false; NeedGmsa = $false },
               [pscustomobject]@{ Host = 'REC2'; Convert = $true; GmsaDn = ''; Spns = @(); Holders = @(); NeedGroup = $false; NeedMember = $true; NeedGmsa = $true })
    $r = @(Get-GmsaRequiredAdRights -GroupContainer 'OU=gMSAs,DC=example,DC=local' -GmsaContainer 'OU=gMSAs,DC=example,DC=local' -Hosts $hosts)
    @($r | ForEach-Object { $_.Kind }) | Should -Not -Contain 'create-group'
    ($r | Where-Object { $_.Kind -eq 'create-gmsa' }).Why | Should -Be 'new gMSAs for REC2'
    ($r | Where-Object { $_.Kind -eq 'member' }).Why | Should -Match 'REC2' 
    ($r | Where-Object { $_.Kind -eq 'member' }).Why | Should -Not -Match 'REC1'
    $r = @(Get-GmsaRequiredAdRights -GroupContainer 'OU=g,DC=x' -GmsaContainer 'OU=g,DC=x' -Hosts @($hosts[0]))
    $r.Count | Should -Be 0
  }
  It 'apply with a saved OU and operator group that have every right asks nothing (not again on every apply)' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet); $env:NO_COLOR = '1'
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer) -Op 'test' -Argv @('test'))
    $env:GMSACTL_FORCE_INTERACTIVE = '1'
    $script:Answers = New-Object System.Collections.Queue
    foreach ($a in 't', 'OU=gMSAs,DC=example,DC=local', '2', 'YES', 'EXAMPLE\da', 'pw') { $script:Answers.Enqueue($a) }
    function Read-Host { param($Prompt, [switch]$AsSecureString) $v = $script:Answers.Dequeue(); if ($AsSecureString) { ConvertTo-SecureString $v -AsPlainText -Force } else { $v } }
    try {
      $r.State.Gmsas.Clear(); $r.State.Members.Clear()
      [void](Invoke-GmsaPermissions -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null)
      $script:Answers.Count | Should -Be 0
      # the next apply: no answer queued, so any question would fail the test
      { Invoke-GmsaPermissionGate -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null } | Should -Not -Throw
    } finally { Remove-Item Function:\Read-Host; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  }
  It 'the grant question is asked again after a stray Enter; only YES grants, NO is recorded' {
    foreach ($case in @(@{ A = @('t', 'OU=gMSAs,DC=example,DC=local', '2', '', 'yes', 'NO'); Granted = $false },
                        @{ A = @('t', 'OU=gMSAs,DC=example,DC=local', '2', '', 'YES', 'EXAMPLE\da', 'pw'); Granted = $true })) {
      $r = Invoke-Rehearsal -Fleet (Get-Fleet); $env:NO_COLOR = '1'
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer) -Op 'test' -Argv @('test'))
      $env:GMSACTL_FORCE_INTERACTIVE = '1'
      $script:Answers = New-Object System.Collections.Queue; foreach ($a in $case.A) { $script:Answers.Enqueue($a) }
      function Read-Host { param($Prompt, [switch]$AsSecureString) $v = $script:Answers.Dequeue(); if ($AsSecureString) { ConvertTo-SecureString $v -AsPlainText -Force } else { $v } }
      try { $res = Invoke-GmsaPermissions -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null }
      finally { Remove-Item Function:\Read-Host; $env:GMSACTL_FORCE_INTERACTIVE = $null }
      $script:Answers.Count | Should -Be 0                      # every answer was asked for: the empty one did not decide
      ($res.Granted -gt 0) | Should -Be $case.Granted
      if (-not $case.Granted) { Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer) | Should -Match 'operator answered NO' }
    }
  }
  It 'lists the groups a plan adds gMSAs to, once each (file access and Log on as a service)' {
    $plan = [pscustomobject]@{ Steps = @(
      [pscustomobject]@{ Kind = 'ad-groupjoin'; Detail = [pscustomobject]@{ Groups = @('CORP\Recorder-Storage', 'CORP\Recorder-Archive') } },
      [pscustomobject]@{ Kind = 'ad-logonright'; Detail = [pscustomobject]@{ Groups = @('CORP\recorder-storage', 'CORP\Svc-Logon') } },
      [pscustomobject]@{ Kind = 'ad-group'; Detail = [pscustomobject]@{ Groups = @('CORP\Other') } }) }
    @(Get-GmsaPlanJoinGroups $plan) | Should -Be @('CORP\Recorder-Storage', 'CORP\Recorder-Archive', 'CORP\Svc-Logon')
  }
  It 'a group a gMSA joins without Write Members: granted to the operator group, another user, or left' {
    foreach ($case in @(@{ A = @('YES', '', 'EXAMPLE\da', 'pw'); To = 'S-1-5-21-9-1101'; Missing = 0 },
                        @{ A = @('YES', 'nobody', 'opuser', 'EXAMPLE\da', 'pw'); To = 'S-1-5-21-9-2001'; Missing = 0 },
                        @{ A = @('', 'NO'); To = ''; Missing = 1 })) {
      $r = Invoke-Rehearsal -Fleet (Get-Fleet); $env:NO_COLOR = '1'
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer) -Op 'test' -Argv @('test'))
      $r.State.NoWriteGroups = @('Svc-Logon')
      $plan = [pscustomobject]@{ ManagementServer = $r.Plan.ManagementServer; Steps = @(
        [pscustomobject]@{ Kind = 'ad-groupjoin'; Detail = [pscustomobject]@{ Groups = @('CORP\Recorder-Storage') } },
        [pscustomobject]@{ Kind = 'ad-logonright'; Detail = [pscustomobject]@{ Groups = @('CORP\Svc-Logon') } }) }
      $op = [pscustomobject]@{ Name = 'Milestone Operators'; Sid = 'S-1-5-21-9-1101'; Dn = 'CN=Milestone Operators,OU=Groups,DC=example,DC=local' }
      $env:GMSACTL_FORCE_INTERACTIVE = '1'
      $script:Answers = New-Object System.Collections.Queue; foreach ($a in $case.A) { $script:Answers.Enqueue($a) }
      function Read-Host { param($Prompt, [switch]$AsSecureString) $v = $script:Answers.Dequeue(); if ($AsSecureString) { ConvertTo-SecureString $v -AsPlainText -Force } else { $v } }
      try { $res = Invoke-GmsaJoinGroupRights -Provider $r.Provider -Plan $plan -OperatorGroup $op -Interactive 6>$null }
      finally { Remove-Item Function:\Read-Host; $env:GMSACTL_FORCE_INTERACTIVE = $null }
      $script:Answers.Count | Should -Be 0
      $res.Missing | Should -Be $case.Missing
      if ($case.To) {
        @($r.State.PermGrants) | Should -Be @('member-group@CN=Svc-Logon,OU=Groups,DC=example,DC=local')   # only the group that lacked it
        @($r.State.Acl['CN=Svc-Logon,OU=Groups,DC=example,DC=local'])[0].Sid | Should -Be $case.To
      } else { $r.State.PermGrants.Count | Should -Be 0; Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer) | Should -Match 'grant Write Members' }
    }
  }
  It 'unattended: a group a gMSA joins without Write Members counts as missing, and nothing is asked' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet); $env:NO_COLOR = '1'
    $r.State.NoWriteGroups = @('Svc-Logon')
    $plan = [pscustomobject]@{ Steps = @([pscustomobject]@{ Kind = 'ad-logonright'; Detail = [pscustomobject]@{ Groups = @('CORP\Svc-Logon') } }) }
    $op = [pscustomobject]@{ Name = 'Milestone Operators'; Sid = 'S-1-5-21-9-1101'; Dn = '' }
    (Invoke-GmsaJoinGroupRights -Provider $r.Provider -Plan $plan -OperatorGroup $op 6>$null).Missing | Should -Be 1
    $r.State.NoWriteGroups = @()
    (Invoke-GmsaJoinGroupRights -Provider $r.Provider -Plan $plan -OperatorGroup $op 6>$null).Missing | Should -Be 0
  }
  It 'live AD lookups return nothing (no exception) when the object does not exist yet' {
    # a gMSA not created yet -> @(Get-ADObject ...)[0] threw IndexOutOfRange under StrictMode
    function Get-ADObject { param($LDAPFilter, $Properties, $Server, $Credential, $ErrorAction) }
    function Get-ADGroup { param($Filter, $Server, $Credential, $ErrorAction) }
    Get-GmsaLivePermObject 'gmsa' 'samissing01' | Should -BeNullOrEmpty
    Find-GmsaLivePermGroup 'No Such Group' | Should -BeNullOrEmpty
  }
  It 'the live grant and checks read and write through the AD provider, with the typed account for the grant' {
    $body = (Get-Command Grant-GmsaLivePerm).ScriptBlock.ToString()
    $body | Should -Match 'ActiveDirectoryAccessRule'
    $body | Should -Match 'Set-Acl'
    (Get-Command Get-GmsaLivePermAccountGroups).ScriptBlock.ToString() | Should -Match 'tokenGroups'
    # '@(Get-GmsaPermAdArgs)' splats an ARRAY (positional binding: 'Cannot convert System.Object[] to ADDomain'); splat a variable
    (Get-Content -Raw (Join-Path $PSScriptRoot '..\lib\Permissions.ps1')) | Should -Not -Match '@\(Get-GmsaPermAdArgs'
  }
}

Describe 'A new gMSA not yet on the host''s domain controller' {
  It 'waits before failing a primary over, and continues once the account has replicated' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $st.NotVisible['REC12'] = 2; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $res = Invoke-GmsaApply -Provider $p -Plan (New-GmsaPlan -Inventory $inv) -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    $res.failed | Should -Be 0
    $st.NotVisible['REC12'] | Should -Be 0
    $i = [array]::IndexOf(@($st.History), (@($st.History) | Where-Object { $_ -like 'rec Stop REC12' } | Select-Object -First 1))
    $i | Should -BeGreaterThan -1   # it was failed over only after the waits
  }
  It 'stops with a clear message, before failing the primary over, when the account never arrives' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $st.NotVisible['REC11'] = 999; $st.SyncDenied = $true; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $old = $script:GmsaVisibleWaitMin; $script:GmsaVisibleWaitMin = 0
    try { $res = Invoke-GmsaApply -Provider $p -Plan (New-GmsaPlan -Inventory $inv) -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null } finally { $script:GmsaVisibleWaitMin = $old }
    $res.failed | Should -Be 1
    @($st.History | Where-Object { $_ -eq 'rec Stop REC11' }) | Should -BeNullOrEmpty
    Get-Content -Raw (Get-GmsaJournalPath $w $f.ManagementServer) | Should -Match 'does not know .* run apply again'
  }
  It 'replicates just the gMSA and its group to the host''s DC at once when allowed, and says so when not' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $st.NotVisible['FO11'] = 999; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $old = $script:GmsaVisibleWaitMin; $script:GmsaVisibleWaitMin = 0
    try { Wait-GmsaVisible -Provider $p -Computer 'FO11' -Gmsa 'EXAMPLE\safo11$' 6>$null } finally { $script:GmsaVisibleWaitMin = $old }
    @($st.Syncs) | Should -Be @('EXAMPLE\safo11$>rodc01.example.local')
    Get-Content -Raw (Get-GmsaJournalPath $w $f.ManagementServer) | Should -Match 'replicate EXAMPLE'
    $st2 = New-GmsaMockState $f; $st2.NotVisible['FO11'] = 1; $st2.SyncDenied = $true; $p2 = Get-GmsaMockProvider $st2
    $out = Wait-GmsaVisible -Provider $p2 -Computer 'FO11' -Gmsa 'EXAMPLE\safo11$' 6>&1 | Out-String
    $out | Should -Match 'could not replicate to rodc01.example.local: mock: Access is denied'
    $out | Should -Match 'now knows'
  }
  It 'waits for the Management Server''s DC to know a failover gMSA before adding it to the Milestone role (otherwise: User does not exist)' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $ms = (($f.ManagementServer -split '\.')[0]).ToUpper()
    $st = New-GmsaMockState $f; $st.NotVisible[$ms] = 2; $st.SyncDenied = $true; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $res = Invoke-GmsaApply -Provider $p -Plan (New-GmsaPlan -Inventory $inv) -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    $res.failed | Should -Be 0
    $st.NotVisible[$ms] | Should -Be 0
    @($st.VisibleChecks) | Should -Contain "$ms name"
    @($st.FailoverRole).Count | Should -BeGreaterThan 0
    $st2 = New-GmsaMockState $f; $st2.NotVisible[$ms] = 999; $st2.SyncDenied = $true; $p2 = Get-GmsaMockProvider $st2
    $w2 = New-TestWork; [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w2 $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv2 = Invoke-GmsaDiscover -Provider $p2 -ManagementServer $f.ManagementServer -WorkDir $w2 -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $old = $script:GmsaVisibleWaitMin; $script:GmsaVisibleWaitMin = 0
    try { $res2 = Invoke-GmsaApply -Provider $p2 -Plan (New-GmsaPlan -Inventory $inv2) -Inventory $inv2 -WorkDir $w2 -Yes -SettleSec 0 -StopOnError 6>$null } finally { $script:GmsaVisibleWaitMin = $old }
    $res2.failed | Should -Be 1
    @($st2.FailoverRole) | Should -BeNullOrEmpty
    Get-Content -Raw (Get-GmsaJournalPath $w2 $f.ManagementServer) | Should -Match 'still does not know .* run apply again'
  }
  It 'a long wait prints a progress line instead of going quiet' {
    $env:NO_COLOR = '1'
    $hb = New-GmsaHeartbeat 'REC01 starting again (WinRM)' 0 15
    $out = Write-GmsaHeartbeat $hb 6>&1 | Out-String
    $out | Should -Match 'REC01 starting again \(WinRM\): still waiting \(0:0\d of up to 15 min\)'
    $hb2 = New-GmsaHeartbeat 'x' 3600; (Write-GmsaHeartbeat $hb2 6>&1 | Out-String) | Should -BeNullOrEmpty   # not before its interval
  }
  It 'grants file-server rights by SID, not by name' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $b = (Get-Command Start-GmsaLiveFsGrant).ScriptBlock.ToString() + (Get-Command Invoke-GmsaNtfsOverNetwork).ScriptBlock.ToString()
    $b | Should -Match 'Get-GmsaLiveGmsaSid'
    $b | Should -Match 'Grant-GmsaShareBySid'
    $b | Should -Not -Match '-AccountName \$sid'   # Grant-SmbShareAccess does not take a SID
    $b | Should -Match '\*\$\{sid\}:\(OI\)\(CI\)'
    $b | Should -Match 'Diagnostics.ProcessStartInfo'   # Start-Process -PassThru loses the exit code
    $st = (Get-Command Start-GmsaLiveFsGrant).ScriptBlock.ToString()
    $st | Should -Match 'Start-GmsaNtfsTask'                          # on the file server (much faster than remote grants)
    $st | Should -Match 'catch \[GmsaRemoteUnavailable\]'             # the network path only when the server cannot be reached
  }
}

Describe 'Management Server login' {
  BeforeAll { . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1'); $env:NO_COLOR = '1' }
  It 'lists every message in the exception chain (the Milestone error has an empty message of its own)' {
    $inner = New-Object System.Net.WebException('The remote name could not be resolved: ms01')
    $outer = New-Object System.InvalidOperationException('', $inner)
    Get-GmsaExceptionChain $outer | Should -Match 'InvalidOperationException <- WebException: The remote name could not be resolved'
  }
  It 'retries a short name with the full DNS name and returns the name that worked' {
    $script:Tried = @()
    $c = { param($srv) $script:Tried += $srv; if ($srv -notmatch '\.') { throw (New-Object System.Exception('')) } }
    $p = { param($srv) [pscustomobject]@{ Addresses = '10.0.0.5'; Port80 = $true; Port443 = $true; Idp = 'https 200' } }
    Invoke-GmsaMsConnect -Server 'MS01' -DnsDomain 'Corp.Example.org' -Connect $c -Probe $p 6>$null | Should -Be 'ms01.corp.example.org'
    $script:Tried | Should -Be @('MS01', 'ms01.corp.example.org')
  }
  It 'explains the most likely cause when the login fails' {
    $c = { param($srv) throw (New-Object System.Exception('')) }
    { Invoke-GmsaMsConnect -Server 'ms01.corp.example.org' -DnsDomain 'corp.example.org' -Connect $c -Probe { param($s) [pscustomobject]@{ Addresses = 'not resolved (x)'; Port80 = $false; Port443 = $false; Idp = '' } } 6>$null } | Should -Throw '*does not resolve*'
    { Invoke-GmsaMsConnect -Server 'ms01.corp.example.org' -DnsDomain 'corp.example.org' -Connect $c -Probe { param($s) [pscustomobject]@{ Addresses = '10.0.0.5'; Port80 = $false; Port443 = $false; Idp = '' } } 6>$null } | Should -Throw '*neither TCP 80 nor 443*'
    # short name ServerNotFound, full name 401: the refused credential is the cause, not the IDP probe's 500
    $c2 = { param($s) if ($s -notmatch '\.') { throw [Exception]::new('ServerNotFoundMIPException') } else { throw [Exception]::new('InvalidCredentialsMIPException: Failed to receive token from IDP', [Net.WebException]::new('The remote server returned an error: (401) Unauthorized.', [ComponentModel.Win32Exception]::new('The logon attempt failed'))) } }
    { Invoke-GmsaMsConnect -Server 'MS01' -DnsDomain 'corp.example.org' -Connect $c2 -Probe { param($s) [pscustomobject]@{ Addresses = '10.0.0.5'; Port80 = $true; Port443 = $true; Idp = 'http 500' } } 6>$null } | Should -Throw "*refused the Milestone account's credentials*"
    { Invoke-GmsaMsConnect -Server 'ms01.corp.example.org' -DnsDomain 'corp.example.org' -Connect $c -Probe { param($s) [pscustomobject]@{ Addresses = '10.0.0.5'; Port80 = $true; Port443 = $true; Idp = 'https 200' } } 6>$null } | Should -Throw '*check the Milestone account*'
  }
}

Describe 'Support bundle sanitizer' {
  It 'hides every folder under a user profile, OneDrive organization folders included, in plain and JSON form' {
    $S = New-GmsaSanitizer -Domains @('corp.example.org') -NetBIOS @('CORP') -Hosts @('MS01') -Users @('CORP\jdoe')
    $plain = 'inventory written: C:\Users\jdoe\OneDrive - Example Org\Shared\gMSA\gmsactl-logs\MS01.inventory.json'
    $json  = '{"inventory":"C:\\Users\\jdoe\\OneDrive - Example Org\\Shared\\gMSA\\gmsactl-logs\\MS01.inventory.json","op":"discover"}'
    foreach ($in in $plain, $json) {
      $out = ConvertTo-GmsaSanitized $S $in
      $out | Should -Not -Match 'Example Org'
      $out | Should -Not -Match 'Shared'
      $out | Should -Not -Match 'jdoe'
      $out | Should -Match '<PROFILE>'
      $out | Should -Match 'HOST-\d+\.inventory\.json'
    }
    (ConvertTo-GmsaSanitized $S $json) | Should -Match '"op":"discover"'   # the rest of the record survives
    ConvertTo-GmsaSanitized $S 'see C:\Users\jdoe\Desktop' | Should -Be 'see <PROFILE>\Desktop'
    ConvertTo-GmsaSanitized $S 'OneDrive - Example Org' | Should -Be 'OneDrive - ORG'
  }
  It 'knows a Management Server from the work folder before any inventory exists' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    Set-Content (Join-Path $ld 'ms20.journal.jsonl') '{"message":"no inventory for MS20 yet: run discover first"}'
    $S = Get-GmsaKnownIdentifiers -LogDir $ld -Extra @{ ManagementServer = 'ms20b.corp.example.org' }
    $out = ConvertTo-GmsaSanitized $S ((Get-Content -Raw (Join-Path $ld 'ms20.journal.jsonl')) + ' ms20.journal.jsonl MS20B')
    $out | Should -Not -Match '(?i)ms20'
    $out | Should -Match 'HOST-\d+\.journal\.jsonl'
  }
  It 'tokenizes the DCs and accounts named only by the Kerberos and registration reports' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    Set-Content (Join-Path $ld 'gmsactl-kerberos.csv') @('"ManagementServer","Server","Account","Check","Result","Detail","Action","LastReachedUtc","LastUpdateUtc"', '"MS1","XE1-VDC-02","","ciphers in use","WARN","not read","none","",""', '"MS1","(domain)","","narrow policy","WARN","x","none","",""')
    Set-Content (Join-Path $ld 'gmsactl-kerberos-ciphers.csv') @('"Kind","Dc","EventId","Type","Account","Service","Client","Count","FirstUtc","LastUtc","Setting"', '"account setting","","","","svc-orgapp-01","2 SPN(s)","","","","","not set"', '"ticket","XE1-VDC-01","4769","RC4","jdoe@CORP.EXAMPLE","HTTP/x","10.1.2.3","2","","",""')
    $S = Get-GmsaKnownIdentifiers -LogDir $ld
    $out = ConvertTo-GmsaSanitized $S '[warn] XE1-VDC-02: not read; SPN accounts: svc-orgapp-01 (not set); XE1-VDC-01 issued RC4 to jdoe'
    $out | Should -Not -Match '(?i)XE1-VDC|svc-orgapp|jdoe'
  }
}

Describe 'Prepare: everything before the change window' {
  It 'runs only phases 1-3, leaves the conversions for apply, reports replication, and apply then skips what prepare did' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $st.NotVisible['REC12'] = 1; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 -MaxPhase 3 6>&1
    $r = @($out | Where-Object { $_ -is [pscustomobject] -or $_ -is [hashtable] -or ($_.PSObject.Properties.Name -contains 'later') })[-1]
    $r.failed | Should -Be 0
    $r.later | Should -BeGreaterThan 0
    @($st.History | Where-Object { $_ -like 'convert *' -or $_ -like 'rec *' -or $_ -like 'reboot *' }) | Should -BeNullOrEmpty   # no Milestone server touched
    @($st.History | Where-Object { $_ -like 'ad *' }).Count | Should -BeGreaterThan 0
    ($out | Out-String) | Should -Match '\[1/\d+\] ad:'
    $rep = Invoke-GmsaReplicationCheck -Provider $p -Plan $plan 6>&1 | Out-String
    $rep | Should -Match 'REC12'
    @($st.Syncs).Count | Should -BeGreaterThan 0
    $a = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    $a.failed | Should -Be 0
    $a.nochange | Should -Be $r.ok   # every step prepare finished is skipped
  }
}

Describe 'File-server grants run in parallel' {
  It 'starts every grant before any finishes, reports each, and (with -StopOnError) stops after the batch when one failed' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet)
    $n = @($r.Plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' -and ($_.Detail.NeedShare -or $_.Detail.NeedNtfs) }).Count
    $n | Should -BeGreaterThan 1
    $r.State.FsMaxParallel | Should -Be $n      # all were running at the same time
    $r.Result.failed | Should -Be 0
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $first = @($plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' -and ($_.Detail.NeedShare -or $_.Detail.NeedNtfs) })[0]
    $st.FailFsOn = @($first.Detail.Path)
    $res = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 -StopOnError 6>$null
    $res.failed | Should -Be 1
    $res.ok | Should -BeGreaterThan 0                                  # the other grants finished
    @($st.History | Where-Object { $_ -like 'convert *' }) | Should -BeNullOrEmpty   # nothing after phase 2 ran
  }
}

Describe 'Apply goes on past a failed host' {
  It 'converts the other hosts when one fails, and the status report says why it failed' {
    $r = Invoke-Rehearsal (Get-Fleet) -FailOn @('REC12')
    $r.Result.failed | Should -BeGreaterThan 0
    @($r.State.History | Where-Object { $_ -like 'convert REC13*' }) | Should -Not -BeNullOrEmpty
    ($r.State.Hosts['REC12'].Services | Where-Object DisplayName -eq 'Milestone XProtect Recording Server').State | Should -Be 'Running'
    $rows = @(Import-Csv (Get-GmsaStatusPath $r.Work 'services'))
    $bad = @($rows | Where-Object { $_.Server -eq 'REC12' -and $_.Service -eq 'Milestone XProtect Recording Server' })[0]
    $bad.Result | Should -Be 'FAIL'
    $bad.Detail | Should -Match 'mock: worker failed on REC12'
    @($rows | Where-Object { $_.Server -eq 'REC13' -and $_.Service -eq 'Milestone XProtect Recording Server' })[0].Result | Should -Be 'PASS'
  }
  It 'a failed pool failover does not hold the next pool member; the primaries it covers wait, with the reason' {
    $r = Invoke-Rehearsal (Get-Fleet) -FailOn @('FO12')
    $fo = @($r.Plan.Steps | Where-Object { $_.Kind -eq 'convert-failover' -and $_.Target -eq 'FO13' })
    if ($fo) { @($r.State.History | Where-Object { $_ -like 'convert FO13*' }) | Should -Not -BeNullOrEmpty }
    $j = Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)
    $j | Should -Match 'waits for fo:FO12 \(failed: mock: worker failed on FO12'
    $rows = @(Import-Csv (Get-GmsaStatusPath $r.Work 'services'))
    @($rows | Where-Object { $_.Detail -match 'waits for fo:FO12 \(failed' }) | Should -Not -BeNullOrEmpty
  }
  It 'a service that was stopped before is moved to the gMSA but left stopped, and a rerun sees the host as done' {
    $setup = { param($st)
      $h = $st.Hosts['FO11']; $acct = [string]@($h.Services)[0].StartName
      $h.Services = @($h.Services) + [pscustomobject]@{ Name = 'MilestoneDataCollectorService'; DisplayName = 'Milestone XProtect Data Collector Server'; StartName = $acct; State = 'Stopped'; StartMode = 'Auto' } }
    $r = Invoke-Rehearsal (Get-Fleet) -Setup $setup
    $j = Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)
    $fo = @($r.Plan.Steps | Where-Object { $_.Kind -eq 'convert-failover' -and $_.Target -eq 'FO11' })[0]
    (Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)) $r.Plan.PlanId)[$fo.Id] | Should -Be 'OK'
    $dc = @($r.State.Hosts['FO11'].Services | Where-Object DisplayName -eq 'Milestone XProtect Data Collector Server')[0]
    $dc.State | Should -Be 'Stopped'; $dc.StartName | Should -Match 'safo11'
    Convert-GmsaHost -Provider $r.Provider -StepId 'again' -Computer 'FO11' -Gmsa $fo.Detail.Gmsa 6>$null | Should -Be 'NO CHANGE'
  }
}

Describe 'Conversion worker: services stopped before are left as found' {
  It 'does not wait for their secret or require them to run; a service that was running still must' {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\worker\apply-gmsa-deltas.ps1'), [ref]$null, [ref]$null)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Confirm-ClientsHealthy' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    function Log { param($m) }
    if (-not (Get-Command Get-Service -ErrorAction SilentlyContinue)) { function Get-Service { param([string]$DisplayName) } }   # Linux CI
    Mock Start-Sleep {}
    Mock Test-Path { $false }   # no secret was written again
    $script:DeletedSecrets = @('C:\ProgramData\Milestone\XProtect Data Collector Server\idp.sec', 'C:\ProgramData\Milestone\XProtect Failover Server\idp.sec')
    Mock Get-Service { @([pscustomobject]@{ DisplayName = 'Milestone XProtect Data Collector Server'; Status = 'Stopped'; StartType = 'Automatic' },
                         [pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; Status = 'Stopped'; StartType = 'Manual' }) }
    $script:LeaveStopped = @('Milestone XProtect Data Collector Server', 'Milestone XProtect Recording Server')
    $bad = @(Confirm-ClientsHealthy)
    ($bad -join ';') | Should -Not -Match 'Data Collector|Recording Server'
    ($bad -join ';') | Should -Match 'secret not written: .*XProtect Failover Server'
    $script:LeaveStopped = @()
    ($bad2 = @(Confirm-ClientsHealthy)) | Out-Null
    ($bad2 -join ';') | Should -Match 'Data Collector Server Stopped a minute after start'
  }
}

Describe 'retire: the old service accounts after the conversion' {
  BeforeEach {
    # REC12 gets an account of its own, so the conversion frees it (svc-milestone stays in use elsewhere)
    $script:R = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) foreach ($x in @($st.Hosts['REC12'].Services)) { $x.StartName = 'EXAMPLE\svc-rec002' } }
    $script:Row = { param($res, $acct) @($res.Rows | Where-Object { $_.Account -like "*\$acct" })[0] }
  }
  It 'keeps an account still configured somewhere, and disables one no longer used (when asked)' {
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -DisableUnused 6>$null
    $m = & $Row $res 'svc-milestone'
    $m.Verdict | Should -Be 'STILL CONFIGURED'
    $m.StillConfigured | Should -Match 'scheduled-task'
    $mob = & $Row $res 'svc-rec002'
    $mob.Verdict | Should -Be 'DISABLED BY GMSACTL'
    @($R.State.History) | Should -Contain 'disable svc-rec002'
    @($R.State.History | Where-Object { $_ -like 'disable svc-milestone*' }) | Should -BeNullOrEmpty
    $csv = @(Import-Csv (Join-Path $R.Work 'gmsactl-logs\gmsactl-accounts.csv'))
    @($csv | Where-Object { $_.Account -like '*svc-rec002' })[0].Verdict | Should -Be 'DISABLED BY GMSACTL'
    (Get-Content -Raw (Get-GmsaJournalPath $R.Work $R.Plan.ManagementServer)) | Should -Match 'disable old account'
    $again = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 6>$null
    (& $Row $again 'svc-rec002').Verdict | Should -Be 'DISABLED'
  }
  It 'reports where an account logged on from after the last gmsactl change, and does not offer to disable it' {
    $t = (Get-Date).ToUniversalTime().AddMinutes(5)
    $R.State.AdLogon['svc-rec002'] = $t
    $R.State.LogonEvents = @([pscustomobject]@{ Sam = 'svc-rec002'; Dc = 'dc01.example.local'; Time = $t; EventId = 4624; Ip = '::ffff:10.9.8.7'; Workstation = '-'; LogonType = '3'; Error = '' })
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -DisableUnused 6>$null
    $mob = & $Row $res 'svc-rec002'
    $mob.Verdict | Should -Be 'IN USE'
    $mob.UsedFrom | Should -Match '^10\.9\.8\.7.*1 event\(s\).*4624'
    $mob.LastLogonDc | Should -Be 'dc01.example.local'
    @($R.State.History | Where-Object { $_ -like 'disable *' }) | Should -BeNullOrEmpty
  }
  It 'does not call an account unused while most domain controllers could not be read, or before the quiet period' {
    $R.State.Dcs = @('dc01.example.local', 'rodc01.example.local', 'rodc02.example.local')
    $R.State.DcDown = @('rodc01.example.local', 'rodc02.example.local')
    $o = (Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -DisableUnused 6>&1 | Out-String)
    $o | Should -Match 'only 1 of 3 answered.*network path'
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -DisableUnused 6>$null
    (& $Row $res 'svc-rec002').Verdict | Should -Be 'NOT PROVEN'
    (& $Row $res 'svc-rec002').DcsNotRead | Should -Match 'rodc01.*rodc02'
    @($R.State.History | Where-Object { $_ -like 'disable *' }) | Should -BeNullOrEmpty
    $R.State.Dcs = @(); $R.State.DcDown = @()
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 7 -DisableUnused 6>$null
    (& $Row $res 'svc-rec002').Verdict | Should -Be 'QUIET (WAIT)'
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 6>$null   # not interactive, not -DisableUnused
    (& $Row $res 'svc-rec002').Verdict | Should -Be 'READY TO DISABLE'
    @($R.State.History | Where-Object { $_ -like 'disable *' }) | Should -BeNullOrEmpty
  }
}

Describe 'retire: one question for every account that qualifies, quiet days asked' {
  BeforeEach {
    $script:R = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) foreach ($x in @($st.Hosts['REC12'].Services)) { $x.StartName = 'EXAMPLE\svc-rec002' }
                                                       foreach ($x in @($st.Hosts['REC13'].Services)) { $x.StartName = 'EXAMPLE\svc-rec003' } }
    $script:Row = { param($res, $acct) @($res.Rows | Where-Object { $_.Account -like "*\$acct" })[0] }
    $env:GMSACTL_FORCE_INTERACTIVE = '1'; $env:NO_COLOR = '1'
  }
  AfterEach { $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'one DISABLE disables every account listed' {
    Mock Read-Host { 'disable' }
    $o = (Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -Interactive 6>&1 | Out-String)
    Should -Invoke Read-Host -Times 1 -Exactly
    $o | Should -Match 'Ready to disable: 2 account\(s\)'
    $o | Should -Match 'ready to disable after: 0 day'
    @($R.State.History) | Should -Contain 'disable svc-rec002'
    @($R.State.History) | Should -Contain 'disable svc-rec003'
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 6>$null
    (& $Row $res 'svc-rec003').Verdict | Should -Be 'DISABLED'
    (Get-Content -Raw (Get-GmsaJournalPath $R.Work $R.Plan.ManagementServer)) | Should -Match 'disable old account'
  }
  It 'numbers pick some (confirmed once), Enter leaves them all' {
    $script:answers = [Collections.Queue]::new(@('2', 'DISABLE'))
    Mock Read-Host { $script:answers.Dequeue() }
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -Interactive 6>$null
    $d = @($res.Rows | Where-Object { $_.Verdict -eq 'DISABLED BY GMSACTL' }); $d.Count | Should -Be 1
    @($res.Rows | Where-Object { $_.Verdict -eq 'READY TO DISABLE' })[0].Detail | Should -Match 'not chosen'
    @($R.State.History | Where-Object { $_ -like 'disable *' }).Count | Should -Be 1
    Mock Read-Host { '' }
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -Interactive 6>$null
    @($R.State.History | Where-Object { $_ -like 'disable *' }).Count | Should -Be 1
    Should -Invoke Read-Host -Times 3 -Exactly   # 2 for the pick, 1 for Enter: one question per run, not per account
  }
  It 'the quiet days decide READY vs WAIT; the console asks for them and remembers the answer' {
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 30 -Interactive 6>$null
    (& $Row $res 'svc-rec002').Verdict | Should -Be 'QUIET (WAIT)'
    $src = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl.ps1')
    $src | Should -Match "QuietDaysGiven = \`$PSBoundParameters.ContainsKey\('MinQuietDays'\)"
    $src | Should -Match 'Days without activity before an account is ready to disable'
    $src | Should -Match 'RetireQuietDays = \$MinQuietDays; Save-GmsaSettings'
    (Read-GmsaSettings $R.Work $R.Plan.ManagementServer).Keys | Should -Contain 'RetireQuietDays'
  }
}

Describe 'retire: offline DCs do not block disabling, the DCs are read once' {
  BeforeEach {
    $script:R = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) foreach ($x in @($st.Hosts['REC12'].Services)) { $x.StartName = 'EXAMPLE\svc-rec002' } }
    $script:Row = { param($res, $acct) @($res.Rows | Where-Object { $_.Account -like "*\$acct" })[0] }
  }
  It 'disables an account no DC that answered has seen, when most DCs answered, and names the ones that did not' {
    $R.State.Dcs = @('dc01.example.local', 'dc02.example.local', 'rodc01.example.local'); $R.State.DcDown = @('rodc01.example.local')
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -DisableUnused 6>$null
    $m = & $Row $res 'svc-rec002'
    $m.Verdict | Should -Be 'DISABLED BY GMSACTL'
    $m.DcsNotRead | Should -Match 'rodc01'
    @($R.State.History) | Should -Contain 'disable svc-rec002'
    (Get-Content -Raw (Get-GmsaJournalPath $R.Work $R.Plan.ManagementServer)) | Should -Match 'on the 2 of 3 DCs read'
  }
  It 'equal numbers up and down is not "more down than up": still offered' {
    $R.State.DcDown = @('rodc01.example.local')   # 1 of 2
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 6>$null
    (& $Row $res 'svc-rec002').Verdict | Should -Be 'READY TO DISABLE'
    (& $Row $res 'svc-rec002').Detail | Should -Match '1 of 2 DC\(s\) not read \(rodc01\)'
  }
  It 'a replicated lastLogonTimestamp after the change keeps the account (a logon at a DC that was not read)' {
    $R.State.DcDown = @('rodc01.example.local')
    $R.State.Llts['svc-rec002'] = (Get-Date).ToUniversalTime().AddMinutes(10)
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -DisableUnused 6>$null
    (& $Row $res 'svc-rec002').Verdict | Should -Be 'IN USE'
    (& $Row $res 'svc-rec002').Detail | Should -Match 'lastLogonTimestamp.*DC that was not read \(rodc01\)'
    @($R.State.History | Where-Object { $_ -like 'disable *' }) | Should -BeNullOrEmpty
  }
  It 'reads the DC Security logs once for every account used since its change, and counts events per source' {
    $t = (Get-Date).ToUniversalTime().AddMinutes(5)
    $R.State.AdLogon['svc-rec002'] = $t; $R.State.AdLogon['svc-milestone'] = $t
    $R.State.LogonEvents = @(
      [pscustomobject]@{ Sam = 'svc-rec002'; Dc = 'dc01.example.local'; Time = $t; EventId = 4624; Ip = '10.9.8.7'; Workstation = '-'; LogonType = '3'; Count = 41; Error = '' },
      [pscustomobject]@{ Sam = 'svc-milestone'; Dc = 'dc01.example.local'; Time = $t; EventId = 4776; Ip = ''; Workstation = 'WS-77'; LogonType = ''; Count = 3; Error = '' })
    $res = Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 6>$null
    $R.State.EventReads | Should -Be 1
    (& $Row $res 'svc-rec002').UsedFrom | Should -Match '^10\.9\.8\.7.*41 event\(s\)'
    (& $Row $res 'svc-milestone').UsedFrom | Should -Match 'WS-77: 3 event\(s\)'
  }
  It 'the live reads probe and query the DCs in parallel and read each DC log once for all accounts' {
    $live = Get-Content -Raw (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $live | Should -Match 'Test-GmsaTcpPorts @\(\$dcs'
    $live | Should -Match 'Invoke-GmsaLocalParallel -Items \$live'
    $live | Should -Match 'RetireEventsMany = \{ param\(\$Requests\) Get-GmsaLiveRetireEventsMany'
    $up = Test-GmsaTcpPorts @('127.0.0.1', 'no-such-host.invalid') 1 500
    $up['127.0.0.1'] | Should -BeFalse
    $up['no-such-host.invalid'] | Should -BeFalse
    $r = Invoke-GmsaLocalParallel -Items @(1, 2, 3) -Script { param($i, $s) $i * $s.K } -Shared @{ K = 10 } -TimeoutSec 30
    $r[2].Value | Should -Be 20
    $r = Invoke-GmsaLocalParallel -Items @('x') -Script { param($i, $s) throw "boom $i" } -TimeoutSec 30
    $r['x'].Error | Should -Match 'boom x'
  }
}

Describe 'Stale failover listings, rollback, services stopped by a failed attempt' {
  It 'plans a host listed as a failover but running no Failover Server service as a primary, with a warning' {
    $f = Get-Fleet
    $h = @($f.Hosts | Where-Object Host -eq 'FO12')[0]
    $h.Services = @($h.Services | Where-Object { $_.DisplayName -ne 'Milestone XProtect Failover Server' })
    $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    @($plan.Steps | Where-Object { $_.Id -eq 'fo:FO12' }) | Should -BeNullOrEmpty
    ($plan.Warnings -join ' ') | Should -Match 'FO12: Milestone lists it as a failover recorder.*runs no Failover Server service'
    $wave = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'pool' })[0]
    if ($wave) { @($wave.Detail.PoolMembers -split ';') | Should -Not -Contain 'FO12' }
  }
  It 'starts again on the rerun a service that was running before the first attempt and stopped by that failed attempt' {
    $r = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) $st.FailSecretOn = @('FO11') }
    @($r.State.Hosts['FO11'].Services | Where-Object { $_.State -eq 'Running' }) | Should -BeNullOrEmpty   # the failed attempt left them stopped
    $r.State.FailSecretOn = @()
    $res = Invoke-GmsaApply -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Yes -SettleSec 0 6>$null
    $fo = @($r.Plan.Steps | Where-Object { $_.Kind -eq 'convert-failover' -and $_.Target -eq 'FO11' } | Select-Object -First 1)[0]
    (Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)) $r.Plan.PlanId)[$fo.Id] | Should -Be 'OK'
    @($r.State.Hosts['FO11'].Services | Where-Object { $_.State -ne 'Running' }) | Should -BeNullOrEmpty
    (Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)) | Should -Match '"before":"[^"]*Running'
  }
  It 'finds a host a failed conversion left stopped, leaves it when not confirmed, and rolls it back when asked' {
    $r = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) $st.FailSecretOn = @('FO11') }
    $down = @(Get-GmsaStoppedAfterFailure -Provider $r.Provider -Plan $r.Plan -WorkDir $r.Work)
    @($down | ForEach-Object { $_.Host }) | Should -Be @('FO11')
    $old = New-Object PSCredential('EXAMPLE\svc-milestone', (ConvertTo-SecureString 'x' -AsPlainText -Force))
    $n = Invoke-GmsaRollback -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Hosts 'FO11' -Ask -OldCredential $old 6>$null
    $n.RolledBack | Should -Be 0                                           # not interactive: not confirmed, left as it is
    @($r.State.History) | Should -Not -Contain 'rollback FO11'
    $n = Invoke-GmsaRollback -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Hosts 'FO11' -Yes -OldCredential $old 6>$null
    $n.RolledBack | Should -Be 1
    @($r.State.Hosts['FO11'].Services | Where-Object { $_.StartName -ne 'EXAMPLE\svc-milestone' -or $_.State -ne 'Running' }) | Should -BeNullOrEmpty
    (Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)) | Should -Match 'roll back to old account'
    (Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)) | Should -Not -Match '"x"'   # no password in the journal
  }
}

Describe 'Recorders up longer than the uptime limit (site rule: 30 days)' {
  It 'reboots an overdue recorder during its conversion, and flags overdue recorders it does not convert' {
    $r = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) $st.Uptime['FO11'] = 45; $st.Uptime['REC13'] = 12 }
    $h = @($r.State.History)
    $b = [array]::IndexOf($h, @($h | Where-Object { $_ -like 'reboot FO11*' })[0])
    $c = [array]::IndexOf($h, @($h | Where-Object { $_ -like 'convert FO11*' })[0])
    $b | Should -BeGreaterThan -1; $b | Should -BeLessThan $c
    $j = @(Read-GmsaJournal (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer))[0] | Where-Object { $_.event -eq 'result' -and $_.PSObject.Properties.Name -contains 'action' -and $_.action -eq 'reboot (uptime)' }
    @($j | ForEach-Object { $_.target }) | Should -Be @('FO11')          # 12 days: no uptime reboot
    $rows = @(Import-Csv (Get-GmsaStatusPath $r.Work 'services'))
    @($rows | Where-Object Server -eq 'FO11')[0].RebootDue | Should -Be 'no'
    @($rows | Where-Object Server -eq 'REC13')[0].RebootDue | Should -Be 'no'
    # a recorder gmsactl has nothing left to convert on: flagged for a maintenance window, not rebooted
    $r.State.Uptime['REC13'] = 40
    Update-GmsaStatusReport -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work 6>$null
    $rows = @(Import-Csv (Get-GmsaStatusPath $r.Work 'services'))
    @($rows | Where-Object Server -eq 'REC13')[0].RebootDue | Should -Match '^yes: up 40 days .*maintenance window'
    $n = @($r.State.History | Where-Object { $_ -like 'reboot REC13*' }).Count
    Update-GmsaStatusReport -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work 6>$null
    @($r.State.History | Where-Object { $_ -like 'reboot REC13*' }).Count | Should -Be $n   # the report reboots nothing
  }
}

Describe 'Failover gMSAs: least permissions on the Management Server (phase 3)' {
  It 'adds each failover gMSA to the narrow role, never to Administrators, and verify checks it' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null
    $ph3 = @($plan.Steps | Where-Object { [int]$_.Phase -eq 3 })
    $ph3.Count | Should -BeGreaterThan 0
    @($ph3 | Where-Object { $_.Kind -ne 'mgmt-vmsrole' -or $_.Id -notlike 'vmsrole:*' }) | Should -BeNullOrEmpty
    $script:asked = @(); Mock Confirm-GmsaAction { $script:asked += $Prompt; $true }
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -SettleSec 0 -MaxPhase 3 6>&1 | Out-String
    @($script:asked | Where-Object { $_ -like 'Phase 3, Management Server: add each failover gMSA with least permissions*' }).Count | Should -Be 1   # the prompt says what the phase does
    $out | Should -Match "added to role 'Failover Server service' \(not an administrator\)"
    @($st.VmsAdmins) | Should -BeNullOrEmpty
    @($st.FailoverRole).Count | Should -Be $ph3.Count
    $v = Invoke-GmsaVerify -Provider $p -Plan $plan -Inventory $inv 6>&1 | Out-String
    $v | Should -Match "in role 'Failover Server service' \(Management Server Connect only\)"
    $st.VmsAdmins = @($st.FailoverRole[0])                                   # left in Administrators by an older version
    (Invoke-GmsaVerify -Provider $p -Plan $plan -Inventory $inv 6>&1 | Out-String) | Should -Match 'is also in Administrators'
    $st.FailoverRole = @()
    (Invoke-GmsaVerify -Provider $p -Plan $plan -Inventory $inv 6>&1 | Out-String) | Should -Match "is not in role 'Failover Server service'"
  }
  It 'plans the role step for failovers already on their gMSA (converted by an earlier version)' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null
    $fo = @($plan.Steps | Where-Object { $_.Kind -eq 'mgmt-vmsrole' } | ForEach-Object { $_.Detail.Failover })
    $r = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    $st.FailoverRole = @(); $st.VmsAdmins = @($fo | ForEach-Object { 'old' })      # as left by an older version
    $inv2 = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan2 = @(Invoke-GmsaPlanCmd -Inventory $inv2 -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'PlanId' })[-1]
    @($plan2.Decisions | Where-Object { $fo -contains (Get-GmsaShortName $_.Host) } | ForEach-Object { $_.Action } | Sort-Object -Unique) | Should -Be @('Done')
    $s2 = @($plan2.Steps | Where-Object { $_.Kind -eq 'mgmt-vmsrole' })
    @($s2 | ForEach-Object { $_.Detail.Failover } | Sort-Object) | Should -Be @($fo | Sort-Object)
    @($s2 | Where-Object { @($_.After).Count }) | Should -BeNullOrEmpty                # no AD step to wait for
  }
  It 'describes phase 3 as least permissions in the change report' {
    $script:GmsaPhaseNames['3'] | Should -Match 'least permissions'
    $script:GmsaPhaseNames['3'] | Should -Match 'not an administrator'
  }
}

Describe 'Milestone services to NETWORK SERVICE' {
  BeforeAll {
    function Get-NsFleet { $f = Get-Fleet
      $m = @($f.Hosts | Where-Object { $_.Host -eq 'MS10' })[0]
      $m.Services = @($m.Services) + @([pscustomobject]@{ Name = 'MobSvc'; DisplayName = 'Milestone XProtect Mobile Server'; StartName = 'EXAMPLE\svc-rec-01'; State = 'Running' },
                                       [pscustomobject]@{ Name = 'DcSvc'; DisplayName = 'Milestone XProtect Data Collector Server'; StartName = 'EXAMPLE\svc-rec-01'; State = 'Running' })
      $f }
  }
  It 'finds them on hosts that are not converted, never on a converted recorder' {
    $r = Invoke-Rehearsal -Fleet (Get-NsFleet)
    $c = @(Get-GmsaNetSvcCandidates -Inventory $r.Inventory -Decisions @($r.Plan.Decisions))
    @($c | ForEach-Object { $_.Host } | Sort-Object) | Should -Be @('MOB10/Mobile Server', 'MS10/Data Collector Server', 'MS10/Mobile Server')   # a separate Mobile Server host too
    @($c | Where-Object { $_.Computer -like 'REC11' }) | Should -BeNullOrEmpty   # its Data Collector moves to its gMSA
  }
  It 'plans, applies and verifies the change when chosen; the plan id changes and finished steps carry over' {
    $f = Get-NsFleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $p1 = Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null
    $a1 = Invoke-GmsaApply -Provider $p -Plan $p1 -Inventory $inv -WorkDir $w -Yes -SettleSec 0 -MaxPhase 3 6>$null   # prepare
    $a1.failed | Should -Be 0
    $set = Read-GmsaSettings $w $f.ManagementServer; $set.NetSvc = @('MS10/Mobile Server', 'MS10/Data Collector Server'); Save-GmsaSettings $w $f.ManagementServer $set
    $p2 = Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>&1
    $plan2 = @($p2 | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'PlanId' })[-1]
    $plan2.PlanId | Should -Not -Be $p1.PlanId
    ($p2 | Out-String) | Should -Match 'finished step\(s\) of plan .* stay done'
    $ns = @($plan2.Steps | Where-Object { $_.Kind -eq 'svc-netsvc' }); $ns.Count | Should -Be 1; $ns[0].Phase | Should -Be 6
    $phases = @($plan2.Steps | ForEach-Object { [int]$_.Phase }); ($phases -join ',') | Should -Be ((@($phases | Sort-Object)) -join ',')   # steps in phase order
    $out2 = Invoke-GmsaApply -Provider $p -Plan $plan2 -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>&1
    $a2 = @($out2 | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] -and $_.PSObject.Properties.Name -contains 'failed' })[-1]
    ($out2 | Out-String) | Should -Match "added to role 'Mobile Server service' \(not an administrator\)"
    $a2.failed | Should -Be 0
    $a2.nochange | Should -Be $a1.ok                       # prepare's work was not repeated
    @($st.History | Where-Object { $_ -like 'netsvc MS10*' }).Count | Should -Be 1
    $v = Invoke-GmsaVerify -Provider $p -Plan $plan2 -Inventory $inv 6>&1 | Out-String
    $v | Should -Match 'running as NETWORK SERVICE'
    $v | Should -Match "Mobile Server signs in as NT AUTHORITY\\NetworkService, in role 'Mobile Server service'"   # narrow role, not Administrators
    @($st.VmsAdmins | Where-Object { $_ -match 'NetworkService' }) | Should -BeNullOrEmpty
  }
  It 'verify fails when the Mobile Server identity is in no Mobile Server role' {
    $f = Get-NsFleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $set = Read-GmsaSettings $w $f.ManagementServer; $set.NetSvc = @('MS10/Mobile Server'); Save-GmsaSettings $w $f.ManagementServer $set
    $plan = @(Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'PlanId' })[-1]
    (Invoke-GmsaVerify -Provider $p -Plan $plan -Inventory $inv 6>&1 | Out-String) | Should -Match "is not in role 'Mobile Server service'"
  }
}

Describe 'A refused password is typed twice before it is tried again (lockout)' {
  BeforeAll { . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1') }
  BeforeEach { $env:GMSACTL_FORCE_INTERACTIVE = '1'; $env:NO_COLOR = '1' }
  AfterEach { $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'asks again until the two entries match' {
    $script:answers = [Collections.Queue]::new(@('Wrong1', 'Wrong2', 'Right!', 'Right!'))
    Mock Read-Host { ConvertTo-SecureString $script:answers.Dequeue() -AsPlainText -Force }
    $p = Read-GmsaPasswordTwice 'CORP\ms-admin' 6>$null
    [Net.NetworkCredential]::new('', $p).Password | Should -Be 'Right!'
    Should -Invoke Read-Host -Times 4 -Exactly
  }
  It 'stops at the third refusal, and never asks in an unattended run' {
    $c = New-Object Management.Automation.PSCredential('CORP\ms-admin', (ConvertTo-SecureString 'x' -AsPlainText -Force))
    { Request-GmsaPasswordAgain $c 'Milestone account' 3 '401' 6>$null } | Should -Throw '*refused 3 times: stopping before the account is locked out*'
    $env:GMSACTL_FORCE_INTERACTIVE = $null; Mock Test-GmsaInteractive { $false }
    { Request-GmsaPasswordAgain $c 'Milestone account' 1 '401' 6>$null } | Should -Throw '*cannot ask again*'
  }
  It 'logs in to the Management Server after one refused password, retrying only the name that answered' {
    Mock Import-Module {}; Mock Disable-GmsaVmsTelemetry {}
    Mock Get-GmsaMsProbe { [pscustomobject]@{ Addresses = '10.0.0.5'; Port80 = $true; Port443 = $true; Idp = 'http 500' } }
    $script:tried = [Collections.ArrayList]::new()
    function Connect-ManagementServer { param($Server, $Credential, [switch]$AcceptEula, [switch]$Force)
      [void]$script:tried.Add("$Server/$($Credential.GetNetworkCredential().Password)")
      if ($Server -notmatch '\.') { throw [Exception]::new('ServerNotFoundMIPException') }
      if ($Credential.GetNetworkCredential().Password -ne 'Good-1') { throw [Exception]::new('InvalidCredentialsMIPException', [Net.WebException]::new('(401) Unauthorized.', [ComponentModel.Win32Exception]::new('The logon attempt failed'))) } }
    $script:answers = [Collections.Queue]::new(@('Good-1', 'Good-1'))
    Mock Read-Host { ConvertTo-SecureString $script:answers.Dequeue() -AsPlainText -Force }
    $bad = New-Object Management.Automation.PSCredential('CORP\ms-admin', (ConvertTo-SecureString 'Typo' -AsPlainText -Force))
    $prov = Get-GmsaLiveProvider -Credential $bad -HostCredential $bad -DnsDomain 'corp.example.org'
    & $prov.Connect 'ms01' 6>$null
    @($script:tried) | Should -Be @('ms01/Typo', 'ms01.corp.example.org/Typo', 'ms01.corp.example.org/Good-1')
    $script:LiveHostCred.GetNetworkCredential().Password | Should -Be 'Good-1'     # the same account in another role is corrected too
    # a short name that itself answers 401: the full name is not tried with the same bad password
    $script:tried.Clear(); $script:LiveConnectedTo = ''
    function Connect-ManagementServer { param($Server, $Credential, [switch]$AcceptEula, [switch]$Force)
      [void]$script:tried.Add("$Server/$($Credential.GetNetworkCredential().Password)")
      if ($Credential.GetNetworkCredential().Password -ne 'Good-2') { throw [Exception]::new('InvalidCredentialsMIPException', [Net.WebException]::new('(401) Unauthorized.', [ComponentModel.Win32Exception]::new('The logon attempt failed'))) } }
    $script:answers = [Collections.Queue]::new(@('Good-2', 'Good-2'))
    $prov2 = Get-GmsaLiveProvider -Credential $bad -DnsDomain 'corp.example.org'
    & $prov2.Connect 'ms01' 6>$null
    @($script:tried) | Should -Be @('ms01/Typo', 'ms01/Good-2')
  }
}

Describe 'File-server access through the old account''s AD groups (FileAccess = group)' {
  It 'joins the gMSA to the group named on the share, makes no per-share grant where no group grants access, and verify checks it' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $direct = New-GmsaPlan -Inventory $inv
    $plan = New-GmsaPlan -Inventory $inv -FileAccess group
    @($direct.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' }) | Should -BeNullOrEmpty
    $j = @($plan.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' })
    $j.Count | Should -Be 1
    $j[0].Target | Should -Be 'REC14'
    @($j[0].Detail.Groups) | Should -Be @('EXAMPLE\Milestone Recorders')
    @($plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' -and $_.Detail.Recorder -eq 'REC14' }) | Should -BeNullOrEmpty   # no rights of its own
    @($j[0].Detail.GroupOnly).Count | Should -Be 1
    @($plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' }) | Should -BeNullOrEmpty                     # group mode: never a per-share grant
    @($plan.Warnings | Where-Object { $_ -like 'REC11: *no AD group of * grants access there*group mode makes no per-share grant*' }).Count | Should -BeGreaterThan 0
    $conv = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | ForEach-Object { $_.Host }) -contains 'REC14' })[0]
    @($conv.After) | Should -Contain 'grp:REC14'                                # joined before it converts
    $plan.PlanId | Should -Not -Be $direct.PlanId
    $r = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    $r.failed | Should -Be 0
    @($st.History | Where-Object { $_ -like 'join *Milestone Recorders' }).Count | Should -Be 1
    (Invoke-GmsaVerify -Provider $p -Plan $plan -Inventory $inv 6>&1 | Out-String) | Should -Match 'in EXAMPLE\\Milestone Recorders, like '
    $st.Joined.Clear()
    (Invoke-GmsaVerify -Provider $p -Plan $plan -Inventory $inv 6>&1 | Out-String) | Should -Match 'is not in EXAMPLE\\Milestone Recorders'
  }
  It 'makes no per-share grant in group mode even where the old account has entries of its own; says so' {
    $f = Get-Fleet
    $pth = @($f.FileServers[0].Paths | Where-Object { $_.Path -like '*REC11' })[0]
    $pth.ShareAces = @($pth.ShareAces) + @([pscustomobject]@{ Account = 'EXAMPLE\Archive Writers'; Right = 'Change'; Type = 'Allow' })
    $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv -FileAccess group
    $j = @($plan.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' -and $_.Target -eq 'REC11' })
    $j.Count | Should -Be 1
    @($j[0].Detail.GroupOnly) | Should -BeNullOrEmpty
    @($plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' }) | Should -BeNullOrEmpty
    @($plan.Warnings | Where-Object { $_ -like 'REC11: *also has rights of its own there; group mode grants only through*' }).Count | Should -Be 1
  }
  It 'group mode: a path reached through built-in groups needs nothing (drive-root archives on recorders)' {
    $f = Get-Fleet
    $pth = @($f.FileServers[0].Paths | Where-Object { $_.Path -like '*REC11' })[0]
    $pth.ShareAces = @(); $pth.NtfsAces = @([pscustomobject]@{ Identity = 'Everyone'; Rights = 'ReadAndExecute, Synchronize'; Type = 'Allow'; Inherited = $false },
                                            [pscustomobject]@{ Identity = 'BUILTIN\Users'; Rights = 'AppendData'; Type = 'Allow'; Inherited = $false },
                                            [pscustomobject]@{ Identity = 'BUILTIN\Users'; Rights = 'CreateFiles'; Type = 'Allow'; Inherited = $false })
    $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv -FileAccess group
    @($plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' }) | Should -BeNullOrEmpty
    @($plan.Warnings | Where-Object { $_ -like 'REC11: *reached through *BUILTIN\Users*nothing to grant*' }).Count | Should -Be 1
  }
  It 'never offers built-in, well-known or privileged groups, the old account or a computer' {
    $sh = @([pscustomobject]@{ Account = 'EXAMPLE\Domain Admins'; Right = 'Full'; Type = 'Allow' }, [pscustomobject]@{ Account = 'BUILTIN\Administrators'; Right = 'Full'; Type = 'Allow' },
            [pscustomobject]@{ Account = 'EXAMPLE\svc-old'; Right = 'Change'; Type = 'Allow' }, [pscustomobject]@{ Account = 'EXAMPLE\REC01$'; Right = 'Change'; Type = 'Allow' },
            [pscustomobject]@{ Account = 'EXAMPLE\Recorder Writers'; Right = 'Change'; Type = 'Allow' }, [pscustomobject]@{ Account = 'EXAMPLE\Deny Group'; Right = 'Change'; Type = 'Deny' })
    $nt = @([pscustomobject]@{ Identity = 'NT AUTHORITY\SYSTEM'; Rights = 'FullControl'; Type = 'Allow' }, [pscustomobject]@{ Identity = 'EXAMPLE\Domain Users'; Rights = 'Read'; Type = 'Allow' },
            [pscustomobject]@{ Identity = 'EXAMPLE\Archive RW'; Rights = 'Modify'; Type = 'Allow' })
    @(Get-GmsaAccessGroups -OldIdentities @('EXAMPLE\svc-old') -Gmsa 'EXAMPLE\sarec01$' -ShareAces $sh -NtfsAces $nt) | Should -Be @('EXAMPLE\Archive RW', 'EXAMPLE\Recorder Writers')
  }
  It 'plans the join for recorders already converted, using the old account from the earlier plan' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $first = New-GmsaPlan -Inventory $inv
    [void](Invoke-GmsaApply -Provider $p -Plan $first -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null)
    $prior = @{}; foreach ($x in @($first.Decisions | Where-Object { @($_.NetworkIdentities).Count })) { $prior[(Get-GmsaShortName $x.Host)] = @($x.NetworkIdentities) }
    $inv2 = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv2 -FileAccess group -PriorOld $prior
    @($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq 'REC14' })[0].Action | Should -Be 'Done'
    $j = @($plan.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' })
    @($j | ForEach-Object { $_.Target }) | Should -Be @('REC14')
    @($j[0].After) | Should -BeNullOrEmpty
    @($plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' }) | Should -BeNullOrEmpty        # converted hosts get no new per-share grants
  }
}

Describe 'Plan label' {
  It 'shows the plan id with how many recorders it converts and when it was made' {
    $p = [pscustomobject]@{ PlanId = '11bbc5c0ebf1'; Created = '2026-11-24T22:04:36+00:00'; Decisions = @(
      [pscustomobject]@{ Action = 'Convert' }, [pscustomobject]@{ Action = 'Convert' }, [pscustomobject]@{ Action = 'Blocked' }) }
    Format-GmsaPlanLabel $p | Should -Be '11bbc5c0ebf1 (2 recorders to convert, made 2026-11-24 22:04)'
    $p.Decisions = @([pscustomobject]@{ Action = 'Done' })
    Format-GmsaPlanLabel $p | Should -Be '11bbc5c0ebf1 (nothing to convert, made 2026-11-24 22:04)'
    $p.Created = Get-Date '2026-11-25 08:15'; $p.Decisions = @([pscustomobject]@{ Action = 'Convert' })
    Format-GmsaPlanLabel $p | Should -Be '11bbc5c0ebf1 (1 recorder to convert, made 2026-11-25 08:15)'
  }
}

Describe 'Source hygiene' {
  It 'never takes [0] of a filtered or AD result (empty under StrictMode throws IndexOutOfRange)' {
    $bad = foreach ($f in Get-ChildItem (Join-Path $PSScriptRoot '..\lib') -Filter *.ps1) {
      $n = 0; foreach ($line in Get-Content $f.FullName) { $n++; if ($line -match '\}\)\[0\]' -or $line -match '@\(\(?Get-AD\w+[^)]*\)\[0\]') { "$($f.Name):${n}: $($line.Trim())" } } }
    $bad | Should -BeNullOrEmpty
  }
  It 'has no variable whose name swallows a following ? (Windows PowerShell reads "$Scope?" as the variable Scope?)' {
    $root = Join-Path $PSScriptRoot '..'
    $bad = foreach ($f in Get-ChildItem $root -Recurse -Include *.ps1, *.psm1) {
      $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
      $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.UserPath -match '\?$' -and $n.VariablePath.UserPath -ne '?' }, $true) |
        ForEach-Object { "$($f.Name):$($_.Extent.StartLineNumber) $($_.Extent.Text)" }
    }
    @($bad) | Should -BeNullOrEmpty
  }
}

Describe 'Status reports (CSV across runs)' {
  It 'merges by key: no duplicates, other rows kept, an unreachable row keeps its last values' {
    $w = New-TestWork; $path = Join-Path $w 'status.csv'
    $cols = $script:GmsaStatusColumns; $key = @('ManagementServer', 'Server', 'Service'); $sort = @('ManagementServer', 'Server', 'Service')
    $row = { param($ms, $srv, $svc, $after, $res, $reached = $true) [pscustomobject]@{ ManagementServer = $ms; Server = $srv; Service = $svc; AccountBefore = 'EX\svc'; AccountAfter = $after; Result = $res; Reached = $reached } }
    [void](Save-GmsaStatusRows -Path $path -Columns $cols -Key $key -SortBy $sort -Rows @((& $row 'MS1' 'REC1' 'Recording Server' 'EX\sarec1$' 'PASS'), (& $row 'MS2' 'REC9' 'Recording Server' 'EX\svc' 'PENDING')))
    [void](Save-GmsaStatusRows -Path $path -Columns $cols -Key $key -SortBy $sort -Rows @((& $row 'ms1' 'rec1' 'Recording Server' '' '' $false)))
    $all = @(Import-Csv $path)
    $all.Count | Should -Be 2
    $r1 = $all | Where-Object { $_.Server -ieq 'REC1' }
    $r1.Result | Should -Be 'UNREACHABLE'
    $r1.AccountAfter | Should -Be 'EX\sarec1$'
    $r1.Detail | Should -Match 'last result PASS'
    $r1.LastReachedUtc | Should -Not -BeNullOrEmpty
    ($all | Where-Object { $_.Server -eq 'REC9' }).Result | Should -Be 'PENDING'
    @($all.ManagementServer) | Should -Be @('MS1', 'MS2')   # sorted by Management Server
    # a server named in full in an earlier run is the same row (fs01.corp.example and FS01 are not listed twice)
    [void](Save-GmsaStatusRows -Path $path -Columns $cols -Key $key -SortBy $sort -Rows @((& $row 'MS2.example.local' 'rec9.example.local' 'Recording Server' 'EX\sarec9$' 'PASS')))
    @(Import-Csv $path).Count | Should -Be 2
  }
  It 'apply and verify write one row per service per server; an offline server stays listed as UNREACHABLE' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet)
    $sp = Get-GmsaStatusPath $r.Work 'services'
    Test-Path $sp | Should -BeTrue
    $rows = @(Import-Csv $sp)
    $conv = @($r.Plan.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' })
    foreach ($d in $conv) {
      $mine = @($rows | Where-Object { $_.Server -eq (Get-GmsaShortName $d.Host) })
      $mine | Should -Not -BeNullOrEmpty
      @($mine | Where-Object { $_.Result -ne 'PASS' }) | Should -BeNullOrEmpty
      @($mine | Where-Object { $_.AccountAfter -notmatch [regex]::Escape(([string]$d.Gmsa)) }) | Should -BeNullOrEmpty
      @($mine | Where-Object { -not $_.AccountBefore -or $_.AccountBefore -eq $_.AccountAfter }) | Should -BeNullOrEmpty
    }
    @($rows | Where-Object { $_.ManagementServer -ne $r.Plan.ManagementServer }) | Should -BeNullOrEmpty
    $n = $rows.Count
    $off = Get-GmsaShortName $conv[0].Host
    $r.State.Hosts[$off.ToUpper()].Reachable = $false
    [void](Invoke-GmsaVerify -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work 6>$null)
    $rows2 = @(Import-Csv $sp)
    $rows2.Count | Should -Be $n
    $o = @($rows2 | Where-Object { $_.Server -eq $off })
    @($o | Where-Object { $_.Result -ne 'UNREACHABLE' }) | Should -BeNullOrEmpty
    @($o | Where-Object { -not $_.AccountAfter }) | Should -BeNullOrEmpty
    @($rows2 | Where-Object { $_.Server -ne $off -and $_.Result -eq 'UNREACHABLE' }) | Should -BeNullOrEmpty
  }
  It 'a server offline when planned gets one placeholder row, replaced by its services once it answers' {
    $f = Get-Fleet; $h = $f.Hosts | Where-Object { $_.Host -eq 'REC12' } | Select-Object -First 1
    $h | Add-Member -NotePropertyName Reachable -NotePropertyValue $false -Force
    $r = Invoke-Rehearsal -Fleet $f
    $sp = Get-GmsaStatusPath $r.Work 'services'
    $p = @(Import-Csv $sp | Where-Object { $_.Server -eq 'REC12' })
    $p.Count | Should -Be 1
    $p[0].Service | Should -Be '(server not reached)'
    $p[0].Result | Should -Be 'UNREACHABLE'
    $r.State.Hosts['REC12'].Reachable = $true
    [void](Invoke-GmsaVerify -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work 6>$null)
    $p = @(Import-Csv $sp | Where-Object { $_.Server -eq 'REC12' })
    @($p | Where-Object { $_.Service -eq '(server not reached)' }) | Should -BeNullOrEmpty
    $p.Count | Should -BeGreaterThan 0
    @($p | Where-Object { $_.Result -ne 'PENDING' }) | Should -BeNullOrEmpty   # still on its old account: the conversion was missed
  }
  It 'the file-server report lists each storage path per recorder' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet)
    $fp = Get-GmsaStatusPath $r.Work 'fileservers'
    $fs = @($r.Plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' })
    if (-not $fs) { Set-ItResult -Skipped -Because 'the sample fleet has no file-server step'; return }
    $rows = @(Import-Csv $fp)
    $rows.Count | Should -Be $fs.Count
    @($rows | Where-Object { $_.Result -ne 'PASS' }) | Should -BeNullOrEmpty
    @($rows | Where-Object { -not $_.FileServer -or -not $_.Path -or -not $_.Recorder }) | Should -BeNullOrEmpty
  }
}

Describe 'Plan with an archive share the file server does not have' {
  It 'warns instead of blocking, and the group step reads as plain text' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $p0 = Get-GmsaMockProvider (New-GmsaMockState $f)
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv0 = Invoke-GmsaDiscover -Provider $p0 -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $inv = $inv0 | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $base = New-GmsaPlan -Inventory $inv -FileAccess 'group'
    # a converting recorder with UNC storage: its first UNC path becomes a share that does not exist
    $pick = $null
    foreach ($r in @($inv.Recorders)) { $d = @($base.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName $r.Host) })[0]
      $unc = @($r.Storage | Where-Object { $_.Path -like '\\*' })
      if ($d -and $d.Action -eq 'Convert' -and $unc) { $pick = @{ Rec = Get-GmsaShortName $r.Host; Path = [string]$unc[0].Path }; break } }
    $pick | Should -Not -BeNullOrEmpty
    $hit = 0
    foreach ($fs in @($inv.FileServers)) { foreach ($p in @($fs.Paths)) { if (([string]$p.Path).TrimEnd('\') -ieq $pick.Path.TrimEnd('\')) {
      $p.Exists = $false; $p.AclFrom = ''; $p.ShareAces = @(); $p.NtfsAces = @(); $p | Add-Member -NotePropertyName ShareMissing -NotePropertyValue $true -Force; $hit++ } } }
    $hit | Should -BeGreaterThan 0
    foreach ($mode in 'group', 'direct') {
      $plan = New-GmsaPlan -Inventory $inv -FileAccess $mode
      $d = @($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq $pick.Rec })[0]
      $d.Action | Should -Be 'Convert'
      ((@($plan.Warnings) -join "`n")) | Should -Match ([regex]::Escape($pick.Path) + '.*share does not exist')
      ((@($plan.Warnings) -join "`n")) | Should -Not -Match ([regex]::Escape($pick.Path) + '.*rights could not be read')
      $shown = (Show-GmsaPlan $plan 6>&1 | Out-String)
      $shown | Should -Not -Match '-join'
      if ($mode -eq 'group') { $shown | Should -Match 'whichever of .* is a member of \(checked in AD at apply\) -- file-server access' }
    }
  }
}

Describe 'Plan with a storage file server that was not read' {
  It 'does not crash on empty permission lists and blocks only the recorders that store there' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $p0 = Get-GmsaMockProvider (New-GmsaMockState $f)
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv0 = Invoke-GmsaDiscover -Provider $p0 -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $inv = $inv0 | ConvertTo-Json -Depth 12 | ConvertFrom-Json   # as plan reads it: from the JSON file
    $fs = @($inv.FileServers)[0]
    $fs.Reachable = $false; $fs | Add-Member -NotePropertyName Error -NotePropertyValue 'WinRM cannot complete the operation. Verify that ...' -Force
    foreach ($p in @($fs.Paths)) { $p.Exists = $false; $p.AclFrom = ''; $p.ShareAces = @(); $p.NtfsAces = @() }
    $users = @($inv.Recorders | Where-Object { @($_.Storage | Where-Object { $_.Path -like "\\$((($fs.Host) -split '\.')[0])*" -or $_.Path -like "\\$($fs.Host)*" }) } | ForEach-Object { Get-GmsaShortName $_.Host })
    $users | Should -Not -BeNullOrEmpty
    $blocked = 0
    foreach ($mode in 'group', 'direct') {
      $plan = New-GmsaPlan -Inventory $inv -FileAccess $mode
      foreach ($u in $users) {
        $d = @($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq $u })[0]
        if ($d.Action -in 'Done', 'Report', 'Skip') { continue }
        $d.Action | Should -Be 'Blocked'
        $d.Reason | Should -Match 'storage file server was not read'
        $d.Reason | Should -Match 'WinRM cannot complete the operation'
        @($plan.Steps | Where-Object { ($_.Kind -eq 'convert-failover' -and $_.Target -eq $u) -or ($_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | Where-Object { (Get-GmsaShortName $_.Host) -eq $u })) }) | Should -BeNullOrEmpty
        $blocked++
      }
    }
    $blocked | Should -BeGreaterThan 0   # the case was really exercised
  }
  It 'reads an empty permission list as empty, not as one missing entry' {
    { Get-GmsaAccessGroups -OldIdentities @('EX\svc') -Gmsa 'EX\sa1$' -ShareAces $null -NtfsAces @($null) } | Should -Not -Throw
    { Get-GmsaMirrorGrant -Gmsa 'EX\sa1$' -OldIdentities @('EX\svc') -ShareAces $null -NtfsAces @($null) } | Should -Not -Throw
  }
}


Describe 'Registration check and repair (register)' {
  BeforeAll {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    # answers chosen by the prompt text (prompt order depends on the host order)
    function Set-Answers { param([hashtable]$Map) $script:AnsMap = $Map; $script:Asked = [Collections.ArrayList]::new() }
    function New-RegRun { param([scriptblock]$Setup)
      $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
      $st = New-GmsaMockState $f; if ($Setup) { & $Setup $st }; $p = Get-GmsaMockProvider $st
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
      $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
      [pscustomobject]@{ State = $st; Provider = $p; Inventory = $inv; Work = $w } }
  }
  BeforeEach {
    $env:GMSACTL_FORCE_INTERACTIVE = '1'
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) [void]$script:Asked.Add([string]$Prompt)
      foreach ($k in $script:AnsMap.Keys) { if ([string]$Prompt -match $k) { return $script:AnsMap[$k] } }; return '' }
  }
  AfterEach { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }

  It 'reads XProtect log lines: recorder started/broken, failover state and sign-in, Data Collector counters' {
    $r = Join-Path (New-TestWork) 'Milestone'
    foreach ($d in 'XProtect Recording Server\Logs', 'XProtect Recording Server\Secure', 'XProtect Failover Server\Logs', 'XProtect Failover Server\Secure', 'XProtect Data Collector Server\Logs') { New-Item -ItemType Directory -Force (Join-Path $r $d) | Out-Null }
    Set-Content (Join-Path $r 'XProtect Recording Server\Logs\RecorderEngine.log') @(
      "2026-11-24 14:51:52.572-05:00 [    14] INFO       - Recording server 'REC02' started.",
      '2026-11-24 14:51:54.400-05:00 [     3] INFO       - The recording server is offline because its registration to the management server is broken. Right-click the recording server tray icon and start the server configurator to re-register the server.',
      "2026-11-26 01:44:49.701-05:00 [    14] INFO       - Recording server 'REC01' started.")
    Set-Content (Join-Path $r 'XProtect Failover Server\Logs\FailoverService.log') @(
      '2026-11-26 01:44:45.823-05:00 [    10] INFO       - Status message: Changing state. New state: Failover',
      '2026-11-26 01:45:10.265-05:00 [    10] INFO       - Status message: Changing state. New state: Waiting',
      '2026-11-26 01:45:10.280-05:00 [    10] INFO       - Token successfully obtained from the authorization server.',
      '2026-11-26 01:45:15.621-05:00 [    10] INFO       - Status message: Changing state. New state: Watching')
    Set-Content (Join-Path $r 'XProtect Data Collector Server\Logs\DataCollectorEngine.log') @(
      '2026-11-26 10:34:15.583-05:00 [    53] INFO       - Retrying: RegisterDataCollectorServerCommand',
      '2026-11-26 10:35:15.593-05:00 [    22] INFO       - Successfully maintained live counters; currently active live counters: 0 ')
    foreach ($s in 'XProtect Recording Server\Secure\idp.sec', 'XProtect Failover Server\Secure\idp.sec') { Set-Content (Join-Path $r $s) 'x'; (Get-Item (Join-Path $r $s)).LastWriteTimeUtc = [DateTime]::new(2026, 11, 25, 14, 57, 55, [DateTimeKind]::Utc) }
    $svc = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; State = 'Running'; StartMode = 'Manual'; StartName = 'CORP\sarec01f$'; StartedUtc = '2026-11-26T06:45:12Z' },
             [pscustomobject]@{ DisplayName = 'Milestone XProtect Failover Server'; State = 'Running'; StartMode = 'Auto'; StartName = 'CORP\sarec01f$'; StartedUtc = '2026-11-25T14:58:00Z' },
             [pscustomobject]@{ DisplayName = 'Milestone XProtect Data Collector Server'; State = 'Running'; StartMode = 'Auto'; StartName = 'CORP\sarec01f$'; StartedUtc = '2026-11-25T14:58:00Z' })
    $f = Get-GmsaRegistrationFacts -Root $r -Services $svc
    $f.Rec.Started.Match | Should -Be 'REC01'
    $f.Rec.Started.Time | Should -Be ([DateTime]::new(2026, 11, 26, 6, 44, 49, 701, [DateTimeKind]::Utc).ToString('o'))
    $f.Rec.Broken.Time | Should -Match '^2026-11-24T19:51:54'
    $f.Fo.State.Match | Should -Be 'Watching'
    $f.Fo.Failover.Time | Should -Match '^2026-11-26T06:44:45'
    $f.Dc.Retry | Should -Not -BeNullOrEmpty
    $f.Secrets.DataCollector.Exists | Should -BeFalse
    $f.NowUtc = '2026-11-26T15:36:00Z'
    $rows = @(Get-GmsaRegistrationVerdict -Facts $f -Server 'REC01F')
    # the standby ran (Watching, restarted after the takeover ended): judged by its takeover, not its state
    ($rows | Where-Object Service -like '*Recording*').Result | Should -Be 'PROVEN'
    ($rows | Where-Object Service -like '*Recording*').Detail | Should -Match "took over 'REC01'"
    ($rows | Where-Object Service -like '*Failover*').Result | Should -Be 'OK'
    ($rows | Where-Object Service -like '*Data Collector*').Result | Should -Be 'OK'   # counters after the last retry
  }
  It 'calls a running recorder BROKEN when the log says its registration is broken after it started; the Management Server host gets no fix' {
    $f = [pscustomobject]@{ NowUtc = '2026-11-26T12:00:00Z'
      Services = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; State = 'Running'; StartMode = 'Auto'; StartName = 'EX\sa1$'; StartedUtc = '2026-11-26T11:00:00Z' })
      Secrets = [pscustomobject]@{ Recording = [pscustomobject]@{ Exists = $true; WrittenUtc = '2026-11-26T11:00:30Z' }; Failover = [pscustomobject]@{ Exists = $false; WrittenUtc = '' }; DataCollector = [pscustomobject]@{ Exists = $false; WrittenUtc = '' } }
      Rec = [pscustomobject]@{ Started = [pscustomobject]@{ Time = '2026-11-26T11:00:40Z'; Text = 'started'; Match = 'R1' }; Broken = [pscustomobject]@{ Time = '2026-11-26T11:00:42Z'; Text = 'broken'; Match = '' }; SecretError = $null }
      Fo = [pscustomobject]@{ State = $null; Starting = $null; Failover = $null; Token = $null; Fatal = $null }; Dc = [pscustomobject]@{ Ok = $null; Retry = $null; Error = $null } }
    $r = Get-GmsaRegistrationVerdict -Facts $f -Server 'R1'
    $r.Result | Should -Be 'BROKEN'; $r.Action | Should -Be 'register'
    (Get-GmsaRegistrationVerdict -Facts $f -Server 'R1' -ManagementHost).Action | Should -Match '^none'
    $f.Rec.Started.Time = '2026-11-26T11:05:00Z'   # started again after the broken line
    (Get-GmsaRegistrationVerdict -Facts $f -Server 'R1').Result | Should -Be 'OK'
  }
  It 'without a plan: re-registers a broken recorder, asks to start a stopped service, proves a standby by the takeover test' {
    $r = New-RegRun { param($st) $st.RegBroken['REC12'] = @('rec')
      ($st.Hosts['REC11'].Services | Where-Object DisplayName -like '*Data Collector*').State = 'Stopped' }
    Set-Answers @{ 'Re-register REC12' = 'REGISTER'; 'Start Data Collector Server on REC11' = 'y'; 'takeover test for FO11' = 'TEST' }
    $res = Invoke-GmsaRegistration -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null
    $h = @($r.State.History)
    $h | Should -Contain 'register REC12'
    $h | Should -Contain 'start REC11 Milestone XProtect Data Collector Server'
    $h | Should -Contain 'rec Stop REC11'; $h | Should -Contain 'rec Start REC11'   # the primary is started again
    $csv = @(Import-Csv (Join-Path (Get-GmsaLogDir $r.Work) 'gmsactl-registration.csv'))
    ($csv | Where-Object { $_.Server -eq 'REC12' -and $_.Service -like '*Recording*' }).Result | Should -Be 'OK'
    ($csv | Where-Object { $_.Server -eq 'FO11' -and $_.Service -like '*Recording*' }).Result | Should -Be 'PROVEN'
    ($csv | Where-Object { $_.Server -eq 'REC11' -and $_.Service -like '*Data Collector*' }).State | Should -Be 'Running'
    # no takeover test asked for the pool members the run was not told to test: they stay NOT PROVEN for the other team
    @($csv | Where-Object { $_.Server -in 'FO12', 'FO13' -and $_.Service -like '*Recording*' } | ForEach-Object Result | Sort-Object -Unique) | Should -Be @('NOT PROVEN')
    @($script:Asked | Where-Object { $_ -match 'Re-register MS10' }) | Should -BeNullOrEmpty
    $res.Fixed | Should -Be 3
  }
  It 'reports the takeover test in stages: stopped, taken over, recording, started again, handed back' {
    $r = New-RegRun { param($st) }
    $out = Invoke-GmsaTakeoverTest -Provider $r.Provider -Inventory $r.Inventory -Failover 'FO11' 6>&1 | Out-String
    $out | Should -Match '(?s)1/5 REC11: stopping its Recording Server.*2/5 FO11 took over REC11 at .*3/5 FO11 recording for REC11 since .*4/5 REC11: Recording Server started again.*FO11 handed REC11 back after \d+ s.*5/5 REC11 recording again since'
  }
  It 'register shows the media storage as OK when it loaded' {
    $r = New-RegRun { param($st) }
    Set-Answers @{}
    $res = Invoke-GmsaRegistration -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Hosts 'REC12' -NoFix 6>$null
    $row = @(Import-Csv (Join-Path (Get-GmsaLogDir $r.Work) 'gmsactl-registration.csv')) | Where-Object { $_.Server -eq 'REC12' -and $_.Role -eq 'recorder storage' }
    $row.Result | Should -Be 'OK'; $row.Detail | Should -Match 'loaded at its last start'
  }
  It 'a takeover that fails to register is FAILED, and the primary is started again' {
    $r = New-RegRun { param($st) $st.TakeoverFails = @('FO11') }
    Set-Answers @{ 'takeover test for FO11' = 'TEST' }
    [void](Invoke-GmsaRegistration -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Hosts 'FO11' -Interactive 6>$null)
    (Get-GmsaMockSvc $r.State 'REC11' 'Milestone XProtect Recording Server').State | Should -Be 'Running'
    $row = @(Import-Csv (Join-Path (Get-GmsaLogDir $r.Work) 'gmsactl-registration.csv')) | Where-Object { $_.Server -eq 'FO11' -and $_.Service -like '*Recording*' }
    $row.Result | Should -Be 'FAILED'; $row.Detail | Should -Match 'registration to the management server is broken'
  }
  It '-CheckOnly (NoFix) changes nothing and asks nothing' {
    $r = New-RegRun { param($st) $st.RegBroken['REC12'] = @('rec') }
    Set-Answers @{}
    $res = Invoke-GmsaRegistration -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Interactive -NoFix 6>$null
    @($r.State.History | Where-Object { $_ -match '^(register|start|rec) ' }) | Should -BeNullOrEmpty
    $script:Asked.Count | Should -Be 0
    $res.Open | Should -BeGreaterThan 0
  }
}

Describe 'Kerberos check and repair (kerberos)' {
  BeforeEach {
    $env:GMSACTL_FORCE_INTERACTIVE = '1'; $script:Asked = [Collections.ArrayList]::new()
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) [void]$script:Asked.Add([string]$Prompt)
      foreach ($k in $script:AnsMap.Keys) { if ([string]$Prompt -match $k) { return $script:AnsMap[$k] } }; return '' }
  }
  AfterEach { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'judges clock, secure channel and the gMSA settings' {
    $hr = @(Get-GmsaKerberosHostRows -Facts ([pscustomobject]@{ OffsetSec = -400.5; TimeSource = 'dc1'; SecureChannel = $false; SecureChannelError = ''; Dc = 'dc1'; OffsetError = '' }) -Server 'R1')
    ($hr | Where-Object Check -eq 'clock').Action | Should -Be 'resync'; ($hr | Where-Object Check -eq 'clock').Result | Should -Be 'FAIL'
    ($hr | Where-Object Check -eq 'secure channel').Action | Should -Be 'repair'
    $svc = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; State = 'Running'; StartName = 'EX\sa1$'; StartedUtc = '2026-11-20T00:00:00Z' })
    $ad = [pscustomobject]@{ Exists = $true; EncTypes = $null; AllowedGroups = @('MilestoneHosts-R1'); AllowedVia = @(); Groups = @([pscustomobject]@{ Group = 'Archive Writers'; AddedUtc = '2026-11-25T00:00:00Z' }) }
    $rows = @(Get-GmsaKerberosAccountRows -Server 'R1' -Gmsa 'EX\sa1$' -Services $svc -Ad $ad -Ready $null -HostRec $null -DnsDomain 'ex.local' -Owners @{})
    ($rows | Where-Object Check -eq 'password').Action | Should -Be 'join:MilestoneHosts-R1'
    ($rows | Where-Object Check -eq 'service token').Action | Should -Be 'restart:Milestone XProtect Recording Server'
    ($rows | Where-Object Check -eq 'encryption').Result | Should -Be 'FAIL'   # not set: the DC default, RC4 included
    $enc = { param($e, $t, $pol = 0x7ffffff8) $ad.EncTypes = $e; (Get-GmsaKerberosAccountRows -Server 'R1' -Gmsa 'EX\sa1$' -Services $svc -Ad $ad -Ready $null -HostRec $null -DnsDomain 'ex.local' -Owners @{} -Target $t -HostPolicy $pol) | Where-Object Check -eq 'encryption' }
    (& $enc 28 'AES256').Result | Should -Be 'FAIL'; (& $enc 28 'AES256').Detail | Should -Match 'allows RC4, AES128, AES256; target AES256'
    (& $enc 16 'AES256').Result | Should -Be 'OK'
    (& $enc 24 'AES256').Action | Should -Be 'enc'
    (& $enc 24 'AES128,AES256').Result | Should -Be 'OK'
    (& $enc 28 'AES256' 0x7ffffffc).Action | Should -Be 'enc'      # host allows AES256 (and RC4: its own finding)
    (& $enc 28 'AES256' 0x8).Action | Should -Be 'none'             # host cannot use AES256: not offered
    Get-GmsaHostGmsas -Services @([pscustomobject]@{ StartName = 'EX\R1$' }, [pscustomobject]@{ StartName = 'EX\sa1$' }, [pscustomobject]@{ StartName = 'NT AUTHORITY\NetworkService' }) -Server 'r1.ex.local' | Should -Be @('EX\sa1$')
  }
  It 'without a plan: finds and fixes each Kerberos problem on converted hosts, asking first' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    $g = @{}; foreach ($d in @($rh.Plan.Decisions | Where-Object { $_.Action -eq 'Convert' })) { $g[(Get-GmsaShortName $d.Host)] = (([string]$d.Gmsa) -split '\\')[-1].TrimEnd('$') }
    $s = $rh.State
    $s.KrbSkew['REC12'] = 400; $s.KrbChannel['REC13'] = $false
    $s.KrbNotAllowed = @('REC14'); $s.KrbLateGroup[$g['REC11']] = 'Archive Writers'; $s.KrbEnc[$g['FO12']] = 4
    $script:AnsMap = @{ 'Resync REC12' = 'y'; 'secure channel' = 'REPAIR'; 'Add REC14' = 'YES'; 'encryption types' = 'AES'; 'Restart Recording Server, Data Collector Server on REC11' = 'RESTART'; 'Move the VideoOS SPNs' = 'YES'; 'Register the VideoOS SPNs' = 'YES' }
    $res = Invoke-GmsaKerberos -Provider $rh.Provider -Inventory $rh.Inventory -WorkDir $rh.Work -Interactive 6>$null
    $h = @($s.History)
    $h | Should -Contain 'resync REC12'; $h | Should -Contain 'repairchannel REC13'
    @($h | Where-Object { $_ -like 'addgroup REC14 MilestoneHosts-REC14' }).Count | Should -Be 1
    $h | Should -Contain 'renew REC14'
    $h | Should -Contain "enctypes $($g['FO12']) AES256"
    $h | Should -Contain 'restart REC11 Milestone XProtect Recording Server,Milestone XProtect Data Collector Server'
    $csv = @(Import-Csv (Join-Path (Get-GmsaLogDir $rh.Work) 'gmsactl-kerberos.csv'))
    @($csv | Where-Object { $_.Result -eq 'FIXED' }).Count | Should -Be 6   # + the Management Server host's SPNs on its computer account
    ($csv | Where-Object { $_.Server -eq 'REC15' -and $_.Check -eq 'clock' }).Result | Should -Be 'OK'   # built-in recorder: host checks only
    @($csv | Where-Object { $_.Server -eq 'REC15' -and $_.Account }) | Should -BeNullOrEmpty
    $res.Open | Should -Be 0
  }
  It '-CheckOnly reports without asking or changing' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet); $rh.State.KrbSkew['REC12'] = 400; $script:AnsMap = @{}
    $n = $rh.State.History.Count
    $res = Invoke-GmsaKerberos -Provider $rh.Provider -Inventory $rh.Inventory -WorkDir $rh.Work -Interactive -NoFix 6>$null
    $rh.State.History.Count | Should -Be $n; $script:Asked.Count | Should -Be 0; $res.Open | Should -BeGreaterThan 0
  }
}

Describe 'A group join on a host already running as its gMSA' {
  It 'warns that its services get the group only when restarted' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    $plan = New-GmsaPlan -Inventory $rh.Inventory -FileAccess group
    $plan.PlanId = 'later-plan'
    $out = Invoke-GmsaApply -Provider $rh.Provider -Plan $plan -Inventory $rh.Inventory -WorkDir $rh.Work -Yes -SettleSec 0 6>&1 | Out-String
    $out | Should -Match 'REC14 already runs as .*get the new group only when restarted \(menu 16, kerberos'
  }
}

Describe 'Kerberos encryption: AES256 target, host and DC policy, ciphers still in use' {
  It 'judges the policy value against the target' {
    (Get-GmsaKrbPolicyRow -Server 'H' -Value 0x7ffffff8 -Target 'AES256').Result | Should -Be 'WARN'
    (Get-GmsaKrbPolicyRow -Server 'H' -Value 0x7ffffff8 -Target 'AES256').Detail | Should -Match '0x7ffffff0'
    (Get-GmsaKrbPolicyRow -Server 'H' -Value 0x7ffffff8 -Target 'AES128,AES256').Result | Should -Be 'OK'
    (Get-GmsaKrbPolicyRow -Server 'H' -Value 0x7ffffff0 -Target 'AES256').Result | Should -Be 'OK'
    (Get-GmsaKrbPolicyRow -Server 'H' -Value 0x1c -Target 'AES256').Result | Should -Be 'FAIL'
    (Get-GmsaKrbPolicyRow -Server 'H' -Value $null -Target 'AES256').Detail | Should -Match 'allows RC4'
    (Get-GmsaKrbPolicyRow -Server 'H' -Value 0x8 -Target 'AES256').Detail | Should -Match 'no AES256'
  }
  It 'keeps the target per Management Server, asks once, and creates new gMSAs with it' {
    $w = New-TestWork
    Resolve-GmsaKrbTarget -WorkDir $w -ManagementServer 'MS1' -Given 'AES128,AES256' | Should -Be 'AES128,AES256'
    Resolve-GmsaKrbTarget -WorkDir $w -ManagementServer 'MS1' -Given '' | Should -Be 'AES128,AES256'
    Resolve-GmsaKrbTarget -WorkDir (New-TestWork) -ManagementServer 'MS1' -Given '' | Should -Be 'AES256'
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    @($rh.State.KrbEnc.Values | Sort-Object -Unique) | Should -Be @(16)
  }
  It 'reports tickets weaker than AES256 and says the policy can be narrowed only when none were issued' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    $rh.State.KrbTickets = @([pscustomobject]@{ Dc = 'dc01'; EventId = 4769; EncType = '0x11'; Account = 'jdoe'; Service = 'HTTP/app01'; Client = '10.0.0.5'; Count = 12; FirstUtc = ''; LastUtc = '' },
                             [pscustomobject]@{ Dc = 'rodc01'; EventId = 4768; EncType = '0x17'; Account = 'svc-old'; Service = 'krbtgt'; Client = '10.0.0.9'; Count = 3; FirstUtc = ''; LastUtc = '' })
    $rh.State.KrbSpnAccts = @([pscustomobject]@{ Account = 'svc-sql'; Class = 'user'; EncTypes = $null; Spns = 2 }, [pscustomobject]@{ Account = 'sa1$'; Class = 'msDS-GroupManagedServiceAccount'; EncTypes = 16; Spns = 2 })
    $r = Invoke-GmsaKrbCipherReport -Provider $rh.Provider -WorkDir $rh.Work -Days 7 -Target 'AES256' 6>$null
    $r.Ready | Should -BeFalse
    ($r.Rows | Where-Object { $_.Server -eq 'DC01' -and $_.Check -eq 'ciphers in use' }).Detail | Should -Match '12 AES128'
    ($r.Rows | Where-Object { $_.Server -eq 'RODC01' -and $_.Check -eq 'ciphers in use' }).Detail | Should -Match '3 RC4'
    ($r.Rows | Where-Object Check -eq 'narrow policy').Result | Should -Be 'WARN'
    ($r.Rows | Where-Object Check -eq 'SPN accounts').Detail | Should -Match 'svc-sql \(not set\)'
    $csv = @(Import-Csv (Join-Path (Get-GmsaLogDir $rh.Work) 'gmsactl-kerberos-ciphers.csv'))
    @($csv | Where-Object Kind -eq 'ticket').Count | Should -Be 2
    @($csv | Where-Object Kind -eq 'account setting').Account | Should -Be @('svc-sql')
    # AES128 tickets are fine when the target is the STIG baseline; RC4 never is
    $r2 = Invoke-GmsaKrbCipherReport -Provider $rh.Provider -WorkDir $rh.Work -Days 7 -Target 'AES128,AES256' 6>$null
    ($r2.Rows | Where-Object { $_.Server -eq 'DC01' -and $_.Check -eq 'ciphers in use' }).Result | Should -Be 'OK'
    # nothing weaker, every DC read and audited: ready to narrow
    $rh.State.KrbTickets = @(); $rh.State.KrbSpnAccts = @()
    $r3 = Invoke-GmsaKrbCipherReport -Provider $rh.Provider -WorkDir $rh.Work -Days 7 -Target 'AES256' 6>$null
    $r3.Ready | Should -BeTrue
    ($r3.Rows | Where-Object Check -eq 'narrow policy').Detail | Should -Match '0x7ffffff0'
    # a DC not read: not proof
    $rh.State.KrbDcDown = @('rodc01')
    (Invoke-GmsaKrbCipherReport -Provider $rh.Provider -WorkDir $rh.Work -Days 7 -Target 'AES256' 6>$null).Ready | Should -BeFalse
  }
}

Describe 'Apply fire and forget' {
  BeforeEach { $env:GMSACTL_FORCE_INTERACTIVE = '1'; $env:NO_COLOR = '1' }
  AfterEach { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'is chosen with 2 and a typed GO; anything else, or an unattended run, steps through' {
    $script:q = [Collections.Queue]::new(@('2', 'GO', '2', '', '1'))
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) $script:q.Dequeue() }
    Read-GmsaApplyMode 6>$null -Interactive | Should -Be 'FireAndForget'
    Read-GmsaApplyMode 6>$null -Interactive | Should -Be 'StepThrough'
    Read-GmsaApplyMode 6>$null -Interactive | Should -Be 'StepThrough'
    Read-GmsaApplyMode -Given 'FireAndForget' | Should -Be 'FireAndForget'
    Read-GmsaApplyMode | Should -Be 'StepThrough'
  }
  It 'asks once how to roll back, then (p) each old account of the hosts still to convert' {
    $f = Get-Fleet; $w = New-TestWork; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $acc = @(Get-GmsaPendingOldAccounts -Plan (New-GmsaPlan -Inventory $inv) -WorkDir $w)
    @($acc.Account) | Should -Be @('EXAMPLE\svc-milestone')
    @($acc[0].Hosts) | Should -Contain 'FO11'
    $script:asked = [Collections.ArrayList]::new(); $script:mode = ''
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) [void]$script:asked.Add("$Prompt|$AsSecureString"); if ($AsSecureString) { New-Object Security.SecureString } else { $script:mode } }
    # one question first: Enter = NETWORK SERVICE for all, no password asked
    @(Read-GmsaOldCredentials -Accounts $acc -Interactive 6>$null).Count | Should -Be 0
    @($script:asked) | Should -Be @('  Roll back onto (n/p) [n]|False')
    # p: then each old account's password; Enter on it = no password for that account
    $script:asked.Clear(); $script:mode = 'p'
    @(Read-GmsaOldCredentials -Accounts $acc -Interactive 6>$null).Count | Should -Be 0
    @($script:asked) | Should -Be @('  Roll back onto (n/p) [n]|False', '  password for EXAMPLE\svc-milestone|True')   # only the detected account's password: no user name asked
    $given = New-Object PSCredential('EXAMPLE\svc-milestone', (ConvertTo-SecureString 'x' -AsPlainText -Force))
    @(Read-GmsaOldCredentials -Accounts $acc -Given $given -Interactive 6>$null).Count | Should -Be 1   # given: not asked
  }
  It 'rolls back a failed conversion without asking, keeps it FAILED in the status report, and ends with the outcome' {
    $env:GMSACTL_FORCE_INTERACTIVE = $null
    $r = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) $st.FailSecretOn = @('FO11') }
    $old = New-Object PSCredential('EXAMPLE\svc-milestone', (ConvertTo-SecureString 'x' -AsPlainText -Force))
    $out = Complete-GmsaFireAndForget -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Result $r.Result -OldCredential $old 6>&1
    $o = $out | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'RolledBack' } | Select-Object -Last 1
    $o.RolledBack | Should -Be 1; $o.RollbackFailed | Should -Be 0
    @($r.State.History) | Should -Contain 'rollback FO11'
    @($r.State.Hosts['FO11'].Services | Where-Object { $_.StartName -ne 'EXAMPLE\svc-milestone' -or $_.State -ne 'Running' }) | Should -BeNullOrEmpty
    $row = @(Import-Csv (Get-GmsaStatusPath $r.Work 'services')) | Where-Object { $_.Server -eq 'FO11' } | Select-Object -First 1
    $row.Result | Should -Be 'FAIL'
    $row.Detail | Should -Match 'ROLLED BACK to the old account\(s\) at .*convert it again later'
    ($out | Out-String) | Should -Match 'FO11: rolled back to its old account\(s\) and running; FAILED in the status report'
  }
  It 'without the old password the host is moved to NETWORK SERVICE instead of staying stopped, still FAILED' {
    $env:GMSACTL_FORCE_INTERACTIVE = $null
    $r = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) $st.FailSecretOn = @('FO11') }
    $out = Complete-GmsaFireAndForget -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Result $r.Result 6>&1
    $o = $out | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'RolledBack' } | Select-Object -Last 1
    $o.RolledBack | Should -Be 1; $o.RollbackFailed | Should -Be 0
    @($r.State.History) | Should -Not -Contain 'rollback FO11'
    @($r.State.History | Where-Object { $_ -like 'netsvcfallback FO11 *' }).Count | Should -Be 1
    $svc = @($r.State.Hosts['FO11'].Services)
    @($svc | Where-Object { $_.StartName -ne 'NT AUTHORITY\NetworkService' }) | Should -BeNullOrEmpty
    ($svc | Where-Object { $_.DisplayName -eq 'Milestone XProtect Failover Server' }).State | Should -Be 'Running'
    $row = @(Import-Csv (Get-GmsaStatusPath $r.Work 'services')) | Where-Object { $_.Server -eq 'FO11' } | Select-Object -First 1
    $row.Result | Should -Be 'FAIL'
    $row.Detail | Should -Match 'ROLLED BACK to NETWORK SERVICE at .*password of EXAMPLE\\svc-milestone was not given.*convert it again later'
    ($out | Out-String) | Should -Match 'FO11: running on NETWORK SERVICE'
    # the next plan converts it again (NETWORK SERVICE was the stopgap, not a choice)
    $inv2 = Invoke-GmsaDiscover -Provider $r.Provider -ManagementServer $r.Inventory.ManagementServer -WorkDir $r.Work -Domain 'EXAMPLE' -DnsDomain 'example.local' 6>$null
    $p2 = Invoke-GmsaPlanCmd -Inventory $inv2 -WorkDir $r.Work -GroupPrefix 'MilestoneHosts' 6>$null
    (@($p2.Decisions | Where-Object { $_.Host -eq 'FO11' })[0]).Action | Should -Be 'Convert'
  }
  It 'a primary moved to NETWORK SERVICE gets its local storage granted and records again' {
    $env:GMSACTL_FORCE_INTERACTIVE = $null
    $r = Invoke-Rehearsal (Get-Fleet) -PlanArgs @{ AllowRecordingGap = $true } -Setup { param($st) $st.FailSecretOn = @('REC16') }
    foreach ($sv in @($r.State.Hosts['REC16'].Services)) { $sv.State = 'Stopped' }     # the failed conversion left it stopped on its gMSA
    [void](Complete-GmsaFireAndForget -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory -WorkDir $r.Work -Result $r.Result 6>$null)
    @($r.State.History | Where-Object { $_ -like 'netsvcfallback REC16 *storage=D:\MediaDatabase' }).Count | Should -Be 1
    (& $r.Provider.ServiceState 'REC16' 'Milestone XProtect Recording Server') | Should -Be 'Running'
  }
}

Describe 'Registration: a failover that cannot sign in or lacks rights' {
  BeforeAll {
    function New-FoFacts { param($state, $fatalText, $fatalTime = '2026-11-26T04:05:26Z')
      [pscustomobject]@{ NowUtc = '2026-11-26T17:20:00Z'
        Services = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Failover Server'; State = $state; StartMode = 'Auto'; StartName = 'EX\sa9$'; StartedUtc = $(if ($state -eq 'Running') { '2026-11-26T04:04:15Z' } else { '' }) },
                     [pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; State = 'Stopped'; StartMode = 'Manual'; StartName = 'EX\sa9$'; StartedUtc = '' })
        Secrets = [pscustomobject]@{ Recording = [pscustomobject]@{ Exists = $true; WrittenUtc = '2026-11-26T04:04:00Z' }; Failover = [pscustomobject]@{ Exists = $true; WrittenUtc = '2026-11-26T04:04:00Z' }; DataCollector = [pscustomobject]@{ Exists = $false; WrittenUtc = '' } }
        Rec = [pscustomobject]@{ Started = $null; Broken = $null; SecretError = $null }
        Fo = [pscustomobject]@{ State = [pscustomobject]@{ Time = '2026-11-26T04:04:18Z'; Text = 'New state: Starting'; Match = 'Starting' }; Starting = [pscustomobject]@{ Time = '2026-11-26T04:04:18Z'; Text = ''; Match = '' }; Failover = $null; Token = $null
               Fatal = [pscustomobject]@{ Time = $fatalTime; Text = "INFO       - Status message: $fatalText"; Match = '' } }
        Dc = [pscustomobject]@{ Ok = $null; Retry = $null; Error = $null } } }
  }
  It 'a stopped Failover Server whose last words were a permissions error is BROKEN (register offered), not merely STOPPED' {
    $r = Get-GmsaRegistrationVerdict -Facts (New-FoFacts 'Stopped' 'The current account does not have sufficient permissions to complete the requested action') -Server 'FO9' | Where-Object Role -eq 'failover'
    $r.Result | Should -Be 'BROKEN'; $r.Action | Should -Be 'register'
    $r.Detail | Should -Match 'lacks a right on the Management Server'
  }
  It 'a running Failover Server that cannot get a token is BROKEN' {
    $r = Get-GmsaRegistrationVerdict -Facts (New-FoFacts 'Running' 'Failed to obtain a new token from Identity Provider.') -Server 'FO9' | Where-Object Role -eq 'failover'
    $r.Result | Should -Be 'BROKEN'; $r.Detail | Should -Match 'cannot sign in to the identity provider'
  }
}

Describe 'Storage on a file server that could not be read (offline for a long time)' {
  BeforeAll {
    function New-StorageRun { $f = Get-Fleet; $f.FileServers = @(); $w = New-TestWork; $env:NO_COLOR = '1'
      $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
      $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
      [pscustomobject]@{ State = $st; Provider = $p; Inventory = $inv; Work = $w } }
  }
  BeforeEach { $env:GMSACTL_FORCE_INTERACTIVE = '1' }
  AfterEach { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'lists where Milestone uses it, and the recorders stay blocked until a choice is made' {
    $r = New-StorageRun
    $refs = @(Get-GmsaUnreadStorage $r.Inventory)
    @($refs.Server | Sort-Object -Unique) | Should -Be @('FS10')
    @($refs | Where-Object Recorder -eq 'REC11').Kind | Should -Be 'archive'
    $plan = New-GmsaPlan -Inventory $r.Inventory
    ($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq 'REC11' }).Action | Should -Be 'Blocked'
  }
  It 'accepting the risk converts its recorders anyway and the status report lists the paths as ACCEPTED RISK' {
    $r = New-StorageRun
    $acc = @(Add-GmsaAcceptedFileServer @() @('fs10.example.local') -By 'EX\op')
    $plan = New-GmsaPlan -Inventory $r.Inventory -AcceptedFileServers $acc
    ($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq 'REC11' }).Action | Should -Be 'Convert'
    @($plan.AcceptedRisks | Where-Object Recorder -eq 'REC11').Count | Should -BeGreaterThan 0
    @($plan.Warnings | Where-Object { $_ -match 'REC11: storage on .*risk accepted' }).Count | Should -Be 1
    $rows = @(Get-GmsaFsStatusRows -Plan $plan -State @{})
    ($rows | Where-Object { $_.Recorder -eq 'REC11' -and $_.Result -eq 'ACCEPTED RISK' }).Detail | Should -Match 'neither prepared nor checked .*EX\\op'
  }
  It 'removes an archive with a typed REMOVE, saves an accepted risk with a typed ACCEPT, and leaves it on Enter' {
    $r = New-StorageRun
    $script:ans = @{ 'r, a or Enter' = 'r'; "Remove archive 'Archive' \(\\\\FS10\\Archive\\REC11\)" = 'REMOVE' }
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) foreach ($k in $script:ans.Keys) { if ([string]$Prompt -match $k) { return $script:ans[$k] } }; '' }
    $o = Invoke-GmsaStorageReview -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null
    @($r.State.History) | Should -Contain 'removearchive Rec 1 Archive'
    @($r.State.History | Where-Object { $_ -like 'removearchive Rec 2*' }) | Should -BeNullOrEmpty    # no REMOVE typed for it
    $o.Removed | Should -Be 1
    (Get-Content -Raw (Get-GmsaJournalPath $r.Work $r.Inventory.ManagementServer)) | Should -Match 'remove archive storage'
    $script:ans = @{ 'r, a or Enter' = 'a'; 'Accept the risk' = 'ACCEPT' }
    $o = Invoke-GmsaStorageReview -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null
    $o.Accepted | Should -Be 1
    @((Read-GmsaSettings $r.Work $r.Inventory.ManagementServer).AcceptedFileServers).Server | Should -Be @('FS10')
    $script:ans = @{}
    $o = Invoke-GmsaStorageReview -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null
    $o.Open | Should -Be 1
  }
}

Describe 'File server not read, risk accepted: the AD group the gMSAs join there' {
  BeforeAll {
    # REC14's archive moves to a file server discover cannot read; FS10 is read and grants REC14's
    # old account access through EXAMPLE\Milestone Recorders
    function New-HalfReadRun { $f = Get-Fleet
      $r4 = @($f.Recorders | Where-Object Host -eq 'REC14')[0]
      $r1 = @($f.Recorders | Where-Object Host -eq 'REC11')[0]
      $r1.Storage = @(@($r1.Storage) | ForEach-Object { if ($_.Path -like '\\*') { $_.Path = '\\FS19\Archive\REC11' }; $_ })
      $w = New-TestWork; $env:NO_COLOR = '1'
      $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
      $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
      [pscustomobject]@{ State = $st; Provider = $p; Inventory = $inv; Work = $w } }
  }
  BeforeEach { $env:GMSACTL_FORCE_INTERACTIVE = '1' }
  AfterEach { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'offers the group found on the file servers that were read' {
    $r = New-HalfReadRun
    @(Get-GmsaUnreadStorage $r.Inventory).Server | Should -Contain 'FS19'
    $c = @(Get-GmsaReadServerGroups $r.Inventory)
    $c[0].Name | Should -Be 'EXAMPLE\Milestone Recorders'
    @($c[0].Servers) | Should -Contain 'FS10'
  }
  It 'Enter takes the group from the read servers (after YES); the plan joins the gMSA to it without the old account''s membership as a condition; verify checks it' {
    $r = New-HalfReadRun
    $script:ans = @{ 'group\(s\)' = ''; 'Use this group' = 'YES' }
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) foreach ($k in $script:ans.Keys) { if ([string]$Prompt -match $k) { return $script:ans[$k] } }; '' }
    $sel = Select-GmsaFileServerGroups -Provider $r.Provider -Server 'FS19' -Candidates @(Get-GmsaReadServerGroups $r.Inventory) -Recorders @('REC11') 6>$null
    $sel.Choice | Should -Be 'groups'; @($sel.Groups) | Should -Be @('EXAMPLE\Milestone Recorders')
    $acc = @(Set-GmsaAcceptedFileServerGroups @(Add-GmsaAcceptedFileServer @() @('FS19') -By 'EX\op') 'fs19.example.local' 'groups' @($sel.Groups))
    $plan = New-GmsaPlan -Inventory $r.Inventory -AcceptedFileServers $acc -FileAccess group
    ($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq 'REC11' }).Action | Should -Be 'Convert'
    $j = @($plan.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' -and $_.Target -eq 'REC11' })
    $j.Count | Should -Be 1
    @(Get-GmsaChosenGroups $j[0].Detail) | Should -Be @('EXAMPLE\Milestone Recorders')
    @($plan.Warnings | Where-Object { $_ -match 'REC11: storage on .*the gMSA joins EXAMPLE\\Milestone Recorders, chosen' }).Count | Should -Be 1
    ($r2 = @(Get-GmsaFsStatusRows -Plan $plan -State @{} | Where-Object { $_.Recorder -eq 'REC11' -and $_.Result -eq 'ACCEPTED RISK' })[0]).Detail | Should -Match 'joins EXAMPLE\\Milestone Recorders'
    $a = Invoke-GmsaApply -Provider $r.Provider -Plan $plan -Inventory $r.Inventory -WorkDir $r.Work -Yes -SettleSec 0 6>$null
    $a.failed | Should -Be 0
    $g1 = [string]$j[0].Detail.Gmsa
    @($r.State.History | Where-Object { $_ -eq "join $g1 EXAMPLE\Milestone Recorders" }).Count | Should -Be 1
    (Invoke-GmsaVerify -Provider $r.Provider -Plan $plan -Inventory $r.Inventory 6>&1 | Out-String) | Should -Match ([regex]::Escape("$g1 in EXAMPLE\Milestone Recorders"))
  }
  It 'with no file server read: searches AD, picks from the matches; skipping needs a typed SKIP' {
    $r = New-HalfReadRun
    $script:ans = @{ 'group\(s\)' = 's'; 'part of the group name' = 'Archive'; 'numbers from this list' = '1'; 'Use this group' = 'YES' }
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) foreach ($k in $script:ans.Keys) { if ([string]$Prompt -match $k) { return $script:ans[$k] } }; '' }
    $sel = Select-GmsaFileServerGroups -Provider $r.Provider -Server 'FS19' -Candidates @() 6>$null
    $sel.Choice | Should -Be 'groups'; @($sel.Groups) | Should -Be @('CORP\Recorder-Archive')
    $script:ans = @{ 'group\(s\)' = 'k'; 'Skip group membership' = 'SKIP' }
    (Select-GmsaFileServerGroups -Provider $r.Provider -Server 'FS19' -Candidates @() 6>$null).Choice | Should -Be 'skip'
    $script:ans = @{ 'group\(s\)' = 'k'; 'Skip group membership' = '' }   # Enter declines the skip; nothing decided
    (Select-GmsaFileServerGroups -Provider $r.Provider -Server 'FS19' -Candidates @() 6>$null).Choice | Should -Be ''
  }
  It 'storage (menu 17): ACCEPT then the group choice is kept in the settings; plan unattended uses it' {
    $r = New-HalfReadRun
    $script:ans = @{ 'r, a or Enter' = 'a'; 'Accept the risk' = 'ACCEPT'; 'group\(s\)' = '1'; 'Use this group' = 'YES' }
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) foreach ($k in $script:ans.Keys) { if ([string]$Prompt -match $k) { return $script:ans[$k] } }; '' }
    $o = Invoke-GmsaStorageReview -Provider $r.Provider -Inventory $r.Inventory -WorkDir $r.Work -Interactive 6>$null
    $o.Accepted | Should -Be 1
    $e = @((Read-GmsaSettings $r.Work $r.Inventory.ManagementServer).AcceptedFileServers)[0]
    $e.GroupChoice | Should -Be 'groups'; @($e.Groups) | Should -Be @('EXAMPLE\Milestone Recorders')
    Remove-Item Function:\global:Read-Host; $env:GMSACTL_FORCE_INTERACTIVE = $null
    $plan = Invoke-GmsaPlanCmd -Inventory $r.Inventory -WorkDir $r.Work 6>$null
    @($plan.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' -and $_.Target -eq 'REC11' }).Count | Should -Be 1
  }
  It 'plan -AcceptFileServer with -AcceptFileServerGroup sets the group unattended' {
    $r = New-HalfReadRun
    $plan = Invoke-GmsaPlanCmd -Inventory $r.Inventory -WorkDir $r.Work -AcceptFileServer 'FS19' -AcceptFileServerGroup 'EXAMPLE\Milestone Recorders' 6>$null
    $j = @($plan.Steps | Where-Object { $_.Kind -eq 'ad-groupjoin' -and $_.Target -eq 'REC11' })
    @(Get-GmsaChosenGroups $j[0].Detail) | Should -Be @('EXAMPLE\Milestone Recorders')
  }
}

Describe 'Kerberos: SPNs of services that stay on their own account (the Management Server host)' {
  It 'puts them on the domain account, or on the computer account for NETWORK SERVICE; none for a local account' {
    (Get-GmsaSpnOwnerFor 'EX\svc-mgt-01' 'mgt01.ex.local').Owner | Should -Be 'svc-mgt-01'
    (Get-GmsaSpnOwnerFor 'NT AUTHORITY\NetworkService' 'mgt01.ex.local').Owner | Should -Be 'MGT01$'
    (Get-GmsaSpnOwnerFor 'LocalSystem' 'mgt01').Kind | Should -Be 'computer'
    (Get-GmsaSpnOwnerFor '.\milestone' 'mgt01').Owner | Should -Be ''
    $svc = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Management Server'; StartName = 'EX\svc-mgt-01' },
             [pscustomobject]@{ DisplayName = 'Milestone XProtect Event Server'; StartName = 'EX\svc-mgt-01' },
             [pscustomobject]@{ DisplayName = 'Milestone XProtect Data Collector Server'; StartName = 'NT AUTHORITY\NetworkService' },
             [pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartName = 'EX\sarec1$' })
    $for = @{}
    $own = @{ 'videoos/mgt01:8080' = @('svc-mgt-01'); 'videoos/mgt01.ex.local:8080' = @('svc-mgt-01'); 'videoos/mgt01:22331' = @('svc-old') }
    $rows = @(Get-GmsaKerberosCurrentSpnRows -Server 'MGT01' -Services $svc -HostRec $null -DnsDomain 'ex.local' -Owners $own -SpnFor $for)
    ($rows | Where-Object Account -eq 'svc-mgt-01').Action | Should -Be 'spnon:svc-mgt-01'
    ($rows | Where-Object Account -eq 'svc-mgt-01').Detail | Should -Match 'VideoOS/mgt01:22331 on svc-old; VideoOS/mgt01.ex.local:22331 missing'
    ($rows | Where-Object Account -eq 'MGT01$').Detail | Should -Match 'computer account'
    @($for['svc-mgt-01']).Count | Should -Be 4
    @($rows | Where-Object { $_.Detail -match 'sarec1' }) | Should -BeNullOrEmpty      # the gMSA's SPNs are the other check's
  }
  It 'registers them when asked (mock fleet: the Management Server host runs as NETWORK SERVICE)' {
    $env:GMSACTL_FORCE_INTERACTIVE = '1'
    try {
      $script:AnsMap = @{ 'Register the VideoOS SPNs of MS10 on MS10\$' = 'YES' }
      function global:Read-Host { param($Prompt, [switch]$AsSecureString) foreach ($k in $script:AnsMap.Keys) { if ([string]$Prompt -match $k) { return $script:AnsMap[$k] } }; '' }
      $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
      [void](Invoke-GmsaKerberos -Provider $rh.Provider -Inventory $rh.Inventory -WorkDir $rh.Work -Hosts 'MS10' -Interactive -CipherDays 0 6>$null)
      @($rh.State.History | Where-Object { $_ -like 'spnon MS10$ *' }).Count | Should -Be 1
      $row = @(Import-Csv (Join-Path (Get-GmsaLogDir $rh.Work) 'gmsactl-kerberos.csv')) | Where-Object { $_.Server -eq 'MS10' -and $_.Check -eq 'SPNs (current account)' }
      $row.Result | Should -Be 'FIXED'
    } finally { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  }
}

Describe 'Kerberos: encryption types of a current account that holds SPNs' {
  BeforeEach { $env:GMSACTL_FORCE_INTERACTIVE = '1'
    $script:AnsMap = @{ 'Register the VideoOS SPNs' = 'YES'; "Set svc-mgt's Kerberos encryption types" = 'AES' }
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) foreach ($k in $script:AnsMap.Keys) { if ([string]$Prompt -match $k) { return $script:AnsMap[$k] } }; '' } }
  AfterEach { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'sets AES256 when a ticket then works, and puts the old value back when it does not (password without an AES key)' {
    foreach ($noKey in $false, $true) {
      $f = Get-Fleet
      foreach ($sv in @(($f.Hosts | Where-Object Host -eq 'MS10').Services)) { if ($sv.DisplayName -like '*Management Server' -or $sv.DisplayName -like '*Event Server') { $sv.StartName = 'EXAMPLE\svc-mgt' } }
      $rh = Invoke-Rehearsal -Fleet $f -Setup { param($st) if ($noKey) { $st.NoAesKey = @('svc-mgt') } }.GetNewClosure()
      [void](Invoke-GmsaKerberos -Provider $rh.Provider -Inventory $rh.Inventory -WorkDir $rh.Work -Hosts 'MS10' -Interactive -CipherDays 0 6>$null)
      $row = @(Import-Csv (Join-Path (Get-GmsaLogDir $rh.Work) 'gmsactl-kerberos.csv')) | Where-Object { $_.Check -eq 'encryption (current account)' }
      if ($noKey) { $row.Result | Should -Be 'FAIL'; $row.Detail | Should -Match 'put back to not set.*change it'; $rh.State.AcctEnc.ContainsKey('svc-mgt') | Should -BeFalse }
      else { $row.Result | Should -Be 'FIXED'; $row.Detail | Should -Match 'ticket for .* AES-256'; $rh.State.AcctEnc['svc-mgt'] | Should -Be 16 }
    }
  }
}

Describe 'Log on as a service (a gMSA without it fails to restart with event 7041)' {
  It 'judges the right: direct, through ALL SERVICES or a group, missing (with the GPO named), denied' {
    $a = [pscustomobject]@{ Account = 'EX\sa9$'; Sid = 'S-1-5-21-1-900'; Services = @('Milestone XProtect Failover Server'); GroupSids = @('S-1-5-21-1-513') }
    $f = { param($allow, $deny = @(), $gpo = '') [pscustomobject]@{ Allow = $allow; Deny = $deny; AllowGpo = $gpo; DenyGpo = ''; Accounts = @($a); Events = @() } }
    (Get-GmsaLogonRightRows -Facts (& $f @('S-1-5-21-1-900')) -Server 'H').Result | Should -Be 'OK'
    (Get-GmsaLogonRightRows -Facts (& $f @('S-1-5-80-0')) -Server 'H').Detail | Should -Match 'ALL SERVICES'
    (Get-GmsaLogonRightRows -Facts (& $f @('S-1-5-21-1-513')) -Server 'H').Result | Should -Be 'OK'
    $r = Get-GmsaLogonRightRows -Facts (& $f @('S-1-5-21-1-111') @() 'ORG - Services') -Server 'H'
    $r.Result | Should -Be 'BROKEN'; $r.Action | Should -Be 'grant'; $r.Detail | Should -Match "Group Policy 'ORG - Services' sets that right without EX\\sa9\$"
    (Get-GmsaLogonRightRows -Facts (& $f @('S-1-5-21-1-900') @('S-1-5-21-1-900')) -Server 'H').Result | Should -Be 'BROKEN'
  }
  It 'register grants it when asked (TEMPORARY while a GPO defines it), then starts the stopped service' {
    $env:GMSACTL_FORCE_INTERACTIVE = '1'
    try {
      $script:AnsMap = @{ "Grant 'Log on as a service'" = 'GRANT'; 'Start Data Collector Server on REC11' = 'y' }
      function global:Read-Host { param($Prompt, [switch]$AsSecureString) foreach ($k in $script:AnsMap.Keys) { if ([string]$Prompt -match $k) { return $script:AnsMap[$k] } }; '' }
      $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
      $st = New-GmsaMockState $f; $st.NoLogonRight = @('REC11'); ($st.Hosts['REC11'].Services | Where-Object DisplayName -like '*Data Collector*').State = 'Stopped'
      $p = Get-GmsaMockProvider $st
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
      $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
      [void](Invoke-GmsaRegistration -Provider $p -Inventory $inv -WorkDir $w -Hosts 'REC11' -Interactive 6>$null)
      $h = @($st.History); $gi = [array]::IndexOf($h, 'grantlogon REC11'); $si = [array]::IndexOf($h, 'start REC11 Milestone XProtect Data Collector Server')
      $gi | Should -BeGreaterThan -1; $si | Should -BeGreaterThan $gi
      $csv = @(Import-Csv (Join-Path (Get-GmsaLogDir $w) 'gmsactl-registration.csv'))
      ($csv | Where-Object { $_.Service -like 'Log on as a service*' }).Result | Should -Be 'TEMPORARY'
      ($csv | Where-Object { $_.Service -like '*Data Collector*' }).State | Should -Be 'Running'
    } finally { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  }
}

Describe 'Log on as a service through the old account''s group: planned, applied (fire and forget too), verified' {
  BeforeAll {
    $script:GrpSid = 'S-1-5-21-9-555'
    function Set-LogonPolicy { param($st, [string[]]$Hosts)
      foreach ($h in $Hosts) { $st.LogonPolicy[$h] = [pscustomobject]@{ Gpo = 'ORG - Milestone services'; Sids = @($script:GrpSid) } }
      $st.AcctGroups['example\svc-milestone'] = @($script:GrpSid); $st.GroupNames[$script:GrpSid] = 'EXAMPLE\Milestone Service Logon' }
  }
  It 'plans the gMSA into the group, apply adds it, and verify finds the right held from the policy' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($st) $st.LogonPolicy['REC12'] = [pscustomobject]@{ Gpo = 'ORG - Milestone services'; Sids = @('S-1-5-21-9-555') }
      $st.AcctGroups['example\svc-milestone'] = @('S-1-5-21-9-555'); $st.GroupNames['S-1-5-21-9-555'] = 'EXAMPLE\Milestone Service Logon' }
    $step = @($rh.Plan.Steps | Where-Object { $_.Id -eq 'logon:REC12' })
    $step.Count | Should -Be 1; $step[0].Phase | Should -Be 1; @($step[0].After) | Should -Contain 'ad:REC12'
    @($step[0].Detail.Groups) | Should -Be @('EXAMPLE\Milestone Service Logon')
    @($rh.State.History | Where-Object { $_ -like 'logonjoin *' }).Count | Should -Be 1
    $out = Invoke-GmsaVerify -Provider $rh.Provider -Plan $rh.Plan -Inventory $rh.Inventory 6>&1 | Out-String
    $out | Should -Match "REC12.*Log on as a service: holds 'Log on as a service' \(Group Policy 'ORG - Milestone services' lists it\)"
    @($rh.Plan.Steps | Where-Object { $_.Id -eq 'logon:REC13' }) | Should -BeNullOrEmpty    # no policy there: the worker's local grant stays
  }
  It 'a host already converted whose gMSA lost the right: the next fire-and-forget plan joins it, grants it, and starts its services' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    Set-LogonPolicy $rh.State @('REC13'); $rh.State.NoLogonRight = @('REC13')
    (Get-GmsaMockSvc $rh.State 'REC13' 'Milestone XProtect Recording Server').State = 'Stopped'
    $inv = Invoke-GmsaDiscover -Provider $rh.Provider -ManagementServer $rh.Inventory.ManagementServer -WorkDir $rh.Work -Domain 'EXAMPLE' -DnsDomain 'example.local' 6>$null
    $prior = @{}; foreach ($x in @($rh.Plan.Decisions | Where-Object { @($_.NetworkIdentities).Count })) { $prior[(Get-GmsaShortName $x.Host)] = @($x.NetworkIdentities) }
    $plan = New-GmsaPlan -Inventory $inv -PriorOld $prior
    $step = @($plan.Steps | Where-Object { $_.Id -eq 'logon:REC13' }); $step.Count | Should -Be 1; $step[0].Detail.Converted | Should -BeTrue
    $res = Invoke-GmsaApply -Provider $rh.Provider -Plan $plan -Inventory $inv -WorkDir $rh.Work -Yes -SettleSec 0 6>$null
    $o = Complete-GmsaFireAndForget -Provider $rh.Provider -Plan $plan -Inventory $inv -WorkDir $rh.Work -Result $res 6>$null
    (Get-GmsaMockSvc $rh.State 'REC13' 'Milestone XProtect Recording Server').State | Should -Be 'Running'
    @($rh.State.History) | Should -Contain 'grantlogon REC13'
    $o.Broken | Should -Be 0
  }
  It 'is checked again on every run: a gMSA taken out of the group later is put back by the next apply' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($st) $st.LogonPolicy['REC12'] = [pscustomobject]@{ Gpo = 'ORG - Milestone services'; Sids = @('S-1-5-21-9-555') }
      $st.AcctGroups['example\svc-milestone'] = @('S-1-5-21-9-555'); $st.GroupNames['S-1-5-21-9-555'] = 'EXAMPLE\Milestone Service Logon' }
    $g = @($rh.State.AcctGroups.Keys | Where-Object { $_ -like '*sarec12*' }) | Select-Object -First 1
    $rh.State.AcctGroups[$g] = @()
    [void](Invoke-GmsaApply -Provider $rh.Provider -Plan $rh.Plan -Inventory $rh.Inventory -WorkDir $rh.Work -Yes -SettleSec 0 6>$null)
    @($rh.State.History | Where-Object { $_ -like 'logonjoin *' }).Count | Should -Be 2
    @($rh.State.AcctGroups[$g]) | Should -Contain 'S-1-5-21-9-555'
  }
  It 'a service that still will not start with the right in place is reported, not counted as a failed step' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    $rh.State.LogonPolicy['REC13'] = [pscustomobject]@{ Gpo = 'ORG - Milestone services'; Sids = @('S-1-5-21-9-555') }
    $rh.State.AcctGroups['example\svc-milestone'] = @('S-1-5-21-9-555'); $rh.State.GroupNames['S-1-5-21-9-555'] = 'EXAMPLE\Milestone Service Logon'
    $rh.State.StartFails = @('REC13'); (Get-GmsaMockSvc $rh.State 'REC13' 'Milestone XProtect Recording Server').State = 'Stopped'
    $inv = Invoke-GmsaDiscover -Provider $rh.Provider -ManagementServer $rh.Inventory.ManagementServer -WorkDir $rh.Work -Domain 'EXAMPLE' -DnsDomain 'example.local' 6>$null
    $prior = @{}; foreach ($x in @($rh.Plan.Decisions | Where-Object { @($_.NetworkIdentities).Count })) { $prior[(Get-GmsaShortName $x.Host)] = @($x.NetworkIdentities) }
    $plan = New-GmsaPlan -Inventory $inv -PriorOld $prior
    $out = Invoke-GmsaApply -Provider $rh.Provider -Plan $plan -Inventory $inv -WorkDir $rh.Work -Yes -SettleSec 0 6>&1 | Out-String
    $out | Should -Match 'logon:REC13: .*not a logon problem'
    $out | Should -Not -Match 'logon:REC13 failed'
  }
  It 'a policy naming the old account directly cannot be fixed by a group: the plan warns' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($st) $st.LogonPolicy['REC14'] = [pscustomobject]@{ Gpo = 'ORG - Direct'; Sids = @((Get-GmsaMockSid 'EXAMPLE\svc-milestone')) } }
    @($rh.Plan.Warnings | Where-Object { $_ -match "REC14: Group Policy 'ORG - Direct' grants 'Log on as a service' to .* by name" }).Count | Should -Be 1
  }
}

Describe 'Services before gmsactl, read from the journal' {
  It 'returns the state recorded at the first attempt, not the later inventory' {
    $w = New-TestWork; $jp = Get-GmsaJournalPath $w 'MS1'
    [void](Start-GmsaJournal -Path $jp -Op 'test' -Argv @('test'))
    Write-GmsaIntent 'wave:1/REC9' 'REC9' 'run conversion worker' @{ before = 'Milestone XProtect Data Collector Server=Running;Milestone XProtect Recording Server=Running' }
    $inv = [pscustomobject]@{ Discovered = (Get-Date).AddHours(1).ToString('yyyy-MM-ddTHH:mm:sszzz'); Hosts = @([pscustomobject]@{ Host = 'REC9'; Services = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Data Collector Server'; State = 'Stopped' }) }) }
    $b = Get-GmsaServicesBefore 'rec9.example.local' $inv   # returns ,@(...): not wrapped again
    ($b | Where-Object DisplayName -eq 'Milestone XProtect Data Collector Server').State | Should -Be 'Running'
  }
}

Describe 'A failover group with no working member' {
  It 'converts the primaries the operator chose to convert anyway, as recorders without a failover' {
    $f = Get-Fleet
    foreach ($h in @($f.Hosts | Where-Object { $_.Host -in 'FO12', 'FO13' })) { $h.Services = @($h.Services | Where-Object { $_.DisplayName -ne 'Milestone XProtect Failover Server' }) }
    $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv -GapHosts @('REC12', 'REC13') 6>$null
    foreach ($c in 'REC12', 'REC13') {
      ($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq $c }).Action | Should -Be 'Convert'
      $wv = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | ForEach-Object { $_.Host }) -contains $c })
      $wv.Count | Should -Be 1; $wv[0].Detail.Cover | Should -Be 'none'
    }
    ($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq 'REC14' }).Action | Should -Be 'Blocked'   # not chosen: blocked, as before
  }
}

Describe 'Failover groups whose members were not read; recorders without a failover together' {
  BeforeAll {
    function New-EmptyPoolRun { $f = Get-Fleet
      foreach ($pl in @($f.Pools)) { $pl.Members = @() }
      $f.Failovers = @($f.Failovers | Where-Object { -not $_.Pool })
      $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
      $out = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>&1 | Out-String
      [pscustomobject]@{ State = $st; Provider = $p; Inventory = (Read-GmsaJson (Get-GmsaFile $w $f.ManagementServer '.inventory.json')); Work = $w; Out = $out } }
  }
  It 'discover says a failover group came back with no members; its primaries are blocked even when chosen to convert without a failover' {
    $r = New-EmptyPoolRun
    $r.Out | Should -Match "failover group '.+': the Management Server returned no failover recorders in it"
    $r.Out | Should -Match 'cannot see failover servers'
    $gap = @($r.Inventory.Recorders | Where-Object { $_.FailoverPool } | ForEach-Object { Get-GmsaShortName $_.Host })
    $plan = New-GmsaPlan -Inventory $r.Inventory -GapHosts $gap -AllowRecordingGap 6>$null
    foreach ($c in $gap) { $d = $plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq $c }
      if ($d.Action -eq 'Report') { continue }   # built-in account: not converted anyway
      $d.Action | Should -Be 'Blocked'; $d.Reason | Should -Match 'was read with no failover recorders in it' }
    @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and @($_.Detail.Primaries | ForEach-Object { $_.Host } | Where-Object { $gap -contains $_ }).Count }) | Should -BeNullOrEmpty
  }
  It 'one wave per recorder by default; -GapParallel puts every recorder without a failover in one wave, converted together' {
    # a pool whose members run a Recording Server, not a Failover Server (read, but no working member)
    $f = Get-Fleet
    foreach ($h in @($f.Hosts | Where-Object { $_.Host -in 'FO12', 'FO13' })) { $h.Services = @($h.Services | Where-Object { $_.DisplayName -ne 'Milestone XProtect Failover Server' }) }
    $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $r = [pscustomobject]@{ State = $st; Provider = $p; Inventory = $inv; Work = $w }
    $gap = @($r.Inventory.Recorders | Where-Object { $_.FailoverPool -or (-not $_.FailoverPartner) } | ForEach-Object { Get-GmsaShortName $_.Host })
    $serial = New-GmsaPlan -Inventory $r.Inventory -GapHosts $gap 6>$null
    $sw = @($serial.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'none' })
    $sw.Count | Should -BeGreaterThan 1
    @($sw | Where-Object { @($_.Detail.Primaries).Count -ne 1 }) | Should -BeNullOrEmpty
    $plan = New-GmsaPlan -Inventory $r.Inventory -GapHosts $gap -GapParallel 6>$null
    $tw = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'none' })
    $tw.Count | Should -Be 1
    @($tw[0].Detail.Primaries).Count | Should -Be $sw.Count
    $a = Invoke-GmsaApply -Provider $r.Provider -Plan $plan -Inventory $r.Inventory -WorkDir $r.Work -Yes -SettleSec 0 6>$null
    foreach ($pm in @($tw[0].Detail.Primaries)) { $sv = Get-GmsaMockSvc $r.State $pm.Host 'Milestone XProtect Recording Server'
      [string]$sv.StartName | Should -Be ([string]$pm.Gmsa + $(if ([string]$pm.Gmsa -notlike '*$') { '$' })); [string]$sv.State | Should -Be 'Running' }
    # every one stopped before the first was started again: converted together
    $h = @($r.State.History)
    $mine = @($tw[0].Detail.Primaries | ForEach-Object { $_.Host })
    $isMine = { param($line) @($mine | Where-Object { $line -like "* $_*" }).Count -gt 0 }
    $firstStart = -1; for ($i = 0; $i -lt $h.Count; $i++) { if ($h[$i] -like 'rec Start *' -and (& $isMine $h[$i])) { $firstStart = $i; break } }
    $stops = @(for ($i = 0; $i -lt $h.Count; $i++) { if ($h[$i] -like 'rec Stop *' -and (& $isMine $h[$i])) { $i } })
    $firstStart | Should -BeGreaterThan 0
    @($stops | Where-Object { $_ -lt $firstStart }).Count | Should -Be $sw.Count
  }
  It 'members entered for an empty group (-FailoverMember) are read like any host, kept, and cover the primaries' {
    $f = Get-Fleet; foreach ($pl in @($f.Pools)) { $pl.Members = @() }; $f.Failovers = @($f.Failovers | Where-Object { -not $_.Pool })
    $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $out = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain -FailoverMember 'POOL-A=FO12,FO13' 6>&1 | Out-String
    $out | Should -Match 'FO12 \(entered for failover group .POOL-A.\): Failover Server found'
    $out | Should -Not -Match 'returned no failover recorders in it'
    $inv = Read-GmsaJson (Get-GmsaFile $w $f.ManagementServer '.inventory.json')
    @(($inv.Pools | Where-Object Name -eq 'POOL-A').Members) | Should -Be @('FO12', 'FO13')
    @((Read-GmsaSettings $w $inv.ManagementServer).FailoverMembers) | Should -Be @('POOL-A=FO12,FO13')
    $plan = New-GmsaPlan -Inventory $inv 6>$null
    @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'pool' }).Count | Should -BeGreaterThan 0
    @($plan.Steps | Where-Object { $_.Kind -eq 'convert-failover' -and $_.Detail.Pool -eq 'POOL-A' }).Count | Should -Be 2
    # the next discover reuses them without the parameter
    $out2 = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>&1 | Out-String
    $out2 | Should -Match 'failover recorders as entered: FO12, FO13'
  }
  It 'a mistyped entered member is not counted as a standby' {
    $f = Get-Fleet; foreach ($pl in @($f.Pools)) { $pl.Members = @() }; $f.Failovers = @($f.Failovers | Where-Object { -not $_.Pool })
    $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $out = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain -FailoverMember 'POOL-A=FO19' 6>&1 | Out-String
    $out | Should -Match 'FO19 \(entered for failover group .POOL-A.\): not read'
    $inv = Read-GmsaJson (Get-GmsaFile $w $f.ManagementServer '.inventory.json')
    $plan = New-GmsaPlan -Inventory $inv -AllowRecordingGap 6>$null
    @($plan.Warnings | Where-Object { $_ -match 'FO19: entered as a failover recorder' }).Count | Should -Be 1
    @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'pool' }) | Should -BeNullOrEmpty
  }
  It 'the live topology reads a group''s members from its folder when the cmdlet returns none' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    function global:Get-VmsFailoverRecorder { param($FailoverGroup) if ($FailoverGroup) { throw 'mock: not supported' } }
    $g = [pscustomobject]@{ Name = 'SITE1'; Id = '11111111-1111-1111-1111-111111111111'
          FailoverRecorderFolder = [pscustomobject]@{ FailoverRecorders = @([pscustomobject]@{ Name = 'REC05F.ex.local'; HostName = 'REC05F.ex.local'; Id = 'a' }, [pscustomobject]@{ Name = 'REC06F.ex.local'; Id = 'b' }) } }
    try { $m = @(Get-GmsaFailoverGroupMembers $g)
          $m.Count | Should -Be 2
          @($m | ForEach-Object { Get-GmsaFailoverHostName $_ }) | Should -Be @('REC05F.ex.local', 'REC06F.ex.local') }
    finally { Remove-Item Function:\global:Get-VmsFailoverRecorder -ErrorAction SilentlyContinue }
  }
}

Describe 'On-host task on a host that accepts only the logged-on account' {
  BeforeAll { . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1'); $env:NO_COLOR = '1' }
  BeforeEach { $env:GMSACTL_FORCE_INTERACTIVE = '1'; $script:OldDom = $env:USERDOMAIN; $script:OldUser = $env:USERNAME; $env:USERDOMAIN = 'EX'; $env:USERNAME = 'op'; $script:LiveLoggedOnCred = $null; $script:LiveLoggedOnAsked = $false; $script:LiveHostCredFor = @{}; $script:Launched = @() }
  AfterEach { $env:GMSACTL_FORCE_INTERACTIVE = $null; $env:USERDOMAIN = $script:OldDom; $env:USERNAME = $script:OldUser; Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue }
  It 'asks once for the logged-on account''s password and uses it on every such host' {
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) $script:Asked++; ConvertTo-SecureString 'pw' -AsPlainText -Force }
    $script:Asked = 0
    function Test-GmsaDomainPassword { param($Credential) 'ok' }
    function Invoke-GmsaRemote { param($Computer, $Script, $ArgumentList) $script:Launched += "$Computer as $($ArgumentList[4])" }
    $script:LiveHostCredFor['REC1'] = [pscustomobject]@{ Cred = $null }; $script:LiveHostCredFor['REC2'] = [pscustomobject]@{ Cred = $null }
    Start-GmsaLiveHostTask 'REC1' 'x' 'w' 'l' 'd' 1 6>$null
    Start-GmsaLiveHostTask 'rec2.ex.local' 'x' 'w' 'l' 'd' 1 6>$null
    $script:Asked | Should -Be 1
    $script:Launched.Count | Should -Be 2
    $script:Launched[0] | Should -Be 'REC1 as EX\op'
  }
  It 'Enter skips: the host fails with the reason, and nothing is asked again' {
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) $script:Asked++; New-Object Security.SecureString }
    $script:Asked = 0
    $script:LiveHostCredFor['REC1'] = [pscustomobject]@{ Cred = $null }; $script:LiveHostCredFor['REC2'] = [pscustomobject]@{ Cred = $null }
    { Start-GmsaLiveHostTask 'REC1' 'x' 'w' 'l' 'd' 1 6>$null } | Should -Throw '*has no password for the on-host task*'
    { Start-GmsaLiveHostTask 'REC2' 'x' 'w' 'l' 'd' 1 6>$null } | Should -Throw '*has no password*'
    $script:Asked | Should -Be 1
  }
}

Describe 'The Management Server name later commands log in with' {
  It 'keeps the full name that connected, not the short name the Management Server reports' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer 'ms10.example.local' -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $inv.ManagementFqdn | Should -Be 'ms10.example.local'
    $inv.ManagementServer | Should -Be 'MS10'
  }
}

Describe 'Status report: state before gmsactl, the reason a service does not run, FAIL-NoWorse' {
  It 'a service stopped before gmsactl and still stopped is FAIL-NoWorse with the event-log cause; a newly stopped one is FAIL' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    # REC11's Data Collector ran before (journal); stop it now, with a .NET cause
    (Get-GmsaMockSvc $rh.State 'REC11' 'Milestone XProtect Data Collector Server').State = 'Stopped'
    $rh.State.FailCause['REC11|Milestone XProtect Data Collector Server'] = '.NET Runtime 1023 2026-11-26 21:03Z: Message: You must install or update .NET to run this application.'
    [void](Invoke-GmsaVerify -Provider $rh.Provider -Plan $rh.Plan -Inventory $rh.Inventory -WorkDir $rh.Work 6>$null)
    $row = @(Import-Csv (Get-GmsaStatusPath $rh.Work 'services')) | Where-Object { $_.Server -eq 'REC11' -and $_.Service -like '*Data Collector*' }
    $row.StateBefore | Should -Be 'Running'
    $row.Result | Should -Be 'FAIL'; $row.Detail | Should -Match 'You must install or update .NET'
    # now pretend it was stopped before gmsactl too
    $csv = @(Import-Csv (Get-GmsaStatusPath $rh.Work 'services')); foreach ($r in $csv) { if ($r.Server -eq 'REC11' -and $r.Service -like '*Data Collector*') { $r.StateBefore = 'Stopped' } }
    $csv | Export-Csv (Get-GmsaStatusPath $rh.Work 'services') -NoTypeInformation -Encoding UTF8
    [void](Invoke-GmsaVerify -Provider $rh.Provider -Plan $rh.Plan -Inventory $rh.Inventory -WorkDir $rh.Work 6>$null)
    $row = @(Import-Csv (Get-GmsaStatusPath $rh.Work 'services')) | Where-Object { $_.Server -eq 'REC11' -and $_.Service -like '*Data Collector*' }
    $row.Result | Should -Be 'FAIL-NoWorse'; $row.Detail | Should -Match 'not running before gmsactl either \(Stopped\): .NET Runtime 1023'
    # a primary's Recording Server is journaled stopped (failed over) but counts as running before
    (@(Import-Csv (Get-GmsaStatusPath $rh.Work 'services')) | Where-Object { $_.Server -eq 'REC12' -and $_.Service -like '*Recording Server' }).StateBefore | Should -Be 'Running'
  }
  It 'the Management Server host''s core services say why they stay, not "phase 6"' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet) -PlanArgs @{ NetSvc = @('MS10/Data Collector Server') }
    $rows = @(Import-Csv (Get-GmsaStatusPath $rh.Work 'services')) | Where-Object { $_.Server -eq 'MS10' -and $_.Result -eq 'NOT IN SCOPE' }
    @($rows).Count | Should -BeGreaterThan 0
    foreach ($r in $rows) { $r.Detail | Should -Not -Match '^phase 6' }
  }
}

Describe 'A file-server path that cannot be read does not stop discover' {
  It 'the live reader records "Access is denied" on the path and goes on' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    function New-CimSession { throw 'no CIM' }
    function Use-GmsaShare { param($ShareUnc) }
    function Test-Path { param([string]$LiteralPath, $ErrorAction) throw [System.UnauthorizedAccessException]::new('Access is denied') }
    $f = Get-GmsaLiveFileServerFacts 'fs01' @([pscustomobject]@{ Path = '\\fs01\D'; Share = 'D'; ShareUnc = '\\fs01\D' }, [pscustomobject]@{ Path = '\\fs01\E'; Share = 'E'; ShareUnc = '\\fs01\E' })
    Remove-Item Function:\Test-Path, Function:\New-CimSession, Function:\Use-GmsaShare -ErrorAction SilentlyContinue
    @($f.Paths).Count | Should -Be 2
    @($f.Paths)[0].Error | Should -Match 'Access is denied'
    @($f.Paths)[0].AclFrom | Should -BeNullOrEmpty
  }
  It 'discover writes the inventory when a file server cannot be read at all' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $st.FsFactsThrow = $true; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    Test-Path (Get-GmsaFile $w $f.ManagementServer '.inventory.json') | Should -BeTrue
    @($inv.FileServers | Where-Object { -not $_.Reachable }).Count | Should -Be 1
    ($inv.FileServers | Select-Object -First 1).Error | Should -Match 'Access is denied'
    (New-GmsaPlan -Inventory $inv).Decisions.Count | Should -BeGreaterThan 0     # plan can run
  }
  It 'the support bundle sanitizer learns host names from the run logs'' target traces' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    Set-Content (Join-Path $ld 'gmsactl.discover.20261127-001341.log') @('2026-11-27T00:14:35.105+00:00 [dbg ] target: REC91 -> rec91.corp.example.org', '[warn] REC91: archive storage \\fs\D')
    $S = Get-GmsaKnownIdentifiers -LogDir $ld
    ConvertTo-GmsaSanitized $S '[warn] REC91: archive storage on rec91.corp.example.org' | Should -Not -Match '(?i)REC91|corp\.example'
  }
}

Describe 'Log on as a service when the old account is not known (converted before gmsactl recorded it)' {
  It 'asks once which of the policy''s groups the gMSAs join, suggests the logon group, remembers it' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    $s1 = 'S-1-5-21-9-601'; $s2 = 'S-1-5-21-9-602'
    foreach ($h in 'REC12', 'REC13') { $rh.State.LogonPolicy[$h] = [pscustomobject]@{ Gpo = 'ORG - Default Domain Policy'; Sids = @($s1, $s2) } }
    $rh.State.GroupNames[$s1] = 'EXAMPLE\Milestone Services'; $rh.State.GroupNames[$s2] = 'EXAMPLE\Logon As Service'
    Remove-Item (Get-GmsaStatusPath $rh.Work 'services') -Force    # no AccountBefore: the old accounts are unknown
    $inv = Invoke-GmsaDiscover -Provider $rh.Provider -ManagementServer $rh.Inventory.ManagementServer -WorkDir $rh.Work -Domain 'EXAMPLE' -DnsDomain 'example.local' 6>$null
    $env:GMSACTL_FORCE_INTERACTIVE = '1'
    try {
      $global:LrAsked = [Collections.ArrayList]::new()
      function global:Read-Host { param($Prompt, [switch]$AsSecureString) [void]$global:LrAsked.Add([string]$Prompt); '' }
      $out = Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $rh.Work -GroupPrefix 'MilestoneHosts' -Interactive 6>&1 | Out-String
    } finally { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
    @($global:LrAsked | Where-Object { $_ -match '^Group number \(Enter = \d' }).Count | Should -Be 1      # asked once; Enter takes the suggested logon group
    (Read-GmsaSettings $rh.Work $inv.ManagementServer).LogonRightGroup | Should -Be 'EXAMPLE\Logon As Service'
    $plan = Read-GmsaJson (Get-GmsaFile $rh.Work $inv.ManagementServer '.plan.json')
    @($plan.Steps | Where-Object { $_.Kind -eq 'ad-logonright' } | ForEach-Object { $_.Target } | Sort-Object) | Should -Be @('REC12', 'REC13')
    @($plan.Steps | Where-Object { $_.Kind -eq 'ad-logonright' } | ForEach-Object { @($_.Detail.Groups) } | Sort-Object -Unique) | Should -Be @('EXAMPLE\Logon As Service')
    # unattended (fire and forget): the remembered group, no question
    $plan2 = New-GmsaPlan -Inventory $inv -LogonRightGroup 'Logon As Service'
    @($plan2.Steps | Where-Object { $_.Kind -eq 'ad-logonright' }).Count | Should -Be 2
  }
}

Describe 'Pre-conversion "Log on as a service" check counts the gMSA''s groups' {
  It 'no "temporary" warning when the plan''s logon step put the gMSA in the policy''s group; warns without it' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    $gs = 'S-1-5-21-9-777'; $st.GroupNames[$gs] = 'EXAMPLE\Logon As Service'
    foreach ($h in @($f.Hosts | ForEach-Object { $_.Host })) { $st.LogonPolicy[$h] = [pscustomobject]@{ Gpo = 'ORG - Default Domain Policy'; Sids = @($gs) } }
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv -LogonRightGroup 'Logon As Service'
    @($plan.Steps | Where-Object { $_.Kind -eq 'ad-logonright' }).Count | Should -BeGreaterThan 0
    $ph = @($plan.Steps | ForEach-Object { [int]$_.Phase }); for ($i = 1; $i -lt $ph.Count; $i++) { $ph[$i] | Should -BeGreaterOrEqual $ph[$i - 1] }   # every logon join before any failover conversion
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>&1 | Out-String
    $out | Should -Not -Match "sets 'Log on as a service' without"
    $out | Should -Match 'through its group membership: permanent'
  }
}

Describe 'Wave wait: until the failover hands back, none without a failover' {
  It 'never sleeps the fixed 60 s when the failover state is readable; waits out a long hand-back' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    $st.MergePolls['FO11'] = 4
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv -AllowRecordingGap
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 60 6>&1 | Out-String
    @($st.Slept | Where-Object { $_ -eq 60 }).Count | Should -Be 0
    $out | Should -Match 'FO11 handed REC11 back after \d+ s'
    $out | Should -Not -Match 'waiting 60 s for failover'
    $st.MergePolls['FO11'] | Should -Be 0          # every "still covering" read was waited out
  }
  It 'falls back to the fixed wait only when the failover''s state cannot be read' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    $p.FailoverStatus = { param($Computer) throw 'mock: no log' }
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $out = Invoke-GmsaApply -Provider $p -Plan (New-GmsaPlan -Inventory $inv) -Inventory $inv -WorkDir $w -Yes -SettleSec 60 6>&1 | Out-String
    $out | Should -Match 'waiting 60 s for the failover to hand .* back \(its state could not be read\)'
  }
  It 'reads the takeover and hand-back from a FailoverService.log' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $root = Join-Path (New-TestWork) 'pd'; $d = Join-Path $root 'XProtect Failover Server\Logs'; New-Item -ItemType Directory $d -Force | Out-Null
    Set-Content (Join-Path $d 'FailoverService.log') @(
      '2026-11-27 12:43:18.122-05:00 [    10] INFO       - Status message: Changing state. New state: Failover',
      '2026-11-27 12:43:18.169-05:00 [    10] INFO       - Taking over the responsibilities for recorder [REC01.corp.example:11000]',
      '2026-11-27 12:45:06.666-05:00 [    10] INFO       - Failover server service has returned from failover state.',
      '2026-11-27 12:45:06.666-05:00 [    10] INFO       - Status message: Changing state. New state: Waiting')
    $s = Get-GmsaFailoverStatus -Root $root
    $s.State | Should -Be 'Waiting'; $s.Covering | Should -Be 'REC01.corp.example'
    ([DateTime]$s.FailoverUtc).ToUniversalTime().ToString('HH:mm:ss') | Should -Be '17:43:18'
    ([DateTime]$s.ReturnedUtc).ToUniversalTime().ToString('HH:mm:ss') | Should -Be '17:45:06'
  }
}

Describe 'Recorder local storage: the gMSA can open it (otherwise the bank is not loaded after conversion)' {
  It 'reads unloaded storage from the Recording Server log since its last start' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $root = Join-Path (New-TestWork) 'pd'; $d = Join-Path $root 'XProtect Recording Server\Logs'; New-Item -ItemType Directory $d -Force | Out-Null
    Set-Content (Join-Path $d 'RecorderEngine.log') @(
      '2026-11-24 11:49:38.495-05:00 [     5] INFO       - Initializing media database, inProcess=True',
      '2026-11-24 11:49:38.495-05:00 [     5] INFO       - Bank directory is available "Local default" (path: C:\MediaDatabase)',
      '2026-11-27 12:44:56.136-05:00 [    29] INFO       - Loading cached recording server configuration',
      '2026-11-27 12:44:56.855-05:00 [     5] INFO       - Bank directory is unavailable "Local default" (path: C:\MediaDatabase)',
      '2026-11-27 12:45:00.552-05:00 [     4] INFO       - Bank directory is available "Archive-UNC" (path: \\MS01\MilestoneArchive\REC01)',
      "2026-11-27 12:45:00.567-05:00 [    14] INFO       - Recording server 'REC01' started.")
    $f = Get-GmsaRegistrationFacts -Root $root -Services @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; Name = 'RecordingServer'; State = 'Running'; StartMode = 'Auto'; StartName = 'CORP\sarec01$'; StartedUtc = '2026-11-27T17:44:55Z' })
    @($f.Rec.Banks).Count | Should -Be 2
    $u = @(Get-GmsaUnavailableBanks $f); $u.Count | Should -Be 1; $u[0].Path | Should -Be 'C:\MediaDatabase'
    $rows = @(Get-GmsaRegistrationVerdict -Facts $f -Server 'REC01')
    $sr = @($rows | Where-Object { $_.Role -eq 'recorder storage' }); $sr.Count | Should -Be 1
    $sr[0].Result | Should -Be 'BROKEN'; $sr[0].Action | Should -Be 'storage'; $sr[0].Detail | Should -Match 'NOT RECORDING'
  }
  It 'plans a local-storage grant before the failover, and on converted hosts grants, restarts and checks' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $ls = @($plan.Steps | Where-Object { $_.Kind -eq 'host-storage' -and $_.Target -eq 'REC11' })
    $ls.Count | Should -Be 1; $ls[0].Phase | Should -Be 2; @($ls[0].Detail.Paths) | Should -Be @('D:\MediaDatabase')
    @($plan.Steps | Where-Object { $_.Kind -eq 'host-storage' } | ForEach-Object { @($_.Detail.Paths) }) | Should -Not -Contain '\\FS10\Archive\REC11'
    [void](Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null)
    @($st.StorageGrants['REC11']) | Should -Be @('D:\MediaDatabase')
    # a host converted earlier whose storage did not load: the next apply grants, restarts its Recording Server, checks
    $st.BankFail['REC11'] = $true
    $rows = @(Get-GmsaRegistrationVerdict -Facts (& $p.RegistrationFacts 'REC11') -Server 'REC11')
    @($rows | Where-Object { $_.Role -eq 'recorder storage' -and $_.Result -eq 'BROKEN' }).Count | Should -Be 1
    $inv2 = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan2 = New-GmsaPlan -Inventory $inv2
    $s2 = @($plan2.Steps | Where-Object { $_.Id -eq 'local:REC11' }); $s2[0].Detail.Converted | Should -BeTrue
    $out = Invoke-GmsaApply -Provider $p -Plan $plan2 -Inventory $inv2 -WorkDir $w -Yes -SettleSec 0 6>&1 | Out-String
    $out | Should -Match 'storage not loaded at its last start \(.*MediaDatabase\): restarting its Recording Server'
    $st.BankFail['REC11'] | Should -BeFalse
    @(Get-GmsaUnavailableBanks (& $p.RegistrationFacts 'REC11')).Count | Should -Be 0
  }
}

Describe 'Parallel conversion: 1:1 pairs and a pool batch at the same time' {
  BeforeAll {
    # a second 1:1 pair: REC16 gets its own failover FO16
    function Get-TwoPairFleet {
      $f = Get-Fleet
      $fo = ($f.Hosts | Where-Object { $_.Host -eq 'FO11' } | Select-Object -First 1 | ConvertTo-Json -Depth 8 | ConvertFrom-Json); $fo.Host = 'FO16'
      $f.Hosts = @($f.Hosts) + $fo
      $f.Failovers = @($f.Failovers) + [pscustomobject]@{ Host = 'FO16'; Pool = '' }
      ($f.Recorders | Where-Object { $_.Host -eq 'REC16' }).FailoverPartner = 'FO16'
      return $f
    }
  }
  It 'plans every 1:1 pair in one wave, each primary with its own failover' {
    $f = Get-TwoPairFleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $dw = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'dedicated' })
    $dw.Count | Should -Be 1
    @($dw[0].Detail.Primaries | ForEach-Object { "$($_.Host)>$($_.Partner)" }) | Should -Be @('REC11>FO11', 'REC16>FO16')
    Get-GmsaWavePartners $dw[0].Detail | Should -Be 'REC11 -> FO11, REC16 -> FO16'
  }
  It 'starts every worker of a batch before waiting for any, and converts them all' {
    $f = Get-TwoPairFleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>&1 | Out-String
    $h = @($st.History)
    $s1 = [array]::IndexOf($h, 'workerstart REC11'); $s6 = [array]::IndexOf($h, 'workerstart REC16'); $w1 = [array]::IndexOf($h, 'workerwait REC11')
    $s1 | Should -BeGreaterOrEqual 0; $s6 | Should -BeGreaterOrEqual 0
    $w1 | Should -BeGreaterThan $s6                       # both started before the first wait
    # both primaries were failed over before either was converted
    [array]::IndexOf($h, 'rec Stop REC16') | Should -BeLessThan $s1
    $out | Should -Match 'conversion workers running on REC11, REC16 at the same time'
    # the pool: its batch's workers overlap too
    $pw = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'pool' } | Select-Object -First 1)
    $ph = @($pw[0].Detail.Primaries | ForEach-Object { $_.Host })
    if ($ph.Count -gt 1) { [array]::IndexOf($h, "workerstart $($ph[1])") | Should -BeLessThan ([array]::IndexOf($h, "workerwait $($ph[0])")) }
    foreach ($r in 'REC11', 'REC16') { (Test-GmsaOnAccount (& $p.MilestoneAccounts $r) (@($plan.Decisions | Where-Object { $_.Host -eq $r })[0].Gmsa)).Ok | Should -BeTrue }
  }
  It 'one pair''s failure leaves the other converted' {
    $f = Get-TwoPairFleet
    $rh = Invoke-Rehearsal -Fleet $f -FailOn @('REC16')
    $acc = @(& $rh.Provider.MilestoneAccounts 'REC11')
    (Test-GmsaOnAccount $acc (@($rh.Plan.Decisions | Where-Object { $_.Host -eq 'REC11' })[0].Gmsa)).Ok | Should -BeTrue
    (& $rh.Provider.ServiceState 'REC16' 'Milestone XProtect Recording Server') | Should -Be 'Running'    # failed back, recording
  }
  It 'reboots needed by several hosts are started together, then waited for' {
    $f = Get-TwoPairFleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    foreach ($k in 'REC11', 'REC16') { $st.Uptime[$k] = 45 }
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    [void](Invoke-GmsaApply -Provider $p -Plan (New-GmsaPlan -Inventory $inv) -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null)
    $h = @($st.History)
    [array]::IndexOf($h, 'rebootstart REC16') | Should -BeLessThan ([array]::IndexOf($h, 'rebootwait REC11'))
  }
}

Describe 'Typed confirmations (a stray Enter must not decline "Add ... now? Type YES")' {
  BeforeEach { $env:GMSACTL_FORCE_INTERACTIVE = '1'; $env:NO_COLOR = '1' }
  AfterEach { Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue; $env:GMSACTL_FORCE_INTERACTIVE = $null }
  It 'accepts the word in any case, asks once more after another word, and Enter declines' {
    $global:CfQ = [Collections.Queue]::new(@('yes', 'ye', 'YES', '', 'x', 'y'))
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) $global:CfQ.Dequeue() }
    Confirm-GmsaAction 'Add?' 6>$null | Should -BeTrue            # yes
    Confirm-GmsaAction 'Add?' 6>$null | Should -BeTrue            # ye -> asked again -> YES
    Confirm-GmsaAction 'Add?' 6>$null | Should -BeFalse           # Enter
    Confirm-GmsaAction 'Add?' 6>$null | Should -BeFalse           # x, then y: declined after two
    $global:CfQ.Count | Should -Be 0
  }
}

Describe 'Host access: another given account when a host refuses the server admin' {
  It 'tries the other accounts, keeps the one accepted as administrator, logs it, flags a privileged account (STIG not in effect)' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $w = New-TestWork; $script:LiveWorkDir = $w
    $pw = ConvertTo-SecureString 'x' -AsPlainText -Force
    $script:LiveHostCred = New-Object PSCredential('CORP\srvadmin', $pw); $script:LiveAdCred = New-Object PSCredential('CORP\da', $pw)
    $script:LiveCred = New-Object PSCredential('CORP\vms', $pw); $script:LiveFsCred = $null
    $script:LiveHostCredFor = @{}; $script:LiveHostSwitched = @{}; $script:LivePriv = @{}
    function Resolve-GmsaTarget { param($c) $c }
    function Get-GmsaLivePrivilegedGroups { param($Cred) if ($Cred -and $Cred.UserName -eq 'CORP\da') { @('CORP\Domain Admins') } else { @() } }
    function Invoke-Command { param($ComputerName, $Credential, $ScriptBlock, $ArgumentList, $ErrorAction)
      if ($Credential.UserName -eq 'CORP\srvadmin') { throw "Connecting to remote server $ComputerName failed with the following error message : Access is denied." }
      if ($Credential.UserName -eq 'CORP\da') { return $true }
      throw 'unexpected' }
    try {
      Invoke-GmsaRemote 'REC03' { 'ran' } | Should -Be $true          # the retry ran (stub returns $true)
      (Get-GmsaHostCredFor 'rec03.corp.example.org').UserName | Should -Be 'CORP\da'
      (Get-GmsaHostCredFor 'REC04').UserName | Should -Be 'CORP\srvadmin'   # other hosts keep the server admin
      $row = @(Import-Csv (Join-Path (Get-GmsaLogDir $w) 'gmsactl-hostaccess.csv'))[0]
      $row.Server | Should -Be 'REC03'; $row.Account | Should -Be 'CORP\srvadmin'; $row.UsedAccount | Should -Be 'CORP\da'
      $row.Refused | Should -Match 'Access is denied'
      $row.Privileged | Should -Be 'CORP\Domain Admins'; $row.Note | Should -Match 'WN22-MS-000080 .*NOT in effect on REC03'
      # one try per host per run
      Switch-GmsaHostAccount 'REC03' 'Access is denied' | Should -BeFalse
    } finally { Remove-Item Function:\Invoke-Command, Function:\Resolve-GmsaTarget, Function:\Get-GmsaLivePrivilegedGroups -ErrorAction SilentlyContinue; $script:LiveWorkDir = '' }
  }
}

Describe 'Host access: every account tested (any refusal text; menu 10 tests every account)' {
  It 'starts the switch for any sign-in refusal, not for an unreachable host' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    Test-GmsaAccessDenied 'Connecting to remote server X failed with the following error message : The user name or password is incorrect.' | Should -BeTrue
    Test-GmsaAccessDenied 'WinRM cannot process the request. The following error with errorcode 0x8009030e occurred while using Kerberos authentication' | Should -BeTrue
    Test-GmsaAccessDenied 'The WinRM client received an HTTP status code of 401' | Should -BeTrue
    Test-GmsaAccessDenied 'WinRM cannot complete the operation. Verify that the specified computer name is valid, that the computer is accessible over the network, and that a firewall exception' | Should -BeFalse
  }
  It 'menu 10 lists each account of the run on a refusing host and names the one that works' {
    $pr = @{
      Resolve = { param($h) @('10.0.0.23') }; Tcp = { param($h, $port) $port -eq 5985 }
      WsmanAnon = { param($h) [pscustomobject]@{ Ok = $true; Detail = 'stack 3.0' } }
      WsmanAuth = { param($h) [pscustomobject]@{ Ok = $false; Detail = 'Access is denied.' } }
      Invoke = { param($h) [pscustomobject]@{ Ok = $false; Detail = 'Access is denied.' } }
      Dcom = { param($h) [pscustomobject]@{ Ok = $false; Detail = 'Access is denied.'; Administrators = @(); RemoteManagementUsers = @(); WinRmService = ''; RootSddl = ''; Error = '' } }
      AdminShare = { param($h) [pscustomobject]@{ Ok = $false; Detail = 'Access is denied' } }
      Computer = { param($s) [pscustomobject]@{ Found = $true; DN = "CN=$s,OU=S,DC=c"; OU = 'OU=S,DC=c'; OS = 'Windows Server 2022'; Enabled = $true } }
      Spns = { param($s, $f) @() }
      Account = { param($n) [pscustomobject]@{ Found = $true; Name = 'CORP\srvadmin'; Enabled = $true; LockedOut = $false; Workstations = ''; Groups = @() } }
      Gpos = { param($ou) [pscustomobject]@{ Read = $false; Links = @() } }; GpoReport = { param($id) '' }
      AccountTests = { param($h) @([pscustomobject]@{ Account = 'CORP\srvadmin'; Ok = $false; Admin = $false; Detail = 'Access is denied.'; Privileged = '' },
                                  [pscustomobject]@{ Account = 'CORP\da'; Ok = $true; Admin = $true; Detail = 'session opens; local administrator'; Privileged = 'CORP\Domain Admins' }) }
    }
    $out = Invoke-GmsaWinRmDiag -Hosts @('rec03.corp.example.org') -Probe $pr 6>&1 | Out-String
    $out | Should -Match 'accounts\s+CORP\\da: session opens; local administrator -- in CORP\\Domain Admins: STIG WN22-MS-000080 is NOT in effect'
    $out | Should -Match 'CORP\\da works there as a local administrator'
    # every account refused, DCOM and admin$ too: the host refuses network logons
    $pr.AccountTests = { param($h) @([pscustomobject]@{ Account = 'CORP\srvadmin'; Ok = $false; Admin = $false; Detail = 'Access is denied.'; Privileged = '' },
                                     [pscustomobject]@{ Account = 'CORP\da'; Ok = $false; Admin = $false; Detail = 'Access is denied.'; Privileged = '' }) }
    $out2 = Invoke-GmsaWinRmDiag -Hosts @('rec05.corp.example.org') -Probe $pr 6>&1 | Out-String
    $out2 | Should -Match 'REC05 refuses network logons for every account of this run'
    $out2 | Should -Match 'Test-ComputerSecureChannel'
  }
}

Describe 'Token groups as whoami lists them (deny-only admin groups are not missing)' {
  It 'counts groups used for deny only' {
    $t = @('"Group Name","Type","SID","Attributes"',
           '"Everyone","Well-known group","S-1-1-0","Mandatory group, Enabled by default, Enabled group"',
           '"CORP\Domain Admins","Group","S-1-5-21-1-2-3-512","Group used for deny only"',
           '"BUILTIN\Administrators","Alias","S-1-5-32-544","Group used for deny only"')
    $s = @(Get-GmsaTokenSids -Text $t)
    $s | Should -Contain 'S-1-5-21-1-2-3-512'; $s | Should -Contain 'S-1-5-32-544'; $s.Count | Should -Be 3
  }
}

Describe 'Failover recorders converted together' {
  It 'converts every failover recorder in one batch, and -FailoverReserve 1 keeps one pool member for a second batch' {
    foreach ($reserve in 0, 1) {
      $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
      $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
      [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
      $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
      $plan = New-GmsaPlan -Inventory $inv
      $fo = @($plan.Steps | Where-Object Kind -eq 'convert-failover')
      $fo.Count | Should -BeGreaterThan 1
      $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 -FailoverReserve $reserve 6>&1 | Out-String
      $batches = [regex]::Matches($out, 'converting (\d+) failover recorder\(s\) together')
      if ($reserve -eq 0) { $batches.Count | Should -Be 1; [int]$batches[0].Groups[1].Value | Should -Be $fo.Count }
      else { $batches.Count | Should -Be 2 }
      foreach ($t in $fo) { $out | Should -Match ([regex]::Escape("$($t.Id): on ")) }
      $out | Should -Not -Match 'fo:[^ ]+: FAILED'
    }
  }
}

Describe 'gmsactl-local.ps1 (on-host tool)' {
  It 'parses, needs no module at load, and its version matches gmsactl' {
    $p = Join-Path $PSScriptRoot '..\gmsactl-local.ps1'
    $e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $p), [ref]$null, [ref]$e); @($e).Count | Should -Be 0
    $src = Get-Content -Raw $p
    $src | Should -Not -Match '(?m)^\s*#requires\s+-module'
    $src | Should -Not -Match '(?m)^\s*Import-Module'
    $src | Should -Match '#region gmsactl-libs'
    $v = [regex]::Match((Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl.ps1')), "(?m)^\`$GmsactlVersion = '([^']+)'").Groups[1].Value
    [regex]::Match($src, "(?m)^\`$script:GmsactlLocalVersion = '([^']+)'").Groups[1].Value | Should -Be $v
  }
  It 'has a register repair that sets secrets aside instead of deleting them and never touches the Failover Server secret' {
    $src = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl-local.ps1')
    $src | Should -Match "ValidateSet\('menu', 'check', 'convert', 'register', 'networkservice'\)"
    $blk = [regex]::Match($src, "(?s)\n  'register' \{(.*?)\n  'networkservice' \{").Groups[1].Value
    $blk | Should -Not -BeNullOrEmpty
    $blk | Should -Match "-Word 'REGISTER'"
    $blk | Should -Match 'Move-Item -LiteralPath \$f -Destination \$bak'
    $blk | Should -Not -Match 'Remove-Item'
    $blk | Should -Not -Match 'XProtect Failover Server\\'
    $blk | Should -Match "'/register', '/quiet'"
  }
  It 'check names the register command when something is broken, and register grants local storage on a converted host' {
    $src = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl-local.ps1')
    $chk = [regex]::Match($src, "(?s)\n  'check' \{(.*?)\n  'convert' \{").Groups[1].Value
    $chk | Should -Match 'gmsactl-local\.ps1 register'
    $chk | Should -Match "'BROKEN', 'NO EVIDENCE'"
    $blk = [regex]::Match($src, "(?s)\n  'register' \{(.*?)\n  'networkservice' \{").Groups[1].Value
    $blk | Should -Match 'grantLocal'
    $blk | Should -Match 'Set-GmsaFolderModifyBySid -Sid \$sid -Paths \$grantLocal'
    $src | Should -Match 'register \(menu 4\) grants it'
  }
  It 'register looks at the folders under an archive share and takes -GrantPath (when the group list is empty)' {
    $src = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl-local.ps1')
    $src | Should -Match '\[string\[\]\]\$GrantPath'
    $blk = [regex]::Match($src, "(?s)\n  'register' \{(.*?)\n  'networkservice' \{").Groups[1].Value
    $blk | Should -Match 'Get-ChildItem -LiteralPath \$p -Directory'
    $blk | Should -Match 'Set-GmsaFolderModifyBySid -Sid \$sid -Paths @\(\$GrantPath\)'
    $blk | Should -Not -Match 'Add it to one of'
  }
  It 'runs as SYSTEM without an interactive logon: a change needs -Operator and -Yes, results go to ProgramData and the event log' {
    $p = Join-Path $PSScriptRoot '..\gmsactl-local.ps1'
    $src = Get-Content -Raw $p
    $src | Should -Match '\[string\]\$Operator = '''''
    $src | Should -Match '\[string\]\$Ticket = '''''
    $src | Should -Match "\`$isSystem = \`$me.User.Value -eq 'S-1-5-18'"
    $src | Should -Match "Save-LocalResult 'operator not named \(SYSTEM run\)'; exit 1"
    $src | Should -Match "Save-LocalResult 'not confirmed: no console \(add -Yes\)'; exit 3"
    $src | Should -Match "no console to answer the menu: running check"
    $src | Should -Match "Join-Path \`$ResultDir 'latest.json'"
    $src | Should -Match "SetAccessRuleProtection\(\`$true, \`$false\)"
    $src | Should -Match "'S-1-5-18', 'S-1-5-32-544'"
    $src | Should -Match "Write-EventLog -LogName Application -Source 'gmsactl-local'"
    $src | Should -Match 'sysnative\\WindowsPowerShell\\v1.0\\powershell.exe'
    # /register as SYSTEM fails (exit 100, observed in testing): convert/networkservice refused up front, register before its repair
    $src | Should -Match "if \(\`$isSystem -and -not \`$AllowSystemRegister -and \`$Command -in 'convert', 'networkservice'\)"
    $blk = [regex]::Match($src, "(?s)\n  'register' \{(.*?)\n  'networkservice' \{").Groups[1].Value
    $blk.IndexOf('register refused as SYSTEM') | Should -BeGreaterThan -1
    $blk.IndexOf('register refused as SYSTEM') | Should -BeLessThan $blk.IndexOf("Write-GmsaHeading 'Repair'")
    $src.IndexOf("refused: /register as SYSTEM'; exit 1") | Should -BeLessThan $src.IndexOf("switch (`$Command) {")
    $src | Should -Match "(?s)if \(\`$result.Code -eq 'FAILED'\) \{ exit 2 \}\s*$"
    $src | Should -Not -Match '\$ps64 .*-EncodedCommand'
    $src | Should -Match '& \$ps64 @a'
    # the change gates come before anything is read or changed
    $src.IndexOf("operator not named (SYSTEM run)") | Should -BeLessThan $src.IndexOf("switch (`$Command) {")
    # the outcome code (a sensor column)
    $ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $p), [ref]$null, [ref]$null)
    $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-LocalOutcomeCode' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    $ok = [pscustomobject]@{ Result = 'OK' }; $bad = [pscustomobject]@{ Result = 'FAILED' }
    Get-LocalOutcomeCode 'declined' @() | Should -Be 'DECLINED'
    Get-LocalOutcomeCode 'not confirmed: no console (add -Yes)' @() | Should -Be 'DECLINED'
    Get-LocalOutcomeCode 'operator not named (SYSTEM run)' @() | Should -Be 'REFUSED'
    Get-LocalOutcomeCode 'nothing broken' @() | Should -Be 'OK'
    Get-LocalOutcomeCode 'registered: the repaired services run and signed in' @($ok) | Should -Be 'CHANGED'
    Get-LocalOutcomeCode 'registered: the repaired services run and signed in' @($ok, $bad) | Should -Be 'FAILED'
    Get-LocalOutcomeCode 'still broken after /register (see above)' @($ok) | Should -Be 'FAILED'
  }
  It 'the release bundle carries it as one ASCII file that parses' {
    $out = Join-Path (New-TestWork) 'dist'
    & (Join-Path $PSScriptRoot '..\New-GmsactlBundle.ps1') -OutDir $out | Out-Null
    $f = @(Get-ChildItem $out -Recurse -Filter 'gmsactl-local.ps1')[0]
    $t = [IO.File]::ReadAllText($f.FullName)
    $t | Should -Not -Match '\. \(Join-Path \$here "lib'          # libraries inlined
    $t | Should -Match "GmsaEmbeddedWorker = @'"
    $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($t, [ref]$null, [ref]$e); @($e).Count | Should -Be 0
  }
}

Describe 'Output and report fixes' {
  It 'corrects the STIG ID in host-access rows written by 0.1.52' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $w = New-TestWork; $p = Join-Path (Get-GmsaLogDir $w) 'gmsactl-hostaccess.csv'
    Set-Content $p '"Time","Server","Note"', '"t","H1","STIG WN22-MS-000070 (deny network logon to privileged accounts) is NOT in effect on H1"'
    Update-GmsaHostAccessIds $w 6>$null
    (Get-Content -Raw $p) | Should -Match 'WN22-MS-000080'; (Get-Content -Raw $p) | Should -Not -Match '000070'
  }
  It 'verify reports a stopped service as its own finding, not inside "every Milestone service ..."' {
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet)
    ($rh.State.Hosts['REC11'].Services | Where-Object DisplayName -like '*Data Collector*').State = 'Stopped'
    $out = Invoke-GmsaVerify -Provider $rh.Provider -Plan $rh.Plan -Inventory $rh.Inventory 6>&1 | Out-String
    $out | Should -Match 'REC11: every Milestone service set to run as .*\(\d+ running, 1 not\)'
    $out | Should -Match 'REC11: Data Collector Server NOT RUNNING \(a service problem, not the account\)'
    $out | Should -Not -Match 'every Milestone service on .*; not running'
  }
  It 'a service already stopped before the conversion is reported as found, not as a failure' {
    $env:GMSACTL_FORCE_INTERACTIVE = $null
    $rh = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($st) ($st.Hosts['REC11'].Services | Where-Object DisplayName -like '*Data Collector*').State = 'Stopped' }
    ($rh.State.Hosts['REC11'].Services | Where-Object DisplayName -like '*Data Collector*').State | Should -Be 'Stopped'
    $script:GmsaFindingSink = New-Object System.Collections.ArrayList
    try { $out = Invoke-GmsaVerify -Provider $rh.Provider -Plan $rh.Plan -Inventory $rh.Inventory 6>&1 | Out-String; $fd = @($script:GmsaFindingSink) } finally { $script:GmsaFindingSink = $null }
    $out | Should -Not -Match 'REC11: Data Collector Server NOT RUNNING'
    $out | Should -Match 'REC11: Data Collector Server on .* but not running -- as before the conversion'
    $row = @(Get-GmsaNotifyVerifyRows -Plan $rh.Plan -Inventory $rh.Inventory -Findings $fd) | Where-Object Host -eq 'REC11'
    $row.Status | Should -Be 'PASS'
    $ff = Complete-GmsaFireAndForget -Provider $rh.Provider -Plan $rh.Plan -Inventory $rh.Inventory -WorkDir $rh.Work -Result $rh.Result 6>&1
    ($ff | Out-String) | Should -Not -Match 'needs attention: REC11 Data Collector'
    ($ff | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'Broken' } | Select-Object -Last 1).Broken | Should -Be 0
  }
  It 'the storage row shows each storage on its own line, cut to the console width' {
    $f = [pscustomobject]@{ NowUtc = '2026-11-28T00:00:00Z'
      Services = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; State = 'Running'; StartMode = 'Auto'; StartName = 'X\g$'; StartedUtc = '2026-11-27T23:59:00Z' })
      Secrets = [pscustomobject]@{ Recording = [pscustomobject]@{ Exists = $true; WrittenUtc = '2026-11-27T23:00:00Z' }; Failover = $null; DataCollector = $null }
      Rec = [pscustomobject]@{ Started = [pscustomobject]@{ Time = '2026-11-27T23:59:10Z'; Text = ''; Match = 'R' }; Broken = $null; SecretError = $null
            Banks = @([pscustomobject]@{ Name = 'Local default'; Path = 'C:\MediaDatabase'; Available = $true; Time = '2026-11-27T23:59:05Z' },
                      [pscustomobject]@{ Name = 'Archive'; Path = ('\\fs\' + ('x' * 300)); Available = $true; Time = '2026-11-27T23:59:06Z' }) }
      Fo = [pscustomobject]@{ State = $null; Starting = $null; Failover = $null; Token = $null; Fatal = $null }; Dc = [pscustomobject]@{ Ok = $null; Retry = $null; Error = $null } }
    $row = @(Get-GmsaRegistrationVerdict -Facts $f -Server 'R') | Where-Object Role -eq 'recorder storage'
    $out = Write-GmsaRegRow $row 6>&1 | Out-String
    $out | Should -Match 'media storage: 2 storage\(s\) loaded at its last start'
    $lines = @($out -split "`r?`n" | Where-Object { $_ -match "^\s+'(Local default|Archive)'" })
    $lines.Count | Should -Be 2
    @($lines | Where-Object { $_.Length -gt 120 }) | Should -BeNullOrEmpty
    $row.Detail | Should -Match 'xxxxxxxxxx'          # the CSV keeps the full text
  }
}


Describe 'Protected storage paths' {
  BeforeEach { $script:GmsaProtectedPaths = @(); $script:GmsaProtectedFile = '' }
  AfterEach { $script:GmsaProtectedPaths = @(); $script:GmsaProtectedFile = '' }
  It 'matches a path or a folder under it, short name or FQDN, and keeps the list in a CSV' {
    $w = New-TestWork; Import-GmsaProtectedPaths $w
    @(Add-GmsaProtectedPath @('\\FS1.corp.example\I') 'test') | Should -Be @('\\FS1.corp.example\I')
    @(Add-GmsaProtectedPath @('\\fs1\i\') 'again') | Should -BeNullOrEmpty
    (Test-GmsaPathProtected '\\FS1\I\abc') | Should -Not -BeNullOrEmpty
    (Test-GmsaPathProtected '\\fs1.corp.example\I') | Should -Not -BeNullOrEmpty
    (Test-GmsaPathProtected '\\FS1\IJ') | Should -BeNullOrEmpty
    $script:GmsaProtectedPaths = @(); Import-GmsaProtectedPaths $w
    @($script:GmsaProtectedPaths).Count | Should -Be 1
    $script:GmsaProtectedPaths[0].Reason | Should -Be 'test'
  }
  It 'a storage not loaded on a protected path is not BROKEN and is not offered for repair' {
    $mk = { [pscustomobject]@{ NowUtc = '2026-11-29T12:00:00Z'
      Services = @([pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; State = 'Running'; StartMode = 'Auto'; StartName = 'EX\sa1$'; StartedUtc = '2026-11-29T11:00:00Z' })
      Secrets = [pscustomobject]@{ Recording = [pscustomobject]@{ Exists = $true; WrittenUtc = '2026-11-29T11:00:30Z' }; Failover = [pscustomobject]@{ Exists = $false; WrittenUtc = '' }; DataCollector = [pscustomobject]@{ Exists = $false; WrittenUtc = '' } }
      Rec = [pscustomobject]@{ Started = [pscustomobject]@{ Time = '2026-11-29T11:00:40Z'; Text = 'started'; Match = 'R1' }; Broken = $null; SecretError = $null
            Banks = @([pscustomobject]@{ Name = 'Local default'; Path = 'R:\MediaDatabase'; Available = $true; Time = '2026-11-29T11:00:20Z' },
                      [pscustomobject]@{ Name = 'Archive'; Path = '\\FS1.corp.example\I'; Available = $false; Time = '2026-11-29T11:00:21Z' }) }
      Fo = [pscustomobject]@{ State = $null; Starting = $null; Failover = $null; Token = $null; Fatal = $null }; Dc = [pscustomobject]@{ Ok = $null; Retry = $null; Error = $null } } }
    $st = @(Get-GmsaRegistrationVerdict -Facts (& $mk) -Server 'R1' | Where-Object Role -eq 'recorder storage')
    $st[0].Result | Should -Be 'BROKEN'; $st[0].Action | Should -Be 'storage'
    $w = New-TestWork; Import-GmsaProtectedPaths $w; [void](Add-GmsaProtectedPath @('\\FS1\I') 'retained')
    $f = & $mk
    @(Get-GmsaUnavailableBanks $f).Count | Should -Be 0
    @(Get-GmsaUnavailableBanks $f -Protected).Count | Should -Be 1
    $st = @(Get-GmsaRegistrationVerdict -Facts $f -Server 'R1' | Where-Object Role -eq 'recorder storage')
    $st[0].Result | Should -Be 'OK'; $st[0].Action | Should -Be 'none'
    $st[0].Short | Should -Match '1 protected'
    (@($st[0].Lines) -join "`n") | Should -Match 'PROTECTED'
  }
  It 'plan makes no grant and no block for a protected archive path' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $p0 = Get-GmsaMockProvider (New-GmsaMockState $f)
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = (Invoke-GmsaDiscover -Provider $p0 -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null) | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $base = New-GmsaPlan -Inventory $inv -FileAccess 'direct'
    $g = @($base.Steps | Where-Object Kind -eq 'fs-grant') | Select-Object -First 1
    $g | Should -Not -BeNullOrEmpty
    Import-GmsaProtectedPaths $w; [void](Add-GmsaProtectedPath @([string]$g.Detail.Path) 'retained')
    $plan = New-GmsaPlan -Inventory $inv -FileAccess 'direct'
    @($plan.Steps | Where-Object { $_.Kind -eq 'fs-grant' -and $_.Detail.Path -eq $g.Detail.Path }).Count | Should -Be 0
    (@($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq $g.Detail.Recorder }) | Select-Object -First 1).Action | Should -Be 'Convert'
    ((@($plan.Warnings) -join "`n")) | Should -Match 'PROTECTED'
  }
  It 'gmsactl-local and the console take -ProtectPath; local register offers PROTECT for a path it cannot repair' {
    $loc = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl-local.ps1')
    $con = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl.ps1')
    foreach ($t in $loc, $con) { $t | Should -Match '\[string\[\]\]\$ProtectPath'; $t | Should -Match 'Import-GmsaProtectedPaths' }
    $loc | Should -Match "-Word 'PROTECT'"
  }
}

Describe 'retire across Management Servers, unresponsive DCs skipped' {
  It 'lists every Management Server with an inventory in the work folder, once each' {
    $w = New-TestWork; $d = Get-GmsaLogDir $w
    @{ ManagementServer = 'MS-A.corp.example' } | ConvertTo-Json | Set-Content (Join-Path $d 'MS-A.inventory.json')
    @{ ManagementServer = 'MS-B' } | ConvertTo-Json | Set-Content (Join-Path $d 'MS-B.inventory.json')
    @{ ManagementServer = 'ms-a' } | ConvertTo-Json | Set-Content (Join-Path $d 'ms-a-old.inventory.json')
    $k = @(Get-GmsaKnownManagementServers $w)
    $k.Count | Should -Be 2
    ($k -join ',') | Should -Match 'MS-B'
  }
  It 'says first whether it audits or disables, and says at the end that nothing was changed' {
    $R = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) foreach ($x in @($st.Hosts['REC12'].Services)) { $x.StartName = 'EXAMPLE\svc-rec002' } }
    $o = (Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 6>&1 | Out-String)
    $o | Should -Match 'mode: AUDIT ONLY'
    $o | Should -Match 'nothing was changed in AD'
    $o2 = (Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 -DisableUnused 6>&1 | Out-String)
    $o2 | Should -Match 'mode: DISABLE UNUSED'
    $con = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl.ps1')
    $con | Should -Match "Read-GmsaAnswer 'Mode \(a/d\)' 'a'"
    $con | Should -Match '-Interactive:\$offer'
  }
  It 'the console retire picks all known servers and the live DC reads remember a DC that did not answer' {
    $con = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl.ps1')
    $con | Should -Match 'Get-GmsaKnownManagementServers'
    $con | Should -Match '\[switch\]\$AllManagementServers'
    $live = Get-Content -Raw (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $live | Should -Match 'GmsaDeadDcs\[\$n\] = \$e'
    $live | Should -Match 'GmsaDeadEventDcs\[\$dc\] = \$e'
    $live | Should -Match 'Write-Progress -Activity "retire: \$sam"'
  }
}


Describe 'worker check on many hosts at once' {
  It 'Test-GmsaHostTasks uses HostTaskCheckMany, and falls back to the one-host check only for a host it could not reach' {
    $calls = New-Object System.Collections.ArrayList
    $prov = @{
      HostTaskCheckMany = { param($Computers) [void]$calls.Add("many:$(@($Computers).Count)"); @{ 'H1' = @{ Text = 'PRECHECK tgt=yes' }; 'H2' = @{ Error = 'H2: did not start within 90 s'; Retry = $false }; 'H3' = @{ Error = 'Access is denied'; Retry = $true } } }
      HostTaskCheck = { param($Computer) [void]$calls.Add("one:$Computer"); 'PRECHECK tgt=yes (one)' } }
    $w = New-TestWork
    $plan = [pscustomobject]@{ ManagementServer = 'MS1'; PlanId = 'p1'; Steps = @(
      [pscustomobject]@{ Id = 'fo:H1'; Kind = 'convert-failover'; Target = 'H1'; Detail = $null },
      [pscustomobject]@{ Id = 'fo:H2'; Kind = 'convert-failover'; Target = 'H2'; Detail = $null },
      [pscustomobject]@{ Id = 'fo:H3'; Kind = 'convert-failover'; Target = 'H3'; Detail = $null }) }
    $bad = Test-GmsaHostTasks -Provider $prov -Plan $plan -WorkDir $w 6>$null
    @($calls) | Should -Be @('many:3', 'one:H3')
    $bad.Keys | Should -Be @('H2')
  }
  It 'the live batch runs WinRM jobs with a throttle and judges each result like the one-host check' {
    $live = Get-Content -Raw (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $live | Should -Match 'function Test-GmsaLiveHostTasks'
    $live | Should -Match 'Invoke-Command @a -AsJob'
    $live | Should -Match '\$jobs\.Count -lt \$Throttle'
    $live | Should -Match 'Resolve-GmsaPrecheckText \$c'
  }
}


Describe 'parallel reads and remembered accounts' {
  It 'uses the account that worked on a host in an earlier run, only when that run refused this run''s intended account' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $mk = { param($u) New-Object pscredential($u, (ConvertTo-SecureString 'x' -AsPlainText -Force)) }
    $script:LiveHostCred = & $mk 'D\srvadmin'; $script:LiveAdCred = & $mk 'D\da'; $script:LiveCred = $null; $script:LiveFsCred = & $mk 'D\fs'
    $script:LiveHostCredFor = @{}; $script:LiveFsCredFor = @{}
    $w = New-TestWork; $p = Join-Path (Get-GmsaLogDir $w) 'gmsactl-hostaccess.csv'
    @([pscustomobject]@{ Time = 't'; Server = 'REC1'; Account = 'D\srvadmin'; Refused = 'Access is denied'; UsedAccount = 'D\da'; Privileged = ''; Note = 'x' },
      [pscustomobject]@{ Time = 't'; Server = 'REC2'; Account = 'D\other'; Refused = 'Access is denied'; UsedAccount = 'D\da'; Privileged = ''; Note = 'x' },
      [pscustomobject]@{ Time = 't'; Server = 'FS1'; Account = 'D\fs'; Refused = 'Access is denied'; UsedAccount = 'D\srvadmin'; Privileged = ''; Note = 'file server: read with another account of this run' }) | Export-Csv $p -NoTypeInformation
    Use-GmsaKnownHostAccounts $w 6>$null
    $script:LiveHostCredFor['REC1'].Cred.UserName | Should -Be 'D\da'
    $script:LiveHostCredFor.ContainsKey('REC2') | Should -BeFalse
    $script:LiveFsCredFor['FS1'].UserName | Should -Be 'D\srvadmin'
  }
  It 'a prefetched answer is used once, then the host is read again' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    function Invoke-GmsaRemote { param($Computer, $Script, $ArgumentList) "live:$Computer" }
    $script:GmsaPrefetch = @{ 'HostFacts|REC1' = @{ Value = @('cached'); At = (Get-Date) } }
    Invoke-GmsaRemoteCached 'HostFacts' 'rec1.corp.example' { } | Should -Be 'cached'
    Invoke-GmsaRemoteCached 'HostFacts' 'rec1.corp.example' { } | Should -Be 'live:rec1.corp.example'
    $script:GmsaPrefetch = @{ 'HostFacts|REC1' = @{ Value = @('old'); At = (Get-Date).AddMinutes(-6) } }
    Invoke-GmsaRemoteCached 'HostFacts' 'REC1' { } | Should -Be 'live:REC1'
  }
  It 'discover, verify and register ask the provider to read every host at once, and retire reads the DCs once for all accounts' {
    $f = Get-Fleet; $w = New-TestWork
    $p0 = Get-GmsaMockProvider (New-GmsaMockState $f)
    $calls = New-Object System.Collections.ArrayList
    $p0.Prefetch = { param($Kinds, $Computers, $ArgsByKind) [void]$calls.Add("$(@($Kinds) -join ',')=$(@($Computers).Count)") }.GetNewClosure()
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p0 -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    ($calls -join ';') | Should -Match '^HostFacts,LogonRight=\d+'
    $R = Invoke-Rehearsal $f
    $calls.Clear(); $R.Provider.Prefetch = $p0.Prefetch
    [void](Invoke-GmsaVerify -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work 6>$null)
    ($calls -join ';') | Should -Match 'MilestoneAccounts,LogonRight,Registration='
    $ret = New-Object System.Collections.ArrayList
    $R.Provider.RetireAdMany = { param($Accounts) [void]$ret.Add(@($Accounts).Count) }.GetNewClosure()
    [void](Invoke-GmsaRetire -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work -MinQuietDays 0 6>$null)
    $ret.Count | Should -Be 1
  }
  It 'a file server that refuses SMB has its remaining paths read over WinRM in one call' {
    $live = Get-Content -Raw (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $live | Should -Match 'function Read-GmsaRemoteAcls'
    $live | Should -Match '\$pre = Read-GmsaRemoteAcls \$Server \$fsCred \$rest'
  }
}


Describe 'waves of different failover groups at the same time (-ParallelPools)' {
  It 'fails over the dedicated pair and the first pool wave together, converts all, and keeps the pool''s own waves in order' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $ded = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'dedicated' }) | Select-Object -First 1
    $pw = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' -and $_.Detail.Cover -eq 'pool' })
    $ded | Should -Not -BeNullOrEmpty; $pw.Count | Should -BeGreaterThan 1
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 -ParallelPools 6>&1 | Out-String
    $out | Should -Match 'waves of different failover groups together'
    $h = @($st.History)
    $a = @($ded.Detail.Primaries)[0].Host; $b = @($pw[0].Detail.Primaries)[0].Host; $b2 = @($pw[1].Detail.Primaries)[0].Host
    $sa = [array]::IndexOf($h, "rec Stop $a"); $sb = [array]::IndexOf($h, "rec Stop $b"); $ra = [array]::IndexOf($h, "rec Start $a"); $rb = [array]::IndexOf($h, "rec Start $b")
    $sa | Should -BeGreaterOrEqual 0; $sb | Should -BeGreaterOrEqual 0
    $sb | Should -BeLessThan $ra      # both stopped before either is started again
    $sa | Should -BeLessThan $rb
    [array]::IndexOf($h, "rec Stop $b2") | Should -BeGreaterThan $rb   # the pool's second wave after its first
    foreach ($r in @($inv.Recorders)) { $d = @($plan.Decisions | Where-Object { (Get-GmsaShortName $_.Host) -eq (Get-GmsaShortName $r.Host) -and $_.Action -eq 'Convert' }) | Select-Object -First 1
      if (-not $d) { continue }
      $svc = @($st.Hosts[(Get-GmsaShortName $r.Host)].Services | Where-Object { $_.DisplayName -eq 'Milestone XProtect Recording Server' }) | Select-Object -First 1
      [string]$svc.StartName | Should -Be "$($f.Domain)\$($d.Gmsa)" }
  }
  It 'without -ParallelPools the waves still go one after another' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv
    $out = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>&1 | Out-String
    $out | Should -Not -Match 'waves of different failover groups together'
  }
}


Describe 'keep the console awake during a command' {
  It 'asks Windows for system (and with -KeepScreenOn display) and releases it when the command ends' {
    $ui = Get-Content -Raw (Join-Path $PSScriptRoot '..\lib\Ui.ps1')
    $ui | Should -Match 'SetThreadExecutionState'
    $ui | Should -Match 'ES_DISPLAY_REQUIRED'
    $con = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl.ps1')
    $con | Should -Match '\[switch\]\$KeepScreenOn'
    $con | Should -Match 'Set-GmsaKeepAwake -Display:\$KeepScreenOn'
    $con | Should -Match '\} finally \{\s+if \(\$awake\) \{ \[void\]\(Set-GmsaKeepAwake -Off\)'
    $con | Should -Match 'Get-GmsaSessionRisks'
  }
  It 'does not fail where Windows power requests are not available' {
    { Set-GmsaKeepAwake -Display 6>$null; Set-GmsaKeepAwake -Off 6>$null } | Should -Not -Throw
    @(Get-GmsaSessionRisks).Count | Should -BeGreaterOrEqual 0
  }
}

Describe 'email notifications' {
  BeforeEach { Stop-GmsaNotify; $env:NO_COLOR = '1' }
  AfterEach { Stop-GmsaNotify }
  It 'is off without the file, off when Enabled is false, off when a setting is missing' {
    $w = New-TestWork
    Start-GmsaNotify -WorkDir $w 6>$null | Should -BeFalse
    [IO.File]::WriteAllText((Join-Path $w 'gmsactl-notify.psd1'), (Get-GmsaNotifySampleText))
    Start-GmsaNotify -WorkDir $w 6>$null | Should -BeFalse
    [IO.File]::WriteAllText((Join-Path $w 'gmsactl-notify.psd1'), ((Get-GmsaNotifySampleText) -replace '\$false', '$true' -replace "SmtpServer\s*=\s*'[^']*'", "SmtpServer = ''"))
    Start-GmsaNotify -WorkDir $w 6>$null | Should -BeFalse
    Test-GmsaNotifyOn | Should -BeFalse
  }
  It 'the shipped sample matches the one notify writes, is ASCII and disabled' {
    $f = Join-Path $PSScriptRoot '..\samples\gmsactl-notify.psd1'
    ((Get-Content -Raw $f) -replace "`r", '').Trim() | Should -Be ((Get-GmsaNotifySampleText) -replace "`r", '').Trim()
    (Import-PowerShellDataFile $f).Enabled | Should -BeFalse
    [Text.Encoding]::UTF8.GetBytes((Get-Content -Raw $f)) | Where-Object { $_ -gt 127 } | Should -BeNullOrEmpty
  }
  It 'sends at most one email per interval: later ones, failures included, are held and sent as one' {
    $w = New-TestWork
    [IO.File]::WriteAllText((Join-Path $w 'gmsactl-notify.psd1'), ((Get-GmsaNotifySampleText) -replace '\$false', '$true'))
    $script:mail = [Collections.ArrayList]::new(); $script:now = [datetime]'2026-11-30 10:00'
    Start-GmsaNotify -WorkDir $w -ManagementServer 'ms01.corp.example' -Sender { param($m) [void]$script:mail.Add($m) } -Clock { $script:now } 6>$null | Should -BeTrue
    Add-GmsaNotice -Level warn -Label 'wave 1' -Event 'start' -Lines @('a')
    $script:mail.Count | Should -Be 1
    $script:mail[0].Subject | Should -Be "$([char]::ConvertFromUtf32(0x26A0) + [char]0xFE0F) MS01 - gMSA - wave 1 - start"
    $script:now = $script:now.AddMinutes(4); Add-GmsaNotice -Level ok -Label 'wave 1' -Event 'complete' -Lines @('b')
    $script:now = $script:now.AddMinutes(1); Add-GmsaNotice -Level warn -Label 'wave 2' -Event 'start' -Lines @('c')
    Invoke-GmsaNotifyTick
    $script:mail.Count | Should -Be 1
    $script:now = $script:now.AddMinutes(6); Invoke-GmsaNotifyTick
    $script:mail.Count | Should -Be 2
    $script:mail[1].Subject | Should -Match 'wave 1, wave 2 - complete, start \(2 updates\)$'
    $script:mail[1].Body | Should -Match '(?s)b.*c'
    # a failure is held too (a network outage fails many hosts in seconds -- one email, not a burst)
    $script:now = $script:now.AddMinutes(1); Send-GmsaNoticeFail -Label 'wave 3' -Computer 'rec09.corp.example' -Reason 'Recording Server is Stopped'
    Send-GmsaNoticeFail -Label 'wave 3' -Computer 'rec10.corp.example' -Reason 'Recording Server is Stopped'
    $script:mail.Count | Should -Be 2
    $script:now = $script:now.AddMinutes(10); Invoke-GmsaNotifyTick
    $script:mail.Count | Should -Be 3
    $script:mail[2].Subject | Should -Be "$([char]::ConvertFromUtf32(0x274C)) MS01 - gMSA - wave 3 - FAILED REC09, FAILED REC10 (2 updates)"
    $script:mail[2].Body | Should -Match 'BodyPrepend|gMSA conversion of the Milestone servers'
    # the final email is never held, and carries what is
    $script:now = $script:now.AddMinutes(1); Send-GmsaNoticeFail -Label 'wave 4' -Computer 'rec41.corp.example' -Reason 'x'
    $script:mail.Count | Should -Be 3
    Send-GmsaNoticeComplete -Result ([pscustomobject]@{ ok = 1; nochange = 0; skipped = 0; failed = 1 }) -Outcome @{}
    $script:mail.Count | Should -Be 4
    $script:mail[3].Body | Should -Match 'REC41'
  }
  It 'apply: a start email per wave (hosts one per line, estimate, cover), a complete email per wave, a failure, the verify matrix and the final email' {
    $f = Get-Fleet; $w = New-TestWork; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [IO.File]::WriteAllText((Join-Path $w 'gmsactl-notify.psd1'), ((Get-GmsaNotifySampleText) -replace '\$false', '$true' -replace 'MinIntervalMinutes = 10', 'MinIntervalMinutes = 0'))
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv -AllowRecordingGap
    $orig = $p.RecService
    $p.RecService = { param($c, $a) if ($a -eq 'Start' -and $c -match 'REC12') { return $false }; & $orig $c $a }.GetNewClosure()
    $script:mail = [Collections.ArrayList]::new()
    Start-GmsaNotify -WorkDir $w -ManagementServer $f.ManagementServer -Provider $p -Sender { param($m) [void]$script:mail.Add($m) } 6>$null | Should -BeTrue
    $r = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    Send-GmsaNoticeComplete -Result $r -Outcome $script:GmsaLastOutcome
    $subj = @($script:mail | ForEach-Object { $_.Subject })
    $waves = @($plan.Steps | Where-Object { $_.Kind -eq 'convert-wave' })
    @($subj | Where-Object { $_ -match ' - wave \S+( batch \d+ of \d+)? - start$' }).Count | Should -BeGreaterOrEqual 1
    $first = $script:mail | Where-Object { $_.Subject -match ' - wave .* - start$' } | Select-Object -First 1
    $first.Body | Should -Match '(?m)^REC1\d\r?$'
    $first.Body | Should -Not -Match '\.example'
    $first.Body | Should -Match 'Estimated time stopped: about 20 minute'
    $first.Body | Should -Match 'Failover: (WITH FAILOVER|NO FAILOVER)'
    @($subj | Where-Object { $_ -match ' - wave .* - complete$' }).Count | Should -BeGreaterOrEqual 1
    @($subj | Where-Object { $_ -match "^$([char]::ConvertFromUtf32(0x274C)) .*FAILED REC12" }).Count | Should -Be 1
    @($subj | Where-Object { $_ -match ' - phase 4 failover recorders - start$' }).Count | Should -Be 1
    @($subj | Where-Object { $_ -match ' - verify - summary$' }).Count | Should -Be 0   # verify waits for the failed wave
    $script:mail[-1].Subject | Should -Match "^$([char]::ConvertFromUtf32(0x274C)) MS10 - gMSA - apply - complete$"
    # a later wave's estimate is this run's own timing, not the default
    @($script:mail | Where-Object { $_.Body -match 'average of \d+ earlier group' }).Count | Should -BeGreaterOrEqual 1
    # nothing that apply prints was lost: no email failed
    $script:mail | Where-Object { $_.Subject -match 'NOT-SENT' } | Should -BeNullOrEmpty
  }
  It 'a clean apply: the verify summary is a pass/fail matrix that names only failed or unverified hosts' {
    $f = Get-Fleet; $w = New-TestWork; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [IO.File]::WriteAllText((Join-Path $w 'gmsactl-notify.psd1'), ((Get-GmsaNotifySampleText) -replace '\$false', '$true' -replace 'MinIntervalMinutes = 10', 'MinIntervalMinutes = 0'))
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $plan = New-GmsaPlan -Inventory $inv -AllowRecordingGap
    $script:mail = [Collections.ArrayList]::new()
    Start-GmsaNotify -WorkDir $w -ManagementServer $f.ManagementServer -Provider $p -Sender { param($x) [void]$script:mail.Add($x) } 6>$null | Should -BeTrue
    $r = Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null
    Send-GmsaNoticeComplete -Result $r -Outcome $script:GmsaLastOutcome
    $ver = @($script:mail | Where-Object { $_.Subject -match ' - verify - summary$' })
    $ver.Count | Should -Be 1
    $ver[0].Body | Should -Match '(?m)^Role\s+Pass\s+Fail\s+Unverified\s+Not converted\s+Total'
    $ver[0].Body | Should -Match '(?m)^Recording Server\s+\d+\s+0\s+0\s+\d+\s+\d+'
    $ver[0].Body | Should -Match '(?m)^Failover recorder\s+\d+'
    $ver[0].Body | Should -Match '(?m)^Mobile Server\s+0\s+0\s+0\s+0\s+0'
    $ver[0].Body | Should -Not -Match 'REC11'                       # passing hosts are not listed
    $script:mail[-1].Subject | Should -Be "$([char]::ConvertFromUtf32(0x2705)) MS10 - gMSA - apply - complete"
    Test-GmsaNotifyOn | Should -BeFalse                                    # the final email ends notifications for the run
  }
  It 'the Mobile Server step: start (no failover, estimate) and complete emails' {
    $f = Get-Fleet; $m = @($f.Hosts | Where-Object { $_.Host -eq 'MS10' })[0]
    $m.Services = @($m.Services) + @([pscustomobject]@{ Name = 'MobSvc'; DisplayName = 'Milestone XProtect Mobile Server'; StartName = 'EXAMPLE\svc-rec-01'; State = 'Running' })
    $w = New-TestWork; $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [IO.File]::WriteAllText((Join-Path $w 'gmsactl-notify.psd1'), ((Get-GmsaNotifySampleText) -replace '\$false', '$true' -replace 'MinIntervalMinutes = 10', 'MinIntervalMinutes = 0'))
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $set = Read-GmsaSettings $w $f.ManagementServer; $set.NetSvc = @('MS10/Mobile Server'); Save-GmsaSettings $w $f.ManagementServer $set
    $plan = @(Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null)[-1]
    $script:mail = [Collections.ArrayList]::new()
    Start-GmsaNotify -WorkDir $w -ManagementServer $f.ManagementServer -Provider $p -Sender { param($x) [void]$script:mail.Add($x) } 6>$null | Should -BeTrue
    [void](Invoke-GmsaApply -Provider $p -Plan $plan -Inventory $inv -WorkDir $w -Yes -SettleSec 0 6>$null)
    $s = $script:mail | Where-Object { $_.Subject -match ' - phase 6 Mobile Server MS10 - start$' }
    @($s).Count | Should -Be 1
    $s.Body | Should -Match 'Estimated time stopped: about 2 minute'
    $s.Body | Should -Match 'NO FAILOVER'
    @($script:mail | Where-Object { $_.Subject -match '^\S+ MS10 - gMSA - phase 6 Mobile Server MS10 - complete$' }).Count | Should -Be 1
  }
}

Describe 'speed and several windows' {
  BeforeEach { $env:NO_COLOR = '1' }
  It 'reads the Milestone roles once per run, keeps members it adds, and reads afresh after a reset' {
    . (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $global:gtreads = 0; $global:gtroleObjs = @([pscustomobject]@{ Name = 'Administrators'; RoleType = 'AdminRole' }, [pscustomobject]@{ Name = 'Operators'; RoleType = 'UserDefined' })
    $global:gtmembers = @{ 'Administrators' = @([pscustomobject]@{ Sid = 'S-1-5-21-1-500' }); 'Operators' = @() }
    function global:Get-VmsRole { $global:gtreads++; $global:gtroleObjs }
    function global:Get-VmsRoleMember { param($Role) $global:gtmembers[$Role.Name] }
    function global:New-VmsRole { param($Name, $Description) $r = [pscustomobject]@{ Name = $Name; RoleType = 'UserDefined' }; $global:gtmembers[$Name] = @(); $global:gtroleObjs += $r; $r }
    function global:Set-VmsRole { param($Role, [switch]$AllowSmartClientLogOn, [switch]$AllowMobileClientLogOn, [switch]$AllowWebClientLogOn) }
    function global:Get-VmsRoleOverallSecurity { param($Role, $SecurityNamespace) @{ CONNECT = 'Allow'; SecurityNamespace = 'x'; Role = 'r'; DisplayName = 'd' } }
    function global:Add-VmsRoleMember { param($Role, $Sid) $global:gtmembers[$Role.Name] += [pscustomobject]@{ Sid = $Sid } }
    try {
      $script:LiveConnectedTo = 'ms01'; $script:LiveRoleIndex = $null
      foreach ($i in 1..5) { $l = @(Grant-GmsaLiveServiceRole -RoleName 'Failover Server service' -Perms @('CONNECT') -Description 'd' -Name "CORP\fo$i$" -Sid "S-1-5-21-1-$i" -Who 'Failover Server')
                             ($l -join ';') | Should -Match "fo$i\$ added to role" }
      $global:gtreads | Should -Be 1
      (Get-GmsaLiveRoleState 'S-1-5-21-1-3' 'Failover Server service').InRole | Should -BeTrue
      (Get-GmsaLiveRoleState 'S-1-5-21-1-500' 'Failover Server service').Admin | Should -Be @('Administrators')
      @(Grant-GmsaLiveServiceRole -RoleName 'Failover Server service' -Perms @('CONNECT') -Description 'd' -Name 'CORP\fo1$' -Sid 'S-1-5-21-1-1' -Who 'x') -join ';' | Should -Match 'already in role'
      $global:gtreads | Should -Be 1
      $script:LiveRoleIndex = $null; (Get-GmsaLiveRoleState 'S-1-5-21-1-4' 'Failover Server service').InRole | Should -BeTrue
      $global:gtreads | Should -Be 2
    } finally { foreach ($f in 'Get-VmsRole', 'Get-VmsRoleMember', 'New-VmsRole', 'Set-VmsRole', 'Get-VmsRoleOverallSecurity', 'Add-VmsRoleMember') { Remove-Item "function:global:$f" -ErrorAction SilentlyContinue } }
  }
  It 'the failover batch reads each service state once (memo provider)' {
    $script:n = 0
    $p = @{ ServiceState = { param($c, $n) $script:n++; 'Running' }; Other = 1 }
    $m = New-GmsaStateMemo $p
    foreach ($i in 1..5) { & $m.Provider.ServiceState 'rec01.corp.example' 'Milestone XProtect Recording Server' | Should -Be 'Running' }
    & $m.Provider.ServiceState 'REC01' 'Milestone XProtect Recording Server' | Out-Null
    & $m.Provider.ServiceState 'rec02' 'Milestone XProtect Recording Server' | Out-Null
    $script:n | Should -Be 2
    $m.Cache.Count | Should -Be 2
    $m.Provider.Other | Should -Be 1
    $p.ServiceState | Should -Not -Be $m.Provider.ServiceState   # the caller's provider is untouched
  }
  It 'marks a running apply, refuses a second one for the same server, and lists a run that did not end' {
    $w = New-TestWork
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w 'MS01') -Op 'apply' -Argv @('apply'))
    Write-GmsaIntent 'wave:3' 'MS01' 'convert-wave'
    Enter-GmsaRunMarker -WorkDir $w -Key 'MS01' -ManagementServer 'ms01.corp.example' -Op 'apply'
    Test-Path (Get-GmsaRunMarkerPath $w 'MS01') | Should -BeTrue
    { Enter-GmsaRunMarker -WorkDir $w -Key 'MS01' -ManagementServer 'ms01.corp.example' -Op 'apply' } | Should -Throw '*already being worked on in another gmsactl window*'
    @(Get-GmsaUnfinishedRuns $w).Count | Should -Be 0   # alive: not offered
    # the process is gone (window closed): the marker stays and is offered at the next launch
    $m = Get-Content -Raw (Get-GmsaRunMarkerPath $w 'MS01') | ConvertFrom-Json; $m.pid = 999999
    [IO.File]::WriteAllText((Get-GmsaRunMarkerPath $w 'MS01'), ($m | ConvertTo-Json -Compress))
    $u = @(Get-GmsaUnfinishedRuns $w)
    $u.Count | Should -Be 1
    $u[0].ManagementServer | Should -Be 'ms01.corp.example'
    $u[0].LastStep | Should -Match '^wave:3 started at \d\d:\d\d$'
    # resuming takes it over; a clean end removes it
    Enter-GmsaRunMarker -WorkDir $w -Key 'MS01' -ManagementServer 'ms01.corp.example' -Op 'apply' 6>$null
    Exit-GmsaRunMarker
    Test-Path (Get-GmsaRunMarkerPath $w 'MS01') | Should -BeFalse
  }
  It 'PAUSE / STOP act on every window; PAUSE-server / STOP-server on that server only' {
    $w = New-TestWork; $d = Get-GmsaLogDir $w
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w 'MS01') -Op 'apply' -Argv @('apply'))
    Test-GmsaStop $w | Should -BeFalse
    New-Item -ItemType File (Join-Path $d 'STOP-ms03') | Out-Null
    Test-GmsaStop $w | Should -BeFalse
    New-Item -ItemType File (Join-Path $d 'STOP-ms01') | Out-Null
    Test-GmsaStop $w | Should -BeTrue
    Remove-Item (Join-Path $d 'STOP-ms01'); New-Item -ItemType File (Join-Path $d 'STOP') | Out-Null
    Test-GmsaStop $w | Should -BeTrue
  }
  It 'merges the shared status CSV under the lock and leaves no temporary file' {
    $w = New-TestWork; $p = Join-Path $w 's.csv'
    [void](Save-GmsaStatusRows -Path $p -Columns @('ManagementServer', 'Server', 'Result') -Key @('ManagementServer', 'Server') -Rows @([pscustomobject]@{ ManagementServer = 'MS01'; Server = 'R1'; Result = 'PASS' }) -SortBy @('Server'))
    [void](Save-GmsaStatusRows -Path $p -Columns @('ManagementServer', 'Server', 'Result') -Key @('ManagementServer', 'Server') -Rows @([pscustomobject]@{ ManagementServer = 'MS03'; Server = 'R9'; Result = 'FAIL' }) -SortBy @('Server'))
    @(Import-Csv $p).Count | Should -Be 2
    @(Get-ChildItem $w -Filter '*.tmp').Count | Should -Be 0
  }
  It 'QuickEdit handling never throws where there is no Windows console' {
    { $m = Disable-GmsaQuickEdit; Restore-GmsaQuickEdit $m } | Should -Not -Throw
  }
}

Describe 'ntlm: Kerberos or NTLM fallback to the Management Server, and why' {
  BeforeAll {
    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-12-01T00:00:00', 'Utc')
    $script:Lg = { param($pkg, $user, $n, $ip = '10.1.2.3', $ws = '-', $lm = '-', $dom = 'EXAMPLE', $kind = 'logon', $st = '')
      [pscustomobject]@{ Kind = $kind; Pkg = $pkg; Lm = $lm; Domain = $dom; User = $user; Ip = $ip; Ws = $ws; Status = $st; Count = $n; LastUtc = $T0.AddHours(5).ToString('o') } }
  }
  It 'FAIL when a domain account logs on with NTLM; anonymous and local logons do not count; NTLM V1 is called out' {
    $f = New-GmsaAuthFacts @{ Host = 'MS1'; SinceUtc = $T0.ToString('o'); UntilUtc = $T0.AddDays(1).ToString('o'); SecOldestUtc = $T0.AddDays(-30).ToString('o')
      Logons = @((& $Lg 'Kerberos' 'sarec1$' 50), (& $Lg 'NTLM' 'jdoe' 7 '10.9.9.9' '-' 'NTLM V2'), (& $Lg 'NTLM' 'old' 2 '-' 'WS-12' 'NTLM V1'),
                 (& $Lg 'NTLM' 'ANONYMOUS LOGON' 99 '10.1.1.1' '-' '-' 'NT AUTHORITY'), (& $Lg 'NTLM' 'localadmin' 3 '10.1.1.1' '-' 'NTLM V2' 'MS1')) }
    $r = Get-GmsaNtlmFindings -Facts $f -Server 'MS1' -SinceUtc $T0
    $r.Verdict | Should -Be 'FAIL'
    $r.Kerberos | Should -Be 50; $r.Ntlm | Should -Be 9; $r.NtlmV1 | Should -Be 2
    ($r.Rows | Where-Object Check -eq 'NTLM fallback' | ForEach-Object Detail) -join ' ' | Should -Match '7 network logon\(s\) by EXAMPLE\\jdoe from 10\.9\.9\.9 used NTLM \(NTLM V2\)'
    ($r.Rows | Where-Object Check -eq 'not counted').Detail | Should -Match '99 anonymous.*3 by local'
    $r.NtlmSources | Should -Contain 'WS-12'
  }
  It 'PASS with Kerberos only; NOT PROVEN with no activity; a short log is said and the PASS is qualified' {
    $f = New-GmsaAuthFacts @{ Host = 'MS1'; SinceUtc = $T0.ToString('o'); SecOldestUtc = $T0.AddDays(-3).ToString('o'); Logons = @((& $Lg 'Kerberos' 'jdoe' 4)) }
    (Get-GmsaNtlmFindings -Facts $f -Server 'MS1' -SinceUtc $T0).Verdict | Should -Be 'PASS'
    (Get-GmsaNtlmFindings -Facts (New-GmsaAuthFacts @{ Host = 'MS1'; SinceUtc = $T0.ToString('o') }) -Server 'MS1' -SinceUtc $T0).Verdict | Should -Be 'NOT PROVEN'
    $f.SecOldestUtc = $T0.AddDays(2).ToString('o')
    $r = Get-GmsaNtlmFindings -Facts $f -Server 'MS1' -SinceUtc $T0
    $r.Verdict | Should -Be 'PASS (PART OF THE WINDOW)'
    ($r.Rows | Where-Object Check -eq 'log coverage').Detail | Should -Match 'collector task'
  }
  It 'Kerberos client errors fail the audit and are explained' {
    $f = New-GmsaAuthFacts @{ Host = 'MS1'; SinceUtc = $T0.ToString('o'); Logons = @((& $Lg 'Kerberos' 'jdoe' 4)); Krb = @([pscustomobject]@{ Id = 4; Code = 'KRB_AP_ERR_MODIFIED'; Count = 6; LastUtc = $T0.AddHours(1).ToString('o'); Sample = 'The Kerberos client received a KRB_AP_ERR_MODIFIED error from the server ms1$.' }) }
    $r = Get-GmsaNtlmFindings -Facts $f -Server 'MS1' -SinceUtc $T0
    $r.Verdict | Should -Be 'FAIL'
    ($r.Rows | Where-Object Check -eq 'Kerberos errors').Detail | Should -Match 'SPN is on the wrong account'
    Get-GmsaKrbErrorHint 'klist failed with 0xc000018b' | Should -Match 'no account holds that SPN'
    Get-GmsaKrbErrorHint '0xc000005e' | Should -Match '^network'
    Get-GmsaKrbErrorHint 'KRB_AP_ERR_SKEW' | Should -Match '^clock'
  }
  It 'reads the IDP log as XProtect writes it: a failed Windows grant answered by a success is not a failure, one that is not answered is; Kerberos lines and stack lines are counted' {
    $d = Join-Path (New-TestWork) 'Logs'; New-Item -ItemType Directory (Join-Path $d 'Archive') -Force | Out-Null
    $g = '"ClientId":"GrantValidatorClient", "ClientName":"GrantValidatorClient", "GrantType":"windows_credentials", "Scopes":"managementserver"'
    @("2026-12-01 01:00:00.100-05:00 [     7] ERROR      - Invalid extension grant {""error"":""invalid_client""}, details: {$g}",
      "2026-12-01 01:00:00.300-05:00 [     7] INFO       - Token request validation success, {$g}",
      "2026-12-01 02:00:00.000-05:00 [     7] ERROR      - Invalid extension grant {""error"":""invalid_client""}, details: {$g}",
      "2026-12-01 03:00:00.000-05:00 [     9] ERROR      - Windows authentication failed: Kerberos ticket could not be decrypted, falling back to NTLM",
      "   at System.Net.NegotiateStream.AuthenticateAsServer(KRB_AP_ERR_MODIFIED)",
      "2026-11-01 03:00:00.000-05:00 [     9] ERROR      - Kerberos outside the window") | Set-Content (Join-Path $d 'idp.log')
    $f = & $script:GmsaAuthFactsScript $T0 $T0.AddDays(1) $d $script:GmsaIdpPattern 1000
    $f.Idp.Error | Should -BeNullOrEmpty
    $f.Idp.WinOk | Should -Be 1; $f.Idp.WinFail | Should -Be 2; $f.Idp.WinUnrecovered | Should -Be 1
    @($f.Idp.Matches).Count | Should -Be 2
    ($f.Idp.Matches | Where-Object Level -eq 'ERROR').Sample | Should -Match 'falling back to NTLM'
    ($f.Idp.Matches | Where-Object Level -eq 'TEXT').Shape | Should -Match '^\(continued\)'
    $f.UntilUtc | Should -BeOfType [string]
  }
  It 'knows which account opens HTTP tickets and judges the HTTP SPNs of every name against it' {
    $iis = [pscustomobject]@{ App = '/IDP'; Pool = 'VideoOS IDP AppPool'; PoolIdentity = 'SpecificUser'; PoolUser = 'EXAMPLE\svc-ms'; Kernel = $true; AppPoolCreds = $false }
    (Get-GmsaHttpTicketAccount $iis 'MS1').Account | Should -Be 'MS1$'
    $iis.AppPoolCreds = $true; (Get-GmsaHttpTicketAccount $iis 'MS1').Account | Should -Be 'svc-ms'
    $o = @{ 'http/ms1.example.local' = @('svc-ms'); 'host/ms1.example.local' = @('MS1$'); 'host/ms1' = @('MS1$'); 'http/vms' = @('a', 'b') }
    (Get-GmsaHttpSpnRows -Server MS1 -Name 'ms1.example.local' -TicketAccount 'MS1$' -Owners $o).Detail | Should -Match 'is on svc-ms, but MS1\$ opens.*KRB_AP_ERR_MODIFIED.*or remove it'
    (Get-GmsaHttpSpnRows -Server MS1 -Name 'ms1' -TicketAccount 'MS1$' -Owners $o).Result | Should -Be 'OK'
    (Get-GmsaHttpSpnRows -Server MS1 -Name 'vms' -TicketAccount 'MS1$' -Owners $o).Detail | Should -Match 'on 2 accounts'
    (Get-GmsaHttpSpnRows -Server MS1 -Name 'alias' -TicketAccount 'MS1$' -Owners $o).Detail | Should -Match 'no account holds HTTP/alias'
    (Get-GmsaHttpSpnRows -Server MS1 -Name '10.0.0.5' -TicketAccount 'MS1$' -Owners $o -UsedBy '2 recorder(s)').Detail | Should -Match 'address 10\.0\.0\.5 \(used by 2 recorder'
  }
  It 'sums the collector hours and the live read, also after a JSON round trip' {
    $h1 = New-GmsaAuthFacts @{ Host = 'MS1'; SinceUtc = $T0.ToString('o'); UntilUtc = $T0.AddHours(1).ToString('o'); Logons = @((& $Lg 'NTLM' 'jdoe' 2)) }
    $h1 = $h1 | ConvertTo-Json -Depth 6 -Compress | ConvertFrom-Json
    $live = New-GmsaAuthFacts @{ Host = 'MS1'; SinceUtc = $T0.AddHours(1).ToString('o'); UntilUtc = $T0.AddHours(2).ToString('o'); Logons = @((& $Lg 'NTLM' 'jdoe' 3), (& $Lg 'Kerberos' 'x' 1)) }
    $m = Merge-GmsaAuthFacts @($live, $h1)
    @($m.Logons | Where-Object Pkg -eq 'NTLM')[0].Count | Should -Be 5
    $m.SinceUtc | Should -Be $T0
    (Get-GmsaNtlmFindings -Facts $m -Server 'MS1' -SinceUtc $T0).Ntlm | Should -Be 5
  }
  It 'audits the Management Server since the last gmsactl change, offers nothing unattended, and the troubleshooting finds the SPN, the address and the client' {
    $R = Invoke-Rehearsal (Get-Fleet)
    $now = [DateTime]::UtcNow.AddHours(3)
    $R.State.AuthFacts['MS10'] = New-GmsaAuthFacts @{ Host = 'MS10'; Fqdn = 'ms10.example.local'; SinceUtc = [DateTime]::UtcNow.AddDays(-1).ToString('o'); UntilUtc = $now.ToString('o')
      SecOldestUtc = [DateTime]::UtcNow.AddDays(-20).ToString('o'); Logons = @((& $Lg 'NTLM' 'sarec01$' 40 '-' 'REC11' 'NTLM V2'), (& $Lg 'NTLM' 'jdoe' 3 '-' 'WS-77' 'NTLM V2'))
      Iis = @([pscustomobject]@{ App = '/IDP'; Site = 'Default Web Site'; Enabled = $true; Kernel = $true; AppPoolCreds = $false; Providers = 'Negotiate,NTLM'; Pool = 'VideoOS IDP AppPool'; PoolIdentity = 'SpecificUser'; PoolUser = 'EXAMPLE\svc-ms' }) }
    $R.State.Spns['http/ms10.example.local'] = @('svc-ms'); $R.State.Spns['host/ms10'] = @('MS10$')
    $R.State.ClientCfg['REC11'] = @('ms10.example.local'); $R.State.ClientCfg['REC12'] = @('10.0.0.5')
    $R.State.ClientTests['REC11'] = [pscustomobject]@{ Host = 'REC11'; Dc = 'dc01.example.local'; DcError = ''; Port88 = $true; OffsetSec = 0.2; Resolve = @()
      Tests = @([pscustomobject]@{ Spn = 'HTTP/ms10.example.local'; Ok = $true; Enc = 'AES-256-CTS-HMAC-SHA1-96'; Code = ''; Text = '' }) }
    $res = Invoke-GmsaNtlmAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work -Troubleshoot -NowUtc $now 6>$null
    $res.Verdicts['MS10'] | Should -Be 'FAIL'
    $res.Open | Should -Be 1
    $chg = Get-GmsaLastAuthChange (Read-GmsaJournal (Get-GmsaJournalPath $R.Work $R.Plan.ManagementServer))
    @($R.State.AuthReads)[0] | Should -Be "MS10 $(Format-GmsaUtc $chg)"
    $t = @($res.Rows | Where-Object Check -like 'troubleshoot*')
    ($t | Where-Object { $_.Check -eq 'troubleshoot: HTTP SPN' -and $_.Source -eq 'ms10.example.local' }).Detail | Should -Match 'on svc-ms, but MS10\$ opens'
    ($t | Where-Object { $_.Source -eq '10.0.0.5' }).Detail | Should -Match 'used by 1 recorder\(s\): REC12'
    ($t | Where-Object Check -eq 'troubleshoot: client ticket').Detail | Should -Match 'REC11 got a ticket.*the server does not accept the ticket'
    ($t | Where-Object Check -eq 'troubleshoot: workstations').Source | Should -Be 'WS-77'
    @($R.State.History) | Should -Contain 'krbtest REC11'
    @($R.State.History | Where-Object { $_ -like 'collector *' }) | Should -BeNullOrEmpty
    (Import-Csv (Join-Path $R.Work 'gmsactl-logs\gmsactl-ntlm-MS10.csv') | Where-Object Check -eq 'verdict').Result | Should -Be 'FAIL'
    $h = @(Import-Csv (Join-Path $R.Work 'gmsactl-logs\gmsactl-ntlm-history.csv')); $h[-1].Ntlm | Should -Be 43; $h[-1].Verdict | Should -Be 'FAIL'
  }
  It 'installs and removes the collector when asked, and reads its hours before the live log' {
    $R = Invoke-Rehearsal (Get-Fleet)
    $res = Invoke-GmsaNtlmAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work -Collector Install 6>$null
    @($R.State.History) | Should -Contain 'collector Install MS10'
    $R.State.Collector['MS10'].Content | Should -Match 'GrantType'
    $R.State.Collector['MS10'].Content | Should -Match "C:\\ProgramData\\gmsactl\\auth-audit"
    $last = [DateTime]::UtcNow.AddMinutes(2)   # after the rehearsal's changes
    $R.State.Collector['MS10'].Facts = @((New-GmsaAuthFacts @{ Host = 'MS10'; SinceUtc = $last.AddHours(-1).ToString('o'); UntilUtc = $last.ToString('o'); Logons = @((& $Lg 'Kerberos' 'jdoe' 9)) }))
    $R.State.AuthReads.Clear()
    $res = Invoke-GmsaNtlmAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work 6>$null
    @($R.State.AuthReads)[0] | Should -Be "MS10 $(Format-GmsaUtc $last)"
    $res.Verdicts['MS10'] | Should -Be 'PASS'
    [void](Invoke-GmsaNtlmAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work -Collector Remove 6>$null)
    @($R.State.History) | Should -Contain 'collector Remove MS10'
    (Get-Content -Raw (Get-GmsaJournalPath $R.Work $R.Plan.ManagementServer)) | Should -Match 'remove the auth-audit collector task'
    $live = Get-Content -Raw (Join-Path $PSScriptRoot '..\lib\Provider.Live.ps1')
    $live | Should -Match "SetAccessRuleProtection\(\`$true, \`$false\)"
    $live | Should -Match "SetOwner\(\(New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'\)\)"
    $live | Should -Match 'klist.exe -li 0x3e7 get \$spn'
  }
  It 'the support bundle sanitizer learns the NTLM sources and accounts from the ntlm report' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    [pscustomobject]@{ ManagementServer = 'MS1'; Server = 'MS1'; Check = 'NTLM fallback'; Result = 'FAIL'; Account = 'CORPX\jdoe7'; Source = 'WSX-77'; Count = '3'; LastUtc = ''; Detail = 'x'; WindowUtc = ''; LastUpdateUtc = '' } | Export-Csv (Join-Path $ld 'gmsactl-ntlm-MS1.csv') -NoTypeInformation
    $S = Get-GmsaKnownIdentifiers -LogDir $ld
    ConvertTo-GmsaSanitized $S '3 network logon(s) by CORPX\jdoe7 from WSX-77 used NTLM' | Should -Not -Match '(?i)jdoe7|WSX-77'
  }
  It 'is on the menu and on the command line' {
    $con = Get-Content -Raw (Join-Path $PSScriptRoot '..\gmsactl.ps1')
    $con | Should -Match "'18' = 'ntlm'"
    $con | Should -Match "'notify','ntlm'\)\]"
    $con | Should -Match 'Invoke-GmsaNtlmAudit'
    (Get-Content -Raw (Join-Path $PSScriptRoot '..\New-GmsactlBundle.ps1')) | Should -Match 'Test-KerberosToMilestone.ps1'
  }
}

Describe 'aliases: other names of the servers get SPNs, ntlm judges a CNAME by its target and offers the fix' {
  BeforeAll {
    # a dnsRecord value as AD stores it: 24-byte header, then the data
    $script:DnsRec = { param([int]$type, [byte[]]$data)
      $h = New-Object byte[] 24; [BitConverter]::GetBytes([uint16]$data.Length).CopyTo($h, 0); [BitConverter]::GetBytes([uint16]$type).CopyTo($h, 2); $h[4] = 5; $h[5] = 0xF0
      [byte[]]($h + $data) }
    $script:CnameData = { param([string]$name) $labels = $name.Split('.'); $b = New-Object Collections.Generic.List[byte]; $b.Add(0); $b.Add([byte]$labels.Count)
      foreach ($l in $labels) { $b.Add([byte]$l.Length); $b.AddRange([Text.Encoding]::ASCII.GetBytes($l)) }; $b.Add(0); $b[0] = [byte]($b.Count - 1); [byte[]]$b.ToArray() }
    $script:Zone = @(
      [pscustomobject]@{ Name = 'ms10.example.local'; Type = 'A'; Data = '10.0.0.10' },
      [pscustomobject]@{ Name = 'rec11.example.local'; Type = 'A'; Data = '10.0.0.21' },
      [pscustomobject]@{ Name = 'vms.example.local'; Type = 'CNAME'; Data = 'ms10.example.local' },
      [pscustomobject]@{ Name = 'video.example.local'; Type = 'CNAME'; Data = 'vms.example.local' },
      [pscustomobject]@{ Name = 'vms-a.example.local'; Type = 'A'; Data = '10.0.0.10' },
      [pscustomobject]@{ Name = 'rec1.example.local'; Type = 'CNAME'; Data = 'rec11' },
      [pscustomobject]@{ Name = 'printer.example.local'; Type = 'A'; Data = '10.0.0.99' },
      [pscustomobject]@{ Name = 'web.example.local'; Type = 'CNAME'; Data = 'printer.example.local' })
  }
  It 'reads A and CNAME records as AD stores them, and nothing else' {
    $a = ConvertFrom-GmsaDnsRecord (& $DnsRec 1 ([byte[]](10, 0, 0, 10)))
    $a.Type | Should -Be 'A'; $a.Data | Should -Be '10.0.0.10'
    $c = ConvertFrom-GmsaDnsRecord (& $DnsRec 5 (& $CnameData 'MS10.example.local'))
    $c.Type | Should -Be 'CNAME'; $c.Data | Should -Be 'ms10.example.local'
    ConvertFrom-GmsaDnsRecord (& $DnsRec 6 ([byte[]](1, 2, 3, 4))) | Should -BeNullOrEmpty
    ConvertFrom-GmsaDnsRecord ([byte[]](1, 2)) | Should -BeNullOrEmpty
  }
  It 'finds CNAMEs (through a chain) and second A records of the servers, not of other hosts' {
    $hosts = @([pscustomobject]@{ Host = 'MS10'; Fqdn = 'ms10.example.local' }, [pscustomobject]@{ Host = 'REC11'; Fqdn = '' })
    $al = @(Get-GmsaDnsAliases -Records $Zone -Hosts $hosts -DnsDomain 'example.local')
    @($al | Where-Object Host -eq 'ms10' | ForEach-Object { "$($_.Name)/$($_.Kind)" } | Sort-Object) | Should -Be @('video.example.local/CNAME', 'vms-a.example.local/A', 'vms.example.local/CNAME')
    ($al | Where-Object Host -eq 'rec11').Name | Should -Be 'rec1.example.local'
    @($al | Where-Object Name -match 'printer|web') | Should -BeNullOrEmpty
  }
  It 'discover marks the names the recorders use as in use, keeps -AliasName, and the plan registers their SPNs on the right accounts' {
    $work = New-TestWork
    $set = Read-GmsaSettings $work 'MS10'; $set.AliasNames = @('rec1.example.local=REC11'); Save-GmsaSettings $work 'MS10' $set
    $R = Invoke-Rehearsal (Get-Fleet) -Work $work -Setup { param($st) $st.DnsRecs = $Zone; $st.ClientCfg['REC11'] = @('vms-a.example.local'); $st.ClientCfg['REC12'] = @('ms10.example.local') }
    $ms = $R.Inventory.Hosts | Where-Object Host -eq 'MS10'
    ($ms.Aliases | Where-Object Name -eq 'vms-a.example.local').InUse | Should -BeTrue
    ($ms.Aliases | Where-Object Name -eq 'vms-a.example.local').UsedBy | Should -Be @('REC11')
    ($ms.Aliases | Where-Object Name -eq 'vms.example.local').InUse | Should -BeFalse
    Format-GmsaAlias ($ms.Aliases | Where-Object Name -eq 'vms.example.local') | Should -Match 'CNAME of ms10.example.local; DNS only: no SPN added'
    $h = $R.Plan.Steps | Where-Object Id -eq 'spnhttp:MS10'
    $h.Kind | Should -Be 'ad-spn-http'; $h.Detail.Account | Should -Be 'MS10$'
    @($h.Detail.Spns) | Should -Be @('HTTP/vms-a', 'HTTP/vms-a.example.local')
    # a recorder's alias in use (given): its VideoOS SPNs next to the real names', on the gMSA
    $v = @(($R.Plan.Steps | Where-Object Id -eq 'spn:REC11').Detail.Spns)
    $v | Should -Contain 'VideoOS/rec1.example.local:7609'; $v | Should -Contain 'VideoOS/rec1:7609'; $v | Should -Contain 'VideoOS/rec11:7609'
    @($R.State.Spns['videoos/rec1.example.local:7609']) | Should -Be @((($R.Plan.Steps | Where-Object Id -eq 'spn:REC11').Detail.Gmsa -split '\\')[-1])
    @($R.State.Spns['http/vms-a.example.local']) | Should -Be @('MS10$')
    (Get-GmsaChangeBrief ($R.Plan.Steps | Where-Object Id -eq 'spnhttp:MS10')).Backout | Should -Match 'setspn -D <spn> MS10\$'
    # -AliasName: a name only clients use, kept for the next discover
    $p = Get-GmsaMockProvider $R.State
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer 'MS10' -WorkDir $work -Domain 'EXAMPLE' -DnsDomain 'example.local' -AliasName 'cams.example.local=REC13' 6>$null
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer 'MS10' -WorkDir $work -Domain 'EXAMPLE' -DnsDomain 'example.local' 6>$null
    (($inv.Hosts | Where-Object Host -eq 'REC13').Aliases | Where-Object Name -eq 'cams.example.local').Kind | Should -Be 'given'
    @((Read-GmsaSettings $work 'MS10').AliasNames) | Should -Contain 'cams.example.local=rec13'
    @((Read-GmsaSettings $work 'MS10').AliasNames) | Should -Contain 'rec1.example.local=rec11'
    # a DNS zone that cannot be read: discover goes on
    $R.State.DnsFail = $true
    { Invoke-GmsaDiscover -Provider $p -ManagementServer 'MS10' -WorkDir $work -Domain 'EXAMPLE' -DnsDomain 'example.local' 6>$null } | Should -Not -Throw
  }
  It 'verify checks the HTTP SPNs of other names' {
    $R = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) $st.DnsRecs = $Zone; $st.ClientCfg['REC11'] = @('vms-a.example.local') }
    $R.State.Spns['http/vms-a'] = @('svc-other')
    $out = Invoke-GmsaVerify -Provider $R.Provider -Plan $R.Plan -Inventory $R.Inventory -WorkDir $R.Work *>&1 | Out-String
    $out | Should -Match 'HTTP/vms-a on svc-other'
  }
  It 'judges a CNAME by its target: no SPN needed when the target is right, the target''s fix when not' {
    $o = @{ 'host/ms10.example.local' = @('MS10$') }
    $r = Get-GmsaHttpSpnRows -Server 'MS10' -Name 'vms.example.local' -TicketAccount 'MS10$' -Owners $o -CnameOf 'ms10.example.local'
    $r.Result | Should -Be 'OK'; $r.Detail | Should -Match 'CNAME of ms10.example.local.*ask for HTTP/ms10.example.local'
    $o['http/ms10.example.local'] = @('svc-ms')
    $r = Get-GmsaHttpSpnRows -Server 'MS10' -Name 'vms.example.local' -TicketAccount 'MS10$' -Owners $o -CnameOf 'ms10.example.local'
    $r.Result | Should -Be 'FAIL'; $r.Fix | Should -Be 'HTTP/ms10.example.local'
    (Get-GmsaHttpSpnRows -Server 'MS10' -Name 'vms-a.example.local' -TicketAccount 'MS10$' -Owners @{}).Fix | Should -Be 'HTTP/vms-a.example.local'
    (Get-GmsaHttpSpnRows -Server 'MS10' -Name '10.0.0.10' -TicketAccount 'MS10$' -Owners @{}).Fix | Should -BeNullOrEmpty
  }
  It 'offers the fix after the troubleshooting; -NtlmFix applies it, journals it, and tests the client again' {
    $R = Invoke-Rehearsal (Get-Fleet) -Setup { param($st) $st.DnsRecs = $Zone }
    $now = [DateTime]::UtcNow.AddHours(3)
    $R.State.AuthFacts['MS10'] = New-GmsaAuthFacts @{ Host = 'MS10'; Fqdn = 'ms10.example.local'; SinceUtc = [DateTime]::UtcNow.AddDays(-1).ToString('o'); UntilUtc = $now.ToString('o')
      SecOldestUtc = [DateTime]::UtcNow.AddDays(-20).ToString('o'); Logons = @([pscustomobject]@{ Kind = 'logon'; Pkg = 'NTLM'; Lm = 'NTLM V2'; Domain = 'EXAMPLE'; User = 'sarec01$'; Ip = '-'; Ws = 'REC11'; Status = ''; Count = 12; LastUtc = $now.ToString('o') }) }
    $R.State.Spns['host/ms10.example.local'] = @('MS10$'); $R.State.Spns['host/ms10'] = @('MS10$')
    $R.State.ClientCfg['REC11'] = @('vms-a.example.local')
    $R.State.Spns.Remove('http/vms-a.example.local'); $R.State.Spns.Remove('http/vms-a')
    $R.State.ClientTests['REC11'] = [pscustomobject]@{ Host = 'REC11'; Dc = 'dc01.example.local'; DcError = ''; Port88 = $true; OffsetSec = 0.1; Resolve = @()
      Tests = @([pscustomobject]@{ Spn = 'HTTP/vms-a.example.local'; Ok = $false; Enc = ''; Code = '0xc000018b'; Text = 'klist failed with 0xc000018b' }) }
    # unattended without -NtlmFix: offered, nothing written
    $res = Invoke-GmsaNtlmAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work -Troubleshoot -NowUtc $now 6>$null
    ($res.Rows | Where-Object Check -eq 'fix: HTTP SPN').Detail | Should -Match 'offered, not applied: HTTP/vms-a.example.local on MS10\$'
    ($res.Rows | Where-Object { $_.Check -eq 'troubleshoot: HTTP SPN' -and $_.Source -eq 'vms.example.local' }).Result | Should -Be 'OK'
    $R.State.Spns.Contains('http/vms-a.example.local') | Should -BeFalse
    # -NtlmFix
    $res = Invoke-GmsaNtlmAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work -Troubleshoot -Fix -NowUtc $now 6>$null
    @($R.State.Spns['http/vms-a.example.local']) | Should -Be @('MS10$')
    ($res.Rows | Where-Object { $_.Check -eq 'fix: HTTP SPN' -and $_.Result -eq 'OK' }).Detail | Should -Match 'undo: setspn -D HTTP/vms-a.example.local MS10\$'
    @($res.Rows | Where-Object Check -eq 'fix: client ticket after').Count | Should -Be 1
    $j = Read-GmsaJournal (Get-GmsaJournalPath $R.Work $R.Plan.ManagementServer)
    @($j | Where-Object { $_.event -eq 'result' -and $_.action -eq 'kerberos fix: HTTP SPN' -and $_.status -eq 'OK' }).Count | Should -Be 1
    (Get-GmsaLastAuthChange $j) | Should -BeGreaterThan ([DateTime]::UtcNow.AddMinutes(-5))
  }
  It '-NtlmRecorders counts only the Milestone servers'' own logons at a recorder' {
    $R = Invoke-Rehearsal (Get-Fleet)
    $accts = Get-GmsaMilestoneAccounts $R.Inventory
    $accts | Should -Contain 'ms10$'
    $t0 = [DateTime]::UtcNow.AddDays(-1)
    $lg = { param($u, $pkg) [pscustomobject]@{ Kind = 'logon'; Pkg = $pkg; Lm = '-'; Domain = 'EXAMPLE'; User = $u; Ip = '10.0.0.10'; Ws = '-'; Status = ''; Count = 3; LastUtc = $t0.AddHours(1).ToString('o') } }
    $f = New-GmsaAuthFacts @{ Host = 'REC11'; SinceUtc = $t0.ToString('o'); SecOldestUtc = $t0.AddDays(-9).ToString('o'); Logons = @((& $lg 'jdoe' 'NTLM')) }
    (Get-GmsaNtlmFindings -Facts $f -Server 'REC11' -SinceUtc $t0 -OnlyAccounts $accts).Verdict | Should -Be 'NONE'
    $f.Logons = @((& $lg 'jdoe' 'NTLM'), (& $lg 'MS10$' 'NTLM'))
    $fr = Get-GmsaNtlmFindings -Facts $f -Server 'REC11' -SinceUtc $t0 -OnlyAccounts $accts
    $fr.Verdict | Should -Be 'FAIL'; $fr.Ntlm | Should -Be 3
    $R.State.AuthFacts['REC11'] = $f
    $res = Invoke-GmsaNtlmAudit -Provider $R.Provider -Inventory $R.Inventory -WorkDir $R.Work -Recorders 6>$null
    $res.Verdicts['REC11'] | Should -Be 'FAIL'
  }
}

Describe 'Start settings: automatic start and recovery restarts (svc-startup)' {
  It 'plans one step per converted host after its conversion, applies it and verify reports it' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet)
    $r.Result.failed | Should -Be 0
    $conv = @($r.Plan.Decisions | Where-Object { $_.Action -in 'Convert', 'Done' } | ForEach-Object { Get-GmsaShortName $_.Host } | Sort-Object)
    $su = @($r.Plan.Steps | Where-Object { $_.Kind -eq 'svc-startup' })
    @($su | ForEach-Object { $_.Target } | Sort-Object) -join ',' | Should -Be ($conv -join ',')
    foreach ($s in $su) { $s.Phase | Should -Be 6; @($s.After | Where-Object { $_ -like 'wave:*' -or $_ -like 'fo:*' }).Count | Should -BeGreaterThan 0 }
    $h = Get-GmsaMockHost $r.State 'REC11'
    foreach ($sv in @($h.Services)) { $sv.Delayed | Should -BeFalse; $sv.Actions | Should -Be 'restart/60000/restart/120000/restart/300000'; $sv.Reset | Should -Be 86400 }
    $v = Invoke-GmsaVerify -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory 6>&1 | Out-String
    $v | Should -Match '2 service\(s\): automatic start, restart after 1, 2 and 5 minutes, then every 5'
  }
  It 'keeps what each service had before, and rollback puts it back' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet)
    $b = @(Read-GmsaStartupBefore $r.Work 'REC11')
    $b.Count | Should -Be 2
    ($b | Where-Object DisplayName -eq 'Milestone XProtect Recording Server').Actions | Should -Be 'restart/60000/restart/60000'
    Restore-GmsaStartupIfSaved $r.Provider $r.Work 'REC11' 6>$null
    $sv = @((Get-GmsaMockHost $r.State 'REC11').Services | Where-Object DisplayName -eq 'Milestone XProtect Recording Server')[0]
    $sv.Delayed | Should -BeFalse; $sv.Actions | Should -Be 'restart/60000/restart/60000'; $sv.Reset | Should -Be 600
    Test-Path (Get-GmsaStartupBeforePath $r.Work 'REC11') | Should -BeFalse
  }
  It 'never overwrites the recorded values on a later run' {
    $w = New-TestWork
    $row = { param($a) [pscustomobject]@{ Result = 'OK'; Before = [pscustomobject]@{ DisplayName = 'Milestone XProtect Recording Server'; StartMode = 'Auto'; Delayed = $false; Reset = 600; Actions = $a } } }
    Save-GmsaStartupBefore $w 'REC11' @(& $row 'restart/60000')
    Save-GmsaStartupBefore $w 'REC11' @(& $row 'restart/60000/restart/120000/restart/300000')
    @(Read-GmsaStartupBefore $w 'REC11').Count | Should -Be 1
    (Read-GmsaStartupBefore $w 'REC11')[0].Actions | Should -Be 'restart/60000'
  }
  It 'leaves a Manual service alone (a failover host''s Recording Server)' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($s) foreach ($x in @((Get-GmsaMockHost $s 'FO11').Services | Where-Object DisplayName -eq 'Milestone XProtect Recording Server')) { $x.StartMode = 'Manual' } }
    $st = @($r.Plan.Steps | Where-Object { $_.Id -eq 'startup:FO11' })[0]
    @($st.Detail.Services) | Should -Be @('Milestone XProtect Failover Server')
  }
  It 'is left out with -NoStartupSettings, and the choice is kept' {
    $f = Get-Fleet; $w = New-TestWork; $env:NO_COLOR = '1'
    $st = New-GmsaMockState $f; $p = Get-GmsaMockProvider $st
    [void](Start-GmsaJournal -Path (Get-GmsaJournalPath $w $f.ManagementServer) -Op 'test' -Argv @('test'))
    $inv = Invoke-GmsaDiscover -Provider $p -ManagementServer $f.ManagementServer -WorkDir $w -Domain $f.Domain -DnsDomain $f.DnsDomain 6>$null
    $pick = { param($o) @($o | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties.Name -contains 'PlanId' })[-1] }
    $p1 = & $pick (Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' -NoStartupSettings $true 6>$null)
    @($p1.Steps | Where-Object Kind -eq 'svc-startup').Count | Should -Be 0
    $p2 = & $pick (Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' 6>$null)
    @($p2.Steps | Where-Object Kind -eq 'svc-startup').Count | Should -Be 0
    $p3 = & $pick (Invoke-GmsaPlanCmd -Inventory $inv -WorkDir $w -GroupPrefix 'MilestoneHosts' -NoStartupSettings $false 6>$null)
    @($p3.Steps | Where-Object Kind -eq 'svc-startup').Count | Should -BeGreaterThan 0
  }
  It 'verify warns when a service no longer has the settings' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet)
    foreach ($x in @((Get-GmsaMockHost $r.State 'REC12').Services)) { $x.Delayed = $true }
    (Invoke-GmsaVerify -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory 6>&1 | Out-String) | Should -Match 'REC12.*start settings changed since gmsactl set them: Recording Server \(Delayed Start'
  }
  It 'fails the step when the change is refused, and the conversion stays done' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($s) $s.StartupFail = @('REC12') }
    $state = Get-GmsaStepState (Read-GmsaJournal (Get-GmsaJournalPath $r.Work $r.Plan.ManagementServer)) $r.Plan.PlanId
    $state['startup:REC12'] | Should -Be 'FAILED'
    $state['startup:REC11'] | Should -Be 'OK'
    @((Get-GmsaMockHost $r.State 'REC12').Services | Where-Object { $_.StartName -notmatch 'gmsa|\$$' }).Count | Should -Be 0
  }
  It 'describes the change for change management' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet)
    $st = @($r.Plan.Steps | Where-Object { $_.Id -eq 'startup:REC11' })[0]
    $b = Get-GmsaChangeBrief -Step $st -Plan $r.Plan -Inventory $r.Inventory
    $b.Backout | Should -Match 'startup-before\.json'
    $b.Impact | Should -Match 'Nothing restarts now'
  }
  It 'sets a delayed service back to automatic, and rollback makes it delayed again' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($s) foreach ($x in @((Get-GmsaMockHost $s 'REC13').Services)) { $x | Add-Member -NotePropertyName Delayed -NotePropertyValue $true -Force } }
    $sv = @((Get-GmsaMockHost $r.State 'REC13').Services)[0]
    $sv.Delayed | Should -BeFalse
    (Read-GmsaStartupBefore $r.Work 'REC13')[0].Delayed | Should -BeTrue
    Restore-GmsaStartupIfSaved $r.Provider $r.Work 'REC13' 6>$null
    $sv.Delayed | Should -BeTrue
  }
}
Describe 'Start settings: cached logons off' {
  It 'apply and verify warn on a host with CachedLogonsCount 0, and only there' {
    $r = Invoke-Rehearsal -Fleet (Get-Fleet) -Setup { param($s) $s.CachedLogons['REC13'] = '0' }
    $r.Result.failed | Should -Be 0
    $v = Invoke-GmsaVerify -Provider $r.Provider -Plan $r.Plan -Inventory $r.Inventory 6>&1 | Out-String
    $v | Should -Match 'REC13.*cached logons are off on this host'
    $v | Should -Not -Match 'REC12[^\r\n]*cached logons are off'
    Get-GmsaNoCachedLogonText @([pscustomobject]@{ Before = [pscustomobject]@{ CachedLogons = '' } }) | Should -Be ''
  }
}
