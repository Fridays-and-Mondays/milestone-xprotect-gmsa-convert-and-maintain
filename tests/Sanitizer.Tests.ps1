# Pester 5 -- the support-bundle redactor (lib/Support.ps1): nothing that names the organization may survive.
BeforeAll {
  $root = Join-Path $PSScriptRoot '..'
  foreach ($f in 'Ui', 'Journal', 'Connect', 'Support') { . (Join-Path $root "lib\$f.ps1") }
  function New-TestWork { $d = Join-Path ([IO.Path]::GetTempPath()) ("gmsactl-san-" + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $d | Out-Null; return $d }
}

Describe 'Redactor: identifiers no run file names' {
  BeforeAll { $script:S = New-GmsaSanitizer -Domains @('ad.acme-widgets.example') -NetBIOS @('ACME') -Hosts @('MS01') -Users @('ACME\jdoe') }
  It 'replaces <what>' -ForEach @(
    @{ what = 'an email address'; in = 'email notifications: on (vms-alerts@acme-widgets.com -> jane.roe@acme-widgets.com via relay)'; bad = 'acme-widgets|jane\.roe|vms-alerts' }
    @{ what = 'a relay in another domain'; in = 'email not sent (smtp01.mail.acme-widgets.com:25): refused'; bad = 'smtp01|acme-widgets' }
    @{ what = 'a public-suffix name'; in = 'alias vms.acmewidgets.gov answers'; bad = 'acmewidgets|\bvms\b' }
    @{ what = 'an IPv4 address with a one-digit first octet'; in = 'connected to 4.2.2.1 and 8.8.8.8'; bad = '4\.2\.2\.1|8\.8\.8\.8' }
    @{ what = 'an IPv6 address'; in = 'DC at fd12:3456:789a:1::25 and fe80::1c2d:3e4f:5a6b:7c8d%12'; bad = 'fd12|fe80' }
    @{ what = 'a MAC address'; in = 'adapter 00-15-5D-01-02-03 up'; bad = '00-15-5D' }
    @{ what = 'an AD site name'; in = 'located by the Windows DC locator in site Springfield-HQ'; bad = 'Springfield' }
    @{ what = 'a share name'; in = 'archive \\MS01\AcmeVideoArchive$\REC01 and \\MS01\Acme Video Store\x'; bad = 'AcmeVideo|Acme Video' }
    @{ what = 'folders below a share'; in = 'path \\MS01\evidence\Acme-Midtown-Precinct\Zone 5 East\REC01 done'; bad = 'Midtown|Zone 5' }
    @{ what = 'event-text user and workstation'; in = "User name: mbrown`r`nWorkstation name: WS-PC0423"; bad = 'mbrown|PC0423' }
    @{ what = 'a host joined to other text'; in = 'MS01-config.xml and MS01_old-backup'; bad = 'MS01' }
    @{ what = 'a certificate subject'; in = 'CN=ms01, O=City of Acme Police Department, L=Acmeville, C=US'; bad = 'Acme' }
    @{ what = 'a password switch'; in = "-Password 'Summer2024!' and pass=hunter2"; bad = 'Summer2024|hunter2' }
    @{ what = 'a name under an unlisted forest TLD'; in = 'dc2.acmetrust.ad and portal.acmeorg.cloud'; bad = 'acmetrust|acmeorg' }
  ) {
    $out = ConvertTo-GmsaSanitized $script:S $in
    $out | Should -Not -Match "(?i)$bad"
  }
  It 'keeps what is not identifying: <in>' -ForEach @(
    @{ in = 'System.Net.WebException at VideoOS.Platform.Login' }
    @{ in = 'see https://doc.milestonesys.com/latest and learn.microsoft.com' }
    @{ in = 'xmlns="http://www.w3.org/2001/XMLSchema"' }
    @{ in = '14:51:52.572-05:00 [    14] INFO' }
    @{ in = 'gmsactl.ps1 0.2.0 on PowerShell 5.1.17763.1 and 127.0.0.1 and ::1' }
    @{ in = '\\HOST-1\C$\ProgramData and \\HOST-1\ADMIN$' }
    @{ in = 'MS01.inventory.json' -replace 'MS01', 'HOST-1' }
  ) {
    ConvertTo-GmsaSanitized $script:S $in | Should -Be $in
  }
}

Describe 'Redactor: identifiers from settings, TrustedHosts and the notification relay' {
  It 'collects them and none survives' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    [pscustomobject]@{ GmsaOu = 'OU=Acme Service Accounts,DC=ad,DC=acme,DC=example'; OperatorGroup = 'ACME\GG-Acme-VMS-Admins'; LogonRightGroup = 'GG-Acme-Logon'
      AcceptedFileServers = @('acmefs07'); FailoverMembers = @('acmerec09f'); AliasNames = @('acmevms.ad.acme.example=acmems01') } |
      ConvertTo-Json | Set-Content (Join-Path $ld 'acmems01.settings.json')
    Set-Content (Join-Path $w 'gmsactl-notify.psd1') "@{ Enabled = `$true; SmtpServer = 'acmerelay2'; From = 'a@b.example'; To = @('c@d.example') }"
    $S = Get-GmsaKnownIdentifiers -LogDir $ld -Extra @{ TrustedHosts = 'acmejump03,*.branch.acme.example'; SmtpServer = 'acmerelay2' }
    $in = 'operator group GG-Acme-VMS-Admins; logon group GG-Acme-Logon; file server acmefs07; failover acmerec09f; alias acmevms -> acmems01; relay acmerelay2; jump acmejump03; x.branch.acme.example'
    $out = ConvertTo-GmsaSanitized $S $in
    $out | Should -Not -Match '(?i)acme'
  }
  It 'replaces a host whose name starts with the NetBIOS name whole' {
    $S = New-GmsaSanitizer -NetBIOS @('ACMEPD') -Hosts @('ACMEPD-NVR7')
    ConvertTo-GmsaSanitized $S 'ACMEPD-NVR7 and ACMEPD\svc' | Should -Not -Match '(?i)acmepd|NVR7'
  }
  It 'collects storage names and path folders, audit groups and command-line groups' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    [pscustomobject]@{ ManagementServer = 'ms01'; Recorders = @([pscustomobject]@{ Name = 'rec01'; Host = 'rec01'; Storage = @([pscustomobject]@{ Name = 'Acme Evidence 90d'; Path = 'E:\ACME_Evidence\Zone5'; Kind = 'live' }) }) } |
      ConvertTo-Json -Depth 6 | Set-Content (Join-Path $ld 'ms01.inventory.json')
    Set-Content (Join-Path $ld 'gmsactl.20260101-000000.log') '    AD: Enabled=True; groups=Zone5-Acme-Video,VPN-Users-Acme'
    Set-Content (Join-Path $ld 'ms01.journal.jsonl') '{"op":"plan","argv":["plan","-LogonRightGroup","GG Acme Logon Rights"]}'
    $S = Get-GmsaKnownIdentifiers -LogDir $ld
    ConvertTo-GmsaSanitized $S 'Acme Evidence 90d at E:\ACME_Evidence\Zone5; Zone5-Acme-Video, VPN-Users-Acme; GG Acme Logon Rights' | Should -Not -Match '(?i)acme'
  }
  It 'reads the plan''s group names and SPNs' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    [pscustomobject]@{ Steps = @([pscustomobject]@{ Kind = 'ad-groupjoin'; Detail = [pscustomobject]@{ Groups = @('Acme Archive Writers'); Spns = @('HTTP/acmecam.vms.example:80') } }) } |
      ConvertTo-Json -Depth 6 | Set-Content (Join-Path $ld 'ms01.plan.json')
    $S = Get-GmsaKnownIdentifiers -LogDir $ld
    ConvertTo-GmsaSanitized $S 'joined Acme Archive Writers; SPN HTTP/acmecam.vms.example' | Should -Not -Match '(?i)acme'
  }
}

Describe 'Redactor: the bundle' {
  It 'writes no organization name into the zip, and keeps the token map outside it' {
    $w = New-TestWork; $ld = Get-GmsaLogDir $w
    Set-Content (Join-Path $ld 'gmsactl.20260101-000000.log') @'
target: acmerec01 -> acmerec01.ad.acme.example
email notifications: on (vms@acme.example -> ops@acme.example via acmerelay:25)
\\acmerec01\AcmeArchive$ at 10.20.30.40, fe80::1%3
located by the Windows DC locator in site Acme-North
'@
    $z = New-GmsaSupportBundle -WorkDir $w -Environment ([ordered]@{ trustedHosts = 'acmejump01' }) -Extra @{ SmtpServer = 'acmerelay' }
    $x = Join-Path $w 'unzipped'; Expand-Archive $z $x
    foreach ($f in Get-ChildItem $x -Recurse -File) { (Get-Content -Raw $f.FullName) + $f.Name | Should -Not -Match '(?i)acme|10\.20\.30\.40|fe80' }
    @(Get-ChildItem $x -Recurse -Filter '*.map.json').Count | Should -Be 0
    Test-Path ($z -replace '\.zip$', '.map.json') | Should -BeTrue
  }
}
