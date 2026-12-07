# gmsactl email notifications. gmsactl apply reads this file automatically when it is in the work folder (or in
# gmsactl-logs, or beside gmsactl.ps1) and Enabled is $true. Test it with: .\gmsactl.ps1 notify
@{
  Enabled            = $false                      # $true: apply sends the emails below
  SmtpServer         = 'smtp.example.internal'     # internal relay: no authentication, no encryption
  Port               = 25
  From               = 'gmsactl@example.internal'
  To                 = @('vms-operations@example.internal')   # one or more addresses
  BodyPrepend        = 'gMSA conversion of the Milestone servers (change record: CHG0000000).'
  BodyAppend         = 'Questions: VMS operations on-call. This message was sent by gmsactl.'
  MinIntervalMinutes = 10                          # spam trap: at most one email per this many minutes (failures too: a network outage would fail many hosts at once)
  SubjectHost        = ''                          # '' = the Management Server's short name; 'console' = this computer; or any text
  # estimates used until this run has timed a group of its own (minutes a host's services are stopped)
  EstimateMinutes    = @{ PrimaryWave = 20; FailoverRecorders = 15; MobileServer = 2 }
}