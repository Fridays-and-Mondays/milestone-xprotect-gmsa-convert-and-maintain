# gmsactl prerequisites for the admin workstation (pinned). Read by Install-GmsactlPrerequisites.ps1.
#
# Modules are installed from the PowerShell Gallery at the exact version below, or from a folder
# made with  .\Install-GmsactlPrerequisites.ps1 -Download <folder>  on a connected machine (copy the
# folder across, then  -FromPath <folder>).
# Windows features come from Windows Update / WSUS or the Features on Demand media
# (-Source for Add-WindowsCapability on a client, Install-WindowsFeature -Source on a server).
@{
    GmsactlVersion = '0.2.1'

    PowerShell = @{
        MinimumVersion = '5.1'          # Windows PowerShell 5.1 or PowerShell 7.x
    }

    Modules = @(
        @{
            Name            = 'MilestonePSTools'
            RequiredVersion = '25.2.61'  # the version gmsactl was tested with
            Repository      = 'PSGallery'
            Purpose         = 'Connect to the Management Server; list recorders, failover groups, storage and archives, VMS roles'
            License         = 'Milestone Systems; free download, use with a licensed XProtect installation'
        }
    )

    # Inbox on Windows 10/11 and Server 2016+; checked, never installed.
    InboxModules = @(
        @{ Name = 'SmbShare';    Purpose = 'Read and grant share rights on Windows file servers (over CIM/WinRM)' }
        @{ Name = 'CimCmdlets';  Purpose = 'Remote sessions to file servers' }
    )

    # Active Directory module: needed for the AD phase (creating groups and gMSAs) and the audit's AD facts.
    WindowsFeatures = @(
        @{
            Name       = 'ActiveDirectory module (RSAT)'
            Module     = 'ActiveDirectory'
            Client     = 'Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'   # Add-WindowsCapability -Online -Name ...
            Server     = 'RSAT-AD-PowerShell'                             # Install-WindowsFeature ...
        }
    )

    # Network access from the admin workstation (for the firewall request; also listed in README.md).
    Network = @(
        'TCP 443 (https) or TCP 80 (http) to the Management Server, whichever its address uses (MilestonePSTools / API Gateway)'
        'TCP 5985 WinRM to every Milestone host and Windows file server'
        'TCP 445 SMB to every file server holding a UNC storage or archive path'
        'TCP 9389 (ADWS) to a domain controller (AD module); 53 DNS (locating DCs); 88 Kerberos'
        'optional, winrm diagnosis only: TCP 135 + dynamic RPC (DCOM/CIM) and 445 (admin$) to the hosts being diagnosed'
    )
}
