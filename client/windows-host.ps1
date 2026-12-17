# Windows PowerShell 5.1. The launcher supplies public, validated parameters only.
# Run as the SAME Windows account with administrator approval.
param([Parameter(Mandatory=$true)][string]$Registration)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest
$stage = 21
$serviceMade = $false
$ruleMade = $false
$folderMade = $false
$service = 'BaoGateSSH'
$rule = 'BaoGateSSH-Certificates'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'BaoGateSSH'
$system = [Environment]::SystemDirectory
$ssh = Join-Path $system 'OpenSSH'
$server = Join-Path $ssh 'sshd.exe'
$cfg = Join-Path $root 'sshd_config'
$key = Join-Path $root 'host_ed25519'
$trust = Join-Path $root 'authorized_keys'
$sc = Join-Path $system 'sc.exe'
$staged = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'BaoGate\windows_host_ed25519'
function Assert-BaoCondition([bool]$ok) {
    if (-not $ok) { throw 'Installation check failed' }
}
function Set-BaoPrivateAcl([string]$path, [bool]$directory) {
    $admins = [Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $systemSid = [Security.Principal.SecurityIdentifier]'S-1-5-18'
    if ($directory) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $inherit = 'ContainerInherit,ObjectInherit'
    } else {
        $acl = [Security.AccessControl.FileSecurity]::new()
        $inherit = 'None'
    }
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in @($admins,$systemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}
try {
    $r = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Registration)) | ConvertFrom-Json
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    Assert-BaoCondition (([Security.Principal.WindowsPrincipal]::new($me)).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator))
    Assert-BaoCondition ($me.User.Value -ceq $r.sid -and $me.Name -cnotmatch '[^\x00-\x7f]')
    Assert-BaoCondition ($r.user -cmatch '\A(?:(?!azuread\\)[a-z0-9][a-z0-9-]{0,14}(?<!-)\\)?[a-z_][a-z0-9_.-]{0,19}(?<!\.)\z' -and $r.principal -cmatch '\Abaogate-[a-f0-9]{32}\z')
    if ($r.user.Contains('\')) {
        $nt = $me.User.Translate([Security.Principal.NTAccount])
        Assert-BaoCondition ((Get-CimInstance Win32_ComputerSystem).PartOfDomain -and $nt.Value.Split('\')[0] -ine [Environment]::MachineName)
        Assert-BaoCondition ($me.Name.ToLowerInvariant() -ceq $r.user -and $me.Name -ieq $nt.Value -and $nt.Translate([Security.Principal.SecurityIdentifier]).Value -ceq $r.sid)
    } else {
        $sam = Get-LocalUser -SID $me.User
        Assert-BaoCondition ($sam.Name.ToLowerInvariant() -ceq $r.user -and $sam.Enabled)
    }
    Assert-BaoCondition ($r.ca -cmatch '\Assh-ed25519 [a-zA-Z0-9+/]{68}\z' -and $r.host_key -cmatch '\Assh-ed25519 [a-zA-Z0-9+/]{68}\z' -and $r.ca -cne $r.host_key)
    Assert-BaoCondition ($r.address -cmatch '\A[0-9.]+\z' -and $r.port -ge 1024 -and $r.port -le 65535)
    $addr = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $r.address -ErrorAction Stop
    Assert-BaoCondition ($addr.AddressState -contains 'Preferred')
    $sources = @($r.sources)
    Assert-BaoCondition ($sources.Count -gt 0 -and $sources.Count -le 16)
    foreach ($src in $sources) {
        Assert-BaoCondition ($src -cmatch '\A(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)[0-9.]+/(?:[89]|[12][0-9]|3[0-2])\z')
        $prefix = [int]($src.Split('/')[1])
        Assert-BaoCondition (($src.StartsWith('10.') -and $prefix -ge 8) -or ($src.StartsWith('172.') -and $prefix -ge 12) -or $prefix -ge 16)
    }
    $stage = 22
    Assert-BaoCondition (Test-Path -LiteralPath $server -PathType Leaf)
    Assert-BaoCondition (-not (Get-Service -Name $service -ErrorAction SilentlyContinue))
    Assert-BaoCondition (-not (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue))
    Assert-BaoCondition (-not (Get-NetTCPConnection -LocalPort $r.port -State Listen -ErrorAction SilentlyContinue))
    Assert-BaoCondition (-not (Test-Path -LiteralPath $root))
    $stage = 23
    $folder = New-Item -ItemType Directory -Path $root
    $folderMade = $true
    Set-BaoPrivateAcl $root $true
    $item = Get-Item -LiteralPath $staged -Force
    Assert-BaoCondition (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Length -lt 2048)
    Assert-BaoCondition ((Get-Acl -LiteralPath $staged).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $me.User.Value)
    [IO.File]::Copy($staged,$key,$false)
    Set-BaoPrivateAcl $key $false
    $pub = & (Join-Path $ssh 'ssh-keygen.exe') -y -f $key
    Assert-BaoCondition ($LASTEXITCODE -eq 0 -and (($pub -split ' ')[0..1] -join ' ') -ceq $r.host_key)
    [IO.File]::WriteAllText("$key.pub", $r.host_key + [Environment]::NewLine, [Text.Encoding]::ASCII)
    $stage = 24
    $authorized = 'from="' + ($sources -join ',') + '",restrict,pty,cert-authority,principals="' + $r.principal + '" ' + $r.ca
    [IO.File]::WriteAllLines($trust,[string[]]@($authorized),[Text.Encoding]::ASCII)
    $logins = $r.user
    $settings = @(
        "Port $($r.port)", "ListenAddress $($r.address)", "AddressFamily inet",
        ('HostKey "' + $key.Replace('\','/') + '"'),
        ('PidFile "' + $root.Replace('\','/') + '/sshd.pid"'),
        ('AuthorizedKeysFile "' + $trust.Replace('\','/') + '"'),
        'HostKeyAlgorithms ssh-ed25519', 'PubkeyAcceptedAlgorithms ssh-ed25519-cert-v01@openssh.com',
        'PubkeyAuthentication yes','AuthenticationMethods publickey','PasswordAuthentication no',
        'KbdInteractiveAuthentication no','DisableForwarding yes','PermitUserEnvironment no',
        'MaxAuthTries 3','LoginGraceTime 30','StrictModes yes','UseDNS no',
        ('AllowUsers ' + $logins)
    )
    [IO.File]::WriteAllLines($cfg,$settings,[Text.Encoding]::ASCII)
    & $server -t -f $cfg
    Assert-BaoCondition ($LASTEXITCODE -eq 0)
    $effective = & $server -T -f $cfg
    Assert-BaoCondition ($LASTEXITCODE -eq 0 -and $effective -contains 'authenticationmethods publickey' -and $effective -contains 'passwordauthentication no' -and $effective -contains 'disableforwarding yes' -and $effective -ccontains ('allowusers ' + $logins))
    $stage = 25
    $binary = '"' + $server + '" -f "' + $cfg + '"'
    $null = New-Service -Name $service -DisplayName 'BaoGate SSH (certificates only)' -BinaryPathName $binary -StartupType Manual
    $serviceMade = $true
    Start-Service -Name $service
    $stage = 26
    Start-Sleep -Seconds 2
    $installed = Get-CimInstance Win32_Service -Filter "Name='BaoGateSSH'"
    Assert-BaoCondition ($installed.State -eq 'Running' -and $installed.PathName -ceq $binary)
    $sockets = @(Get-NetTCPConnection -LocalPort $r.port -State Listen)
    Assert-BaoCondition ($sockets.Count -eq 1 -and $sockets[0].LocalAddress -eq $r.address -and $sockets[0].OwningProcess -eq $installed.ProcessId)
    $stage = 27
    $null = New-NetFirewallRule -Name $rule -DisplayName 'BaoGate SSH (approved private networks)' -Action Allow -Direction Inbound -LocalAddress $r.address -Protocol TCP -LocalPort $r.port -RemoteAddress $sources -Program $server -Service $service -Profile Any -EdgeTraversalPolicy Block
    $ruleMade = $true
    & $sc config $service start= delayed-auto | Out-Null
    Assert-BaoCondition ($LASTEXITCODE -eq 0)
    & $sc failure $service reset= 86400 actions= restart/30000/restart/60000/restart/120000 | Out-Null
    Assert-BaoCondition ($LASTEXITCODE -eq 0)
    exit 0
} catch {
    if ($ruleMade) { Remove-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue }
    if ($serviceMade) {
        Stop-Service -Name $service -ErrorAction SilentlyContinue
        & $sc delete $service | Out-Null
    }
    if ($folderMade) {
        foreach ($f in @($cfg,$trust,"$key.pub",$key,(Join-Path $root 'sshd.pid'))) {
            if (Test-Path -LiteralPath $f -PathType Leaf) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        }
        try { [IO.Directory]::Delete($root,$false) } catch {}
    }
    exit $stage
}
