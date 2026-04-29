param(
    [Parameter(Mandatory = $true)]
    [string[]]$Paths
)

$ErrorActionPreference = "Stop"

function Enable-AuditPolicy {
    param([string]$Subcategory)
    Write-Host "Enabling audit policy: $Subcategory"
    auditpol /set /subcategory:$Subcategory /success:enable /failure:enable | Out-Null
}

Enable-AuditPolicy '"File System"'
Enable-AuditPolicy '"File Share"'
Enable-AuditPolicy '"Logon"'

$rights = [System.Security.AccessControl.FileSystemRights]"ReadData, WriteData, AppendData, Delete, ReadAttributes, WriteAttributes"
$inheritance = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
$propagation = [System.Security.AccessControl.PropagationFlags]::None
$auditFlags = [System.Security.AccessControl.AuditFlags]"Success, Failure"

foreach ($path in $Paths) {
    $resolved = (Resolve-Path -LiteralPath $path).Path
    if (-not (Test-Path -LiteralPath $resolved)) {
        throw "Path not found: $path"
    }

    Write-Host "Applying SACL to $resolved"
    $acl = Get-Acl -LiteralPath $resolved -Audit
    $rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
        "Authenticated Users",
        $rights,
        $inheritance,
        $propagation,
        $auditFlags
    )
    $acl.AddAuditRule($rule)
    Set-Acl -LiteralPath $resolved -AclObject $acl
}

Write-Host "Windows file-access auditing is enabled for the requested paths."
