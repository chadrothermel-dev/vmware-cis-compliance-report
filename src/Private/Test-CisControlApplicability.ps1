function Get-MatchingWaiver {
    <#
    .SYNOPSIS
        Returns a matching active auditor waiver for the given target server and CIS control ID, if any.
        Expired waivers are automatically ignored so controls revert to FAIL.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TargetServer,

        [Parameter(Mandatory)]
        [string]$ControlId,

        [string]$ScopeEntity = '',

        [array]$Waivers = @()
    )

    if (-not $Waivers -or $Waivers.Count -eq 0) { return $null }

    foreach ($w in $Waivers) {
        if (-not $w) { continue }
        $serverKey = if ($w.TargetServer) { $w.TargetServer } elseif ($w.Server) { $w.Server } else { '*' }
        $serverMatch = ($serverKey -eq '*') -or ($serverKey -eq $TargetServer)
        $controlMatch = ($w.ControlId -eq $ControlId)
        $entityMatch = (-not $w.ScopeEntity) -or ($w.ScopeEntity -eq '*') -or ($w.ScopeEntity -eq $ScopeEntity)

        if ($serverMatch -and $controlMatch -and $entityMatch) {
            if ($w.ExpiresOn) {
                try {
                    $expDate = [datetime]::Parse($w.ExpiresOn)
                    if ($expDate -lt (Get-Date).Date) {
                        continue # Waiver expired
                    }
                }
                catch {
                    # Non-parseable date treated as active
                }
            }
            return $w
        }
    }
    return $null
}

function Test-CisLevelIncluded {
    <#
    .SYNOPSIS
        Determines whether a control's CIS profile level is in scope for the requested audit level.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Level1', 'Level2')]
        [string]$ControlLevel,

        [ValidateSet('Level1', 'Level2')]
        [string]$RequestedLevel = 'Level1'
    )

    if ($RequestedLevel -eq 'Level2') { return $true }
    return ($ControlLevel -eq 'Level1')
}

function Get-HostAdvancedSettingValue {
    <#
    .SYNOPSIS
        Fast lookup helper for cached ESXi/ESX advanced settings hashtable on a host snapshot.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$AdvancedSettings,

        [Parameter(Mandatory)]
        [string]$Key,

        $DefaultValue = $null
    )

    if ($AdvancedSettings.ContainsKey($Key)) {
        return $AdvancedSettings[$Key]
    }
    return $DefaultValue
}
