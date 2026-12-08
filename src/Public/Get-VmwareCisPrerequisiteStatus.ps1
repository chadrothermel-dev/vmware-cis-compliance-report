function Get-VmwareCisPrerequisiteStatus {
    <#
    .SYNOPSIS
        Inspects installed PowerShell modules and reports recommended modular dependencies for VMware/VCF CIS auditing.
    .EXAMPLE
        Get-VmwareCisPrerequisiteStatus | Format-Table -AutoSize
    #>
    [CmdletBinding()]
    param()

    $results = foreach ($mod in $script:BenchmarkMetadata.RecommendedModules) {
        $installed = Get-Module -ListAvailable -Name $mod.Name | Sort-Object Version -Descending | Select-Object -First 1
        [PSCustomObject]@{
            ModuleName       = $mod.Name
            Installed        = [bool]$installed
            InstalledVersion = if ($installed) { $installed.Version.ToString() } else { 'Not Installed' }
            Role             = $mod.Role
            InstallCommand   = $mod.InstallCmd
            Notes            = $mod.Notes
        }
    }

    return $results
}
