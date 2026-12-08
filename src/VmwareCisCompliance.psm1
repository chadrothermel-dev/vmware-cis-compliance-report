#Requires -Version 5.1
<#
.SYNOPSIS
    Root module loader for VmwareCisCompliance.
.DESCRIPTION
    Dynamically dot-sources Private helpers, CIS Section 01-09 check modules, and Public cmdlets,
    then exports only the Public API defined in the module manifest.
#>

$script:ModuleRoot = $PSScriptRoot
$script:ConfigRoot = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'config'

# Load benchmark metadata catalog once into module scope
$metadataPath = Join-Path -Path $script:ConfigRoot -ChildPath 'BenchmarkMetadata.psd1'
if (Test-Path -Path $metadataPath) {
    $script:BenchmarkMetadata = Import-PowerShellDataFile -Path $metadataPath
}
else {
    $script:BenchmarkMetadata = @{}
}

# Load Private, Checks, and Public scripts in deterministic order
$folders = @('Private', 'Checks', 'Public')
foreach ($folder in $folders) {
    $folderPath = Join-Path -Path $PSScriptRoot -ChildPath $folder
    if (Test-Path -Path $folderPath) {
        $files = Get-ChildItem -Path $folderPath -Filter '*.ps1' -File | Sort-Object Name
        foreach ($file in $files) {
            try {
                . $file.FullName
            }
            catch {
                Write-Error "Failed to import $($file.FullName): $_"
                throw
            }
        }
    }
}
