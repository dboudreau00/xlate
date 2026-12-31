<#
.SYNOPSIS
  Stops the xlate demo and optionally deletes its scratch directory.
#>
[CmdletBinding()]
param([switch]$Purge, [switch]$Quiet)

$work = Join-Path ([System.IO.Path]::GetTempPath()) "xlate-demo"
foreach ($n in @("xlate", "upstream")) {
  $f = Join-Path $work "$n.pid"
  if (Test-Path $f) {
    $id = (Get-Content $f -ErrorAction SilentlyContinue) -as [int]   # none, if the file is damaged
    $p = if ($id) { Get-Process -Id $id -ErrorAction SilentlyContinue }
    if ($p) {
      # After a reboot the number in an old file can be anybody's.
      if ($p.Path -match "[\\/]xlate-demo[\\/]$n\.exe$") {
        try {
          Stop-Process -InputObject $p -Force -ErrorAction Stop
          if (-not $Quiet) { Write-Host "stopped $n (pid $id)" }
        } catch { }
      } else {
        Write-Host "pid $id is not the demo's $n any more, left running"
      }
    }
    Remove-Item $f -Force -ErrorAction SilentlyContinue
  }
}
if ($Purge) {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
  if (-not $Quiet) { Write-Host "removed $work" }
}
