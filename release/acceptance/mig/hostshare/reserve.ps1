# Shared host reservation contract, reference implementation (Owner #70
# section 5; contract text: ../HOSTSHARE-RESERVATION.md). Usable by any
# project: only the project's own lock file and the shared short-lived mutex
# are created, changed or removed, and only when they name the caller's
# project id AND run id (Owner #71 MEDIUM-01: the same run id under a
# different project id is never this caller's ownership). Missing,
# malformed (duplicate key) or unreadable ownership information is
# NOT-OURS (fail closed). Another project's lock or mutex is never changed
# or removed; a stale lock or mutex is never removed by age or force-taken
# (report it; its owner recovers it).
#
#   -Action lock          create <LockDir>\<Project>.lock (exclusive create) with
#                         the contract fields, state=reserving
#   -Action update        set state= in our own lock (project + run must match)
#   -Action unlock        remove our own lock (project + run must match)
#   -Action mutex-acquire create <LockDir>\reserve.mutex (exclusive create),
#                         retrying for at most -WaitS seconds
#   -Action mutex-release remove reserve.mutex if it names our project + run
# Prints one result word (LOCK-OK, LOCK-HELD, UPDATED, RELEASED, ABSENT,
# MUTEX-OK, MUTEX-BUSY, NOT-OURS, BAD-INPUT); exit 0 on success, 3 otherwise.
param(
  [Parameter(Mandatory=$true)][ValidateSet('lock','update','unlock','mutex-acquire','mutex-release')][string]$Action,
  [Parameter(Mandatory=$true)][string]$LockDir,
  [Parameter(Mandatory=$true)][string]$Project,
  [Parameter(Mandatory=$true)][string]$RunId,
  [string]$Vms='', [string]$MemGiB='', [string]$DiskGiB='', [string]$Exclusive='none',
  [string]$State='', [string]$Owner='', [int]$WaitS=120
)
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ErrorActionPreference='Stop'
if ($Project -notmatch '^[a-z0-9][a-z0-9_-]{0,39}$' -or $RunId -notmatch '^[A-Za-z0-9._-]{1,64}$') { 'BAD-INPUT'; exit 3 }
if (-not (Test-Path -LiteralPath $LockDir -PathType Container)) { 'BAD-INPUT lock directory missing'; exit 3 }
$lock=Join-Path $LockDir "$Project.lock"
$mutex=Join-Path $LockDir 'reserve.mutex'
function Write-New([string]$path, [string]$text) {
  $fs=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try { $b=[Text.Encoding]::ASCII.GetBytes($text); $fs.Write($b,0,$b.Length); $fs.Flush($true) } finally { $fs.Close() }
}
function Names-Owner([string]$path) {
  # Ownership is the pair (project_id, run_id), each exactly once, matched
  # case-sensitively. Anything else - a missing line, a duplicate, another
  # project with the same run id, an unreadable file - is not ours.
  $lines=$null
  try { $lines=@(Get-Content -LiteralPath $path -TotalCount 200) } catch { return $false }
  $p=@($lines | ? { $_ -match '^project_id=' })
  $r=@($lines | ? { $_ -match '^run_id=' })
  return ($p.Count -eq 1 -and $r.Count -eq 1 -and
          (($p[0] -replace '^project_id=','').Trim() -ceq $Project) -and
          (($r[0] -replace '^run_id=','').Trim() -ceq $RunId))
}
$now=(Get-Date).ToUniversalTime().ToString('o')
switch ($Action) {
  'lock' {
    if ($Vms -notmatch '^([A-Za-z0-9._-]{1,64})(,[A-Za-z0-9._-]{1,64})*$' -or $MemGiB -notmatch '^[0-9]{1,4}(\.[0-9]{1,2})?$' -or
        $DiskGiB -notmatch '^[0-9]{1,5}(\.[0-9]{1,2})?$' -or $Exclusive -notmatch '^(none|host)$' -or $Owner -notmatch '^[A-Za-z0-9 _.()-]{1,80}$') { 'BAD-INPUT'; exit 3 }
    $t="hostshare_contract=1`r`nproject_id=$Project`r`nrun_id=$RunId`r`nowner=$Owner`r`nreserved_vms=$Vms`r`nreserved_mem_gib=$MemGiB`r`nreserved_disk_gib=$DiskGiB`r`nexclusive=$Exclusive`r`nreserved_utc=$now`r`nstate=reserving`r`ncreated_utc=$now`r`n"
    try { Write-New $lock $t } catch { 'LOCK-HELD'; exit 3 }
    "LOCK-OK $RunId"; exit 0
  }
  'update' {
    if ($State -notmatch '^(reserving|active|releasing|recovery-needed)$') { 'BAD-INPUT'; exit 3 }
    if (-not (Test-Path -LiteralPath $lock)) { 'ABSENT'; exit 3 }
    if (-not (Names-Owner $lock)) { 'NOT-OURS'; exit 3 }
    $lines=@(Get-Content -LiteralPath $lock | ? { $_ -notmatch '^state=' -and $_ -notmatch '^state_utc=' })
    $t=(($lines + "state=$State" + "state_utc=$now") -join "`r`n") + "`r`n"
    $fs=[IO.File]::Open($lock,[IO.FileMode]::Truncate,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $b=[Text.Encoding]::ASCII.GetBytes($t); $fs.Write($b,0,$b.Length); $fs.Flush($true) } finally { $fs.Close() }
    "UPDATED $State"; exit 0
  }
  'unlock' {
    if (-not (Test-Path -LiteralPath $lock)) { 'ABSENT'; exit 0 }
    if (-not (Names-Owner $lock)) { 'NOT-OURS'; exit 3 }
    Remove-Item -LiteralPath $lock; 'RELEASED'; exit 0
  }
  'mutex-acquire' {
    $t="project_id=$Project`r`nrun_id=$RunId`r`ncreated_utc=$now`r`n"
    $deadline=(Get-Date).AddSeconds([math]::Max(0,[math]::Min($WaitS,600)))
    while ($true) {
      try { Write-New $mutex $t; "MUTEX-OK $RunId"; exit 0 } catch { }
      if ((Get-Date) -ge $deadline) { 'MUTEX-BUSY'; exit 3 }
      Start-Sleep -Seconds 2
    }
  }
  'mutex-release' {
    if (-not (Test-Path -LiteralPath $mutex)) { 'ABSENT'; exit 0 }
    if (-not (Names-Owner $mutex)) { 'NOT-OURS'; exit 3 }
    Remove-Item -LiteralPath $mutex; 'RELEASED'; exit 0
  }
}
