# Read-only facts for hostshare_policy.py (Owner #69 section 2; Owner #70
# C69-AUDIT-M01 / M03 and the shared reservation contract). Changes nothing on
# the host except a 16 MiB probe file in the Sinter tmp directory, written,
# flushed and removed in each sample. Never stops, changes or reads the disks
# of another project's VM. Reads the lock files in the shared lock directory
# only for the reservation contract keys (hostshare_contract, project_id,
# project, run_id, reserved_vms, reserved_mem_gib, reserved_disk_gib,
# exclusive, state); every other line is ignored and never printed. Never
# changes or removes a lock file.
# Any failure to list or read what the decision needs prints GATHER=failed
# (an empty listing is "listed" with count 0; a failed listing is a failure).
# Host identifiers are parameters (private values file), never in this file.
param(
  [Parameter(Mandatory=$true)][string]$VolumeSerial,
  [Parameter(Mandatory=$true)][string]$VolumeLabel,
  [Parameter(Mandatory=$true)][string]$VolumeDevice,
  [Parameter(Mandatory=$true)][string]$LockDir,
  [Parameter(Mandatory=$true)][string]$ProbeDir,
  [int]$Samples=5,
  [int]$IntervalSec=5
)
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$ErrorActionPreference='Stop'
$ok=$true
$keyRe=@{
  'hostshare_contract'='^1$'; 'project_id'='^[a-z0-9][a-z0-9_-]{0,39}$'; 'project'='^[A-Za-z0-9 _.-]{1,60}$';
  'run_id'='^[A-Za-z0-9._-]{1,64}$'; 'reserved_vms'='^([A-Za-z0-9._-]{1,64})?(,[A-Za-z0-9._-]{1,64})*$';
  'reserved_mem_gib'='^[0-9]{1,4}(\.[0-9]{1,2})?$'; 'reserved_disk_gib'='^[0-9]{1,5}(\.[0-9]{1,2})?$';
  'exclusive'='^(none|host)$'; 'state'='^(reserving|active|releasing|recovery-needed)$'
}
function Read-Lock([string]$path) {
  # -> hashtable of contract keys, or a 'reason' key when malformed
  $seen=@{}; $out=@{}
  foreach ($line in @(Get-Content -LiteralPath $path -TotalCount 200 -ErrorAction Stop)) {
    if ($line -notmatch '^\s*([A-Za-z_]+)\s*[=:]\s*(.*?)\s*$') { continue }
    $k=$Matches[1].ToLower(); $v=$Matches[2]
    if (-not $keyRe.ContainsKey($k)) { continue }
    if ($seen.ContainsKey($k)) { return @{ reason="duplicate-$k" } }
    $seen[$k]=1
    if ($v -cnotmatch $keyRe[$k]) { return @{ reason="bad-$k" } }
    $out[$k]=($v -replace ' ','_')
  }
  return $out
}
try {
  $vol=Get-CimInstance Win32_Volume -Filter "DriveLetter='E:'"
  $id=(('{0:X8}' -f $vol.SerialNumber) -eq $VolumeSerial -and $vol.Label -eq $VolumeLabel -and $vol.DeviceID -eq $VolumeDevice)
  "FACT E_IDENTITY=$(if ($id) {'ok'} else {'differs'})"
  "FACT E_FREE_GIB=$([math]::Round($vol.FreeSpace/1GB,1))"
  $o=Get-CimInstance Win32_OperatingSystem
  "FACT HOST_MEM_FREE_GIB=$([math]::Round($o.FreePhysicalMemory/1MB,1)) HOST_MEM_TOTAL_GIB=$([math]::Round($o.TotalVisibleMemorySize/1MB,1))"
  $vms=@(Get-VM)
  foreach ($v in $vms) {
    $com=(Get-VMComPort -VMName $v.Name -Number 1).Path; if (-not $com) { $com='none' }
    "VM name=$($v.Name) id=$($v.VMId) state=$($v.State) dyn=$($v.DynamicMemoryEnabled) startupGiB=$([math]::Round($v.MemoryStartup/1GB,2)) maxGiB=$([math]::Round($v.MemoryMaximum/1GB,2)) assignedGiB=$([math]::Round($v.MemoryAssigned/1GB,2)) cpu=$($v.CPUUsage) path=$($v.Path -replace ' ','_') com=$(if ($com -eq 'none') {'none'} else {'pipe'})"
  }
  foreach ($n in @($vms | Get-VMNetworkAdapter)) {
    $v4=@($n.IPAddresses | ? { $_ -notmatch ':' }) -join '/'
    $v6=@($n.IPAddresses | ? { $_ -match ':' }) -join '/'
    "NIC vm=$($n.VMName) mac=$($n.MacAddress) dynmac=$($n.DynamicMacAddressEnabled) switch=$("$($n.SwitchName)" -replace ' ','_') ip=$v4 ip6=$v6"
  }
  # ARP / neighbour table of the host (IPv4), as the start script reads it
  $arp=@(arp -a); if ($LASTEXITCODE -ne 0) { throw 'arp failed' }
  foreach ($line in $arp) {
    if ($line -match '^\s*((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)') {
      $m=($Matches[2] -replace '-','').ToUpper()
      if ($m -ne 'FFFFFFFFFFFF' -and -not $m.StartsWith('01005E')) { "ARP ip=$($Matches[1]) mac=$m type=$($Matches[3])" }
    }
  }
  "FACT ARP=listed"
  # shared lock directory: must exist and be listable; an empty listing is fine
  if (-not (Test-Path -LiteralPath $LockDir -PathType Container)) { throw 'lock directory missing' }
  $files=@(Get-ChildItem -LiteralPath $LockDir -File -Force -ErrorAction Stop)
  $locks=@($files | ? { $_.Name -ne 'reserve.mutex' })
  foreach ($l in $locks) {
    $rd='yes'; $c=@{}
    try { $c=Read-Lock $l.FullName } catch { $rd='no' }
    $mal='no'; $why=''
    if ($c.ContainsKey('reason')) { $mal='yes'; $why=$c['reason'] }
    $con=if ($c['hostshare_contract'] -eq '1') {'1'} else {'legacy'}
    $parts=@("name=$($l.Name -replace ' ','_')", "readable=$rd", "malformed=$mal", "contract=$con")
    if ($why) { $parts+="reason=$why" }
    foreach ($k in 'project_id','run_id','reserved_vms','reserved_mem_gib','reserved_disk_gib','exclusive','state') {
      if ($c.ContainsKey($k)) { $parts+="$k=$($c[$k])" }
    }
    "LOCK $($parts -join ' ')"
  }
  "FACT LOCKS=listed LOCK_COUNT=$($locks.Count)"
  $mx=Join-Path $LockDir 'reserve.mutex'
  if (Test-Path -LiteralPath $mx) {
    $r=@(Get-Content -LiteralPath $mx -TotalCount 20 -ErrorAction Stop | ? { $_ -match '^run_id=' })
    if ($r.Count -ne 1) { "FACT MUTEX=malformed" } else { "FACT MUTEX=held-by:$(($r[0] -replace '^run_id=','').Trim())" }
  } else { "FACT MUTEX=absent" }
  $b=New-Object byte[] (64MB); $h=[Security.Cryptography.SHA256]::Create()
  for ($i=0; $i -lt $Samples; $i++) {
    $vc=(@(Get-VM | ? { $_.State -ne 'Off' }) | Measure-Object -Property CPUUsage -Sum).Sum; if ($vc -eq $null) { $vc=0 }
    $sw=[Diagnostics.Stopwatch]::StartNew(); [void]$h.ComputeHash($b); $c=$sw.ElapsedMilliseconds
    $f=Join-Path $ProbeDir ("hostshare-probe-{0}.bin" -f $PID)
    $sw=[Diagnostics.Stopwatch]::StartNew(); $fs=[IO.File]::Open($f,'CreateNew','Write','None'); try { $fs.Write($b,0,16MB); $fs.Flush($true) } finally { $fs.Close(); Remove-Item -LiteralPath $f }; $w=$sw.ElapsedMilliseconds
    "SAMPLE i=$i vmcpu=$vc cpu_ms=$c io_ms=$w"
    if ($i -lt $Samples-1) { Start-Sleep -Seconds $IntervalSec }
  }
} catch { $ok=$false; "# gather failed: $($_.Exception.GetType().Name)" }
"FACT GATHER=$(if ($ok) {'complete'} else {'failed'})"
