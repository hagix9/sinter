# Read-only facts for hostshare_policy.py (Owner #69 section 2). Changes
# nothing on the host except a 16 MiB probe file in the Sinter tmp directory,
# written, flushed and removed in each sample. Never stops, changes or reads
# the disks of another project's VM; reads other projects' lock files only to
# find an explicit host exclusivity request (names and that line only).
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
try {
  $vol=Get-CimInstance Win32_Volume -Filter "DriveLetter='E:'"
  $id=(('{0:X8}' -f $vol.SerialNumber) -eq $VolumeSerial -and $vol.Label -eq $VolumeLabel -and $vol.DeviceID -eq $VolumeDevice)
  "FACT E_IDENTITY=$(if ($id) {'ok'} else {'differs'})"
  "FACT E_FREE_GIB=$([math]::Round($vol.FreeSpace/1GB,1))"
  $o=Get-CimInstance Win32_OperatingSystem
  "FACT HOST_MEM_FREE_GIB=$([math]::Round($o.FreePhysicalMemory/1MB,1)) HOST_MEM_TOTAL_GIB=$([math]::Round($o.TotalVisibleMemorySize/1MB,1))"
  foreach ($v in @(Get-VM)) {
    $com=(Get-VMComPort -VMName $v.Name -Number 1 -ErrorAction SilentlyContinue).Path; if (-not $com) { $com='none' }
    "VM name=$($v.Name) state=$($v.State) dyn=$($v.DynamicMemoryEnabled) startupGiB=$([math]::Round($v.MemoryStartup/1GB,2)) maxGiB=$([math]::Round($v.MemoryMaximum/1GB,2)) assignedGiB=$([math]::Round($v.MemoryAssigned/1GB,2)) cpu=$($v.CPUUsage) path=$($v.Path -replace ' ','_') com=$(if ($com -eq 'none') {'none'} else {'pipe'})"
  }
  foreach ($n in @(Get-VM | Get-VMNetworkAdapter)) { "NIC vm=$($n.VMName) mac=$($n.MacAddress) ip=$(($n.IPAddresses | ? { $_ -notmatch ':' }) -join '/')" }
  $lockf=Join-Path $LockDir 'sinter.lock'
  if (Test-Path -LiteralPath $lockf) { $r=(Get-Content -LiteralPath $lockf | ? { $_ -match '^run_id=' }) -replace '^run_id=',''; "FACT SINTER_LOCK=held-by:$r" } else { "FACT SINTER_LOCK=absent" }
  foreach ($l in @(Get-ChildItem -LiteralPath $LockDir -File -Force -ErrorAction SilentlyContinue)) {
    $ex=''; $rd='yes'
    try { $ex=((Get-Content -LiteralPath $l.FullName -TotalCount 40 -ErrorAction Stop | ? { $_ -match '^\s*exclusive\s*[=:]' }) -replace '^\s*exclusive\s*[=:]\s*','' | select -First 1) } catch { $rd='no' }
    "LOCK name=$($l.Name) exclusive=$($ex -replace '\s','') readable=$rd"
  }
  $b=New-Object byte[] (64MB); $h=[Security.Cryptography.SHA256]::Create()
  for ($i=0; $i -lt $Samples; $i++) {
    $vc=(@(Get-VM | ? { $_.State -ne 'Off' }) | Measure-Object -Property CPUUsage -Sum).Sum; if ($vc -eq $null) { $vc=0 }
    $sw=[Diagnostics.Stopwatch]::StartNew(); [void]$h.ComputeHash($b); $c=$sw.ElapsedMilliseconds
    $f=Join-Path $ProbeDir ("hostshare-probe-{0}.bin" -f $PID)
    $sw=[Diagnostics.Stopwatch]::StartNew(); $fs=[IO.File]::Open($f,'CreateNew','Write','None'); try { $fs.Write($b,0,16MB); $fs.Flush($true) } finally { $fs.Close(); Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }; $w=$sw.ElapsedMilliseconds
    "SAMPLE i=$i vmcpu=$vc cpu_ms=$c io_ms=$w"
    if ($i -lt $Samples-1) { Start-Sleep -Seconds $IntervalSec }
  }
} catch { $ok=$false; "# gather failed: $($_.Exception.GetType().Name)" }
"FACT GATHER=$(if ($ok) {'complete'} else {'failed'})"
