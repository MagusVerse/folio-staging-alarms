# The alarms on the owner's computer (FOLIO-17 section C, piece B, 2026-12-02): run by Task Scheduler from the owner's own
# copy of the alarm repo, "only when the user is logged on" so its notice can be seen. It runs the same alarms as GitHub
# Actions, keeps every run's lines - each run's last line dated, its proof (Build Standard section 12) - in a log of its
# own, and on an alarm shows a notice on the screen. The owner schedules it (arch/build-run-release.md, *The alarms*);
# nothing here changes a setting.
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$logDir = Join-Path $env:LOCALAPPDATA 'MagusVerse'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'alarms.log'
# Node's output, errors included, as plain lines: never a stop on what node writes to its error stream.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = 'node'
$psi.Arguments = '"' + (Join-Path $here 'alarms.js') + '" "' + (Join-Path $here 'settings.json') + '"'
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$code = 1
$out = @()
try {
    $p = [System.Diagnostics.Process]::Start($psi)
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $code = $p.ExitCode
    $out = ($stdout + $stderr) -split "`r?`n" | Where-Object { $_ -ne '' }
} catch {
    $out = @('ALARM  alarms: node could not be started: ' + $_.Exception.Message)
}
$lines = @('---- ' + (Get-Date -Format 'yyyy-MM-dd HH:mm') + ' exit ' + $code) + $out
# The log kept under 1 MB: its newest 2000 lines read first, then written back, never read and written at once.
$old = @()
if (Test-Path $log) { $old = @(Get-Content -Path $log -Tail 2000) }
Set-Content -Path $log -Value ($old + $lines) -Encoding UTF8
if ($code -ne 0) {
    Add-Type -AssemblyName System.Windows.Forms
    $alarms = ($out | Where-Object { $_ -like 'ALARM*' }) -join "`n"
    if (-not $alarms) { $alarms = 'The alarms ended with exit code ' + $code + '.' }
    [System.Windows.Forms.MessageBox]::Show("MagusVerse alarms:`n`n" + $alarms + "`n`nThe log: " + $log, 'MagusVerse alarm', 'OK', 'Warning') | Out-Null
}
exit $code
