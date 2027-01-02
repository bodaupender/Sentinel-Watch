# Only inspect the Windows registrations. Never start, stop or reconfigure them.
function Test-SentinelWatchManagedLocal {
    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        $task = Get-ScheduledTask -TaskName 'SentinelWatch-Backend-Local' -ErrorAction SilentlyContinue
        if ($task) { return $true }
    }
    # Avoid starting a console agent alongside the registered Windows service.
    return [bool](Get-Service -Name 'SentinelWatchAgent' -ErrorAction SilentlyContinue)
}
