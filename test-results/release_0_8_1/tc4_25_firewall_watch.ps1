# Read-only: log every change to the Windows Firewall rules in group AlgoGuard (TC4-25).
# Stops when rules that appeared are gone again (a block, then its unblock), or after -Minutes.
param([string]$Log, [int]$Minutes = 45, [int]$Every = 3)
$end = (Get-Date).AddMinutes($Minutes)
$last = $null
$sawBlock = $false
"$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') watching group AlgoGuard" | Out-File -FilePath $Log -Encoding utf8
while ((Get-Date) -lt $end) {
    $rules = @(Get-NetFirewallRule -Group 'AlgoGuard' -ErrorAction SilentlyContinue | ForEach-Object {
        $filter = $_ | Get-NetFirewallAddressFilter
        [pscustomobject]@{
            name = $_.DisplayName; group = $_.Group; direction = [string]$_.Direction
            action = [string]$_.Action; enabled = [string]$_.Enabled; profile = [string]$_.Profile
            remote = (@($filter.RemoteAddress) -join ','); description = $_.Description
        }
    } | Sort-Object name, direction)
    $now = ConvertTo-Json -InputObject $rules -Compress -Depth 3
    if ($now -ne $last) {
        "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $($rules.Count) rule(s): $now" |
            Out-File -FilePath $Log -Append -Encoding utf8
        if ($rules.Count -gt 0) { $sawBlock = $true }
        elseif ($sawBlock) {
            "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') the rules are gone after a block: done" |
                Out-File -FilePath $Log -Append -Encoding utf8
            exit 0
        }
        $last = $now
    }
    Start-Sleep -Seconds $Every
}
"$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') stopped after $Minutes minutes" |
    Out-File -FilePath $Log -Append -Encoding utf8
