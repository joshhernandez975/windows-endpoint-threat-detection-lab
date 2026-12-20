 $events = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        Id = 1
        StartTime = (Get-Date).AddMinutes(-2)
    }

    $results = foreach ($event in $events) {
        $fields = @{}

        foreach ($item in ([xml]$event.ToXml()).Event.EventData.Data) {
            $fields[$item.Name] = $item.'#text'
        }

        $name = Split-Path $fields.Image -Leaf

        if ($name -in @('whoami.exe', 'hostname.exe', 'ipconfig.exe') -and
            $fields.ParentImage -like '*\powershell.exe') {

            [PSCustomObject]@{
                Process = $name
                ParentGuid = $fields.ParentProcessGuid
                User = $fields.User
            }
        }
    }

    $results |
    Group-Object ParentGuid |
    ForEach-Object {
        $unique = @($_.Group.Process | Sort-Object -Unique)

        [PSCustomObject]@{
            ParentGuid = $_.Name
            Commands = $unique -join ', '
            DistinctCount = $unique.Count
            Detection = ($unique.Count -eq 3)
        }
    }

}
Test-DiscoveryActivity
