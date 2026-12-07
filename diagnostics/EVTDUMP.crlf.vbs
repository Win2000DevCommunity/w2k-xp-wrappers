' EVTDUMP.VBS -- export (or clear) one Windows NT event log through WMI, which
' is built into Windows 2000, for the offline post-mortem of a test run.
' The export is written as Unicode, so localized event text of any Windows
' 2000 language edition survives intact.
' usage: cscript //nologo EVTDUMP.VBS <LogfileName> <OutputFile>
'        cscript //nologo EVTDUMP.VBS /clear <LogfileName>
' (A full Windows 2000 event log -- 512 KB, "overwrite events older than 7
' days" by default -- silently discards new events, so a test run clears the
' logs it will later export.)
Option Explicit
Dim service, events, item, fso, output, strings, i, text, logs, logFile
If WScript.Arguments.Count < 2 Then WScript.Quit 2
Set service = GetObject("winmgmts:{impersonationLevel=impersonate,(Security,Backup)}!\\.\root\cimv2")
If LCase(WScript.Arguments(0)) = "/clear" Then
    Set logs = service.ExecQuery("SELECT * FROM Win32_NTEventlogFile WHERE LogfileName='" & WScript.Arguments(1) & "'")
    For Each logFile In logs
        logFile.ClearEventlog()
    Next
    WScript.Quit 0
End If
Set events = service.ExecQuery("SELECT * FROM Win32_NTLogEvent WHERE Logfile='" & WScript.Arguments(0) & "'")
Set fso = CreateObject("Scripting.FileSystemObject")
Set output = fso.CreateTextFile(WScript.Arguments(1), True, True)
For Each item In events
    text = ""
    If Not IsNull(item.Message) Then text = item.Message
    text = Replace(Replace(text, vbCr, " "), vbLf, " ")
    strings = ""
    If Not IsNull(item.InsertionStrings) Then
        For i = 0 To UBound(item.InsertionStrings)
            strings = strings & "[" & item.InsertionStrings(i) & "]"
        Next
    End If
    output.WriteLine item.TimeGenerated & " | " & item.Type & " | " & item.SourceName & " | " & _
                     item.EventCode & " | " & text & " | " & strings
Next
output.Close
