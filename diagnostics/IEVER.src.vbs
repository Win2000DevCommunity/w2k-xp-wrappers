' ==========================================================================
' IEVER.VBS -- report the Internet Explorer files and version on COM1 (via
' the caller's redirection): one "IEVER <file> <version>" line per file in
' the system folder (found through the shell, so WINNT or Windows alike) and
' the version Internet Explorer's setup recorded.
' ==========================================================================
Option Explicit
Dim fileSystem, systemFolder, shell, fileName, version
Set fileSystem = CreateObject("Scripting.FileSystemObject")
systemFolder = fileSystem.GetSpecialFolder(1)
For Each fileName In Array("shlwapi.dll", "urlmon.dll", "mshtml.dll", "wininet.dll", "comctl32.dll", "mlang.dll", "msxml3.dll")
    If fileSystem.FileExists(systemFolder & "\" & fileName) Then
        WScript.Echo "IEVER " & fileName & " " & fileSystem.GetFileVersion(systemFolder & "\" & fileName)
    Else
        WScript.Echo "IEVER " & fileName & " (absent)"
    End If
Next
Set shell = CreateObject("WScript.Shell")
On Error Resume Next
version = shell.RegRead("HKLM\SOFTWARE\Microsoft\Internet Explorer\Version")
If Err.Number <> 0 Then version = "(none)"
WScript.Echo "IEVER registry " & version
