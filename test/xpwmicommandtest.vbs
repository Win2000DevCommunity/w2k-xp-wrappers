'===========================================================================
' xpwmicommandtest.vbs -- on-target test of Windows XP's command wmic on Windows 2000.
'
' The same script runs on Windows XP, whose wmic.exe is the reference. What the command
' says is compared with what WMI says to this script: the operating system, a query with
' LIKE, every output format, a file instead of the screen, a method, a program started
' with it, wrong input, commands through a pipe, and all aliases there are, each with the
' number of objects it is to find. At the end many commands run at the same time.
'
'     cscript //nologo xpwmicommandtest.vbs [/server:NAME /user:NAME /password:WORD]
'                                           [/stress:N] [/together:N] [/noaliases]
'
'     /server ...    everything is asked of another computer (Windows 2000, with ExWrapper
'                    or without, or Windows XP), by one of its administrators
'     /stress:N      so many commands one after the other (20)
'     /together:N    so many at the same time (8), as often
'     /noaliases     without the aliases, which take some minutes
'
' Its own settings come first: Windows XP's WMI keeps the folder of its logs in the registry
' as plain text with a backslash at its end, and wmic.exe does not work without that.
' A command that does not end is counted as failed and ended after two minutes.
'
' OUTPUT: "XPWMICMD: PASS|FAIL|INFO <check> <value>" and "XPWMICMD: RESULT pass=<n>
' fail=<m>"; the exit code is the number of failed checks.
'===========================================================================
Option Explicit

Const HKEY_LOCAL_MACHINE = &H80000002
Const REG_SZ = 1
Const COMMAND_LIMIT_SECONDS = 120
Const wbemFlagReturnImmediately = 16
Const wbemFlagForwardOnly = 32
Const wbemImpersonationLevelImpersonate = 3
Const wbemPrivilegeFirst = 1            ' SeCreateTokenPrivilege
Const wbemPrivilegeLast = 26            ' SeEnableDelegationPrivilege

' Aliases that list files, events or installed programs: too many, or too slow.
Const LONG_LISTS = " datafile fsdir ntevent product shadowcopy softwareelement softwarefeature "
' What changes from one moment to the next, by the command itself for one.
Const CHANGING_LISTS = " process job netuse netlogin "

Dim passed, failed, shell, files, folder, answerFile, services, server, computerSwitches, computerName
passed = 0
failed = 0
Set shell = CreateObject("WScript.Shell")
Set files = CreateObject("Scripting.FileSystemObject")

Sub Say(line)
  WScript.Echo "XPWMICMD: " & line
End Sub

Function Check(isRight, what, value)
  If isRight Then
    passed = passed + 1
    Say "PASS " & what & " " & value
  Else
    failed = failed + 1
    Say "FAIL " & what & " " & value
  End If
  Check = isRight
End Function

Function Setting(name, usual)
  Setting = usual
  If WScript.Arguments.Named.Exists(name) Then Setting = WScript.Arguments.Named(name)
End Function

'---------------------------------------------------------------------------
' The command.
'---------------------------------------------------------------------------
' What stands in a file. wmic writes two bytes for a character into a file, and one for what it
' says of itself, also into the same: here it is read as bytes, and those that are 0 are left out.
Function TextOf(path)
  Dim stream
  TextOf = ""
  If Not files.FileExists(path) Then Exit Function
  If files.GetFile(path).Size = 0 Then Exit Function
  Set stream = CreateObject("ADODB.Stream")
  stream.Type = 2
  stream.Charset = "iso-8859-1"
  stream.Open
  stream.LoadFromFile path
  TextOf = Replace(Replace(stream.ReadText, Chr(0), ""), ChrW(255) & ChrW(254), "")
  stream.Close
End Function

' A line for the command interpreter, whose output goes to the file "answer.txt" in `where`,
' where it runs: wmic keeps a file in the current folder while its input is not a keyboard.
Function StartedIn(where, line)
  Set StartedIn = shell.Exec("cmd /c cd /d """ & where & """ & " & line & " > answer.txt 2>&1")
End Function

Function Started(line)
  Set Started = StartedIn(folder, line)
End Function

' The exit code; -1: it had to be ended.
Function EndOf(process)
  Dim waited
  waited = 0
  Do While process.Status = 0 And waited < COMMAND_LIMIT_SECONDS * 20
    WScript.Sleep 50
    waited = waited + 1
  Loop
  EndOf = -1
  If process.Status <> 0 Then EndOf = process.ExitCode Else process.Terminate
End Function

Function Wmic(arguments)
  Wmic = "wmic " & computerSwitches & arguments & " < nul"
End Function

' The answer of a command, which is to end with the exit code 0.
Function AnswerTo(arguments, what)
  Dim code
  code = EndOf(Started(Wmic(arguments)))
  AnswerTo = TextOf(answerFile)
  If code <> 0 Then Check False, what, "exit code " & code & ": " & FirstWords(AnswerTo)
End Function

Function FirstWords(text)
  FirstWords = Left(Trim(Replace(Replace(text, vbCr, " "), vbLf, " ")), 160)
End Function

Function Contains(text, part)
  Contains = InStr(1, text, part, vbTextCompare) > 0
End Function

' How many lines begin with `name`=, in an answer in the format "value".
Function CountOfValues(text, name)
  Dim line
  CountOfValues = 0
  For Each line In Split(Replace(text, vbCr, vbLf), vbLf)
    If LCase(Left(line, Len(name) + 1)) = LCase(name) & "=" Then CountOfValues = CountOfValues + 1
  Next
End Function

'---------------------------------------------------------------------------
' What WMI says itself.
'---------------------------------------------------------------------------
' wmic switches all of a user's privileges on: with them WMI shows more of some things, such
' as the settings of users who are not logged on.
Sub SwitchPrivilegesOn(security)
  Dim privilege
  On Error Resume Next
  For privilege = wbemPrivilegeFirst To wbemPrivilegeLast
    security.Privileges.Add privilege, True
  Next
End Sub

Function Namespace(name)
  Dim locator
  Set locator = CreateObject("WbemScripting.SWbemLocator")
  SwitchPrivilegesOn locator.Security_
  If server = "" Then
    Set Namespace = locator.ConnectServer(".", name)
  Else
    Set Namespace = locator.ConnectServer(server, name, Setting("user", ""), Setting("password", ""))
  End If
  Namespace.Security_.ImpersonationLevel = wbemImpersonationLevelImpersonate
  SwitchPrivilegesOn Namespace.Security_
End Function

' The number of objects a query finds; -1: it cannot be answered.
Function CountOf(query)
  Dim found
  On Error Resume Next
  CountOf = 0
  For Each found In services.ExecQuery(query, "WQL", wbemFlagReturnImmediately + wbemFlagForwardOnly)
    If Err.Number <> 0 Then Exit For
    CountOf = CountOf + 1
  Next
  If Err.Number <> 0 Then CountOf = -1
End Function

'---------------------------------------------------------------------------
' The parts.
'---------------------------------------------------------------------------
Sub TestLogFolder()
  Dim registry, names, types, index, value, isRight
  Set registry = CreateObject("WbemScripting.SWbemLocator").ConnectServer(".", "root\default").Get("StdRegProv")
  registry.EnumValues HKEY_LOCAL_MACHINE, "SOFTWARE\Microsoft\WBEM\CIMOM", names, types
  isRight = False
  For index = 0 To UBound(names)
    If LCase(names(index)) = "logging directory" And types(index) = REG_SZ Then
      registry.GetStringValue HKEY_LOCAL_MACHINE, "SOFTWARE\Microsoft\WBEM\CIMOM", names(index), value
      isRight = Right(value, 1) = "\"
    End If
  Next
  Check isRight, "the-folder-of-the-logs", value
  If isRight Then Check files.FolderExists(value), "... is-there", ""
End Sub

Sub TestQueries()
  Dim system, answer, expected
  For Each system In services.ExecQuery("SELECT * FROM Win32_OperatingSystem")
    computerName = system.CSName
    Say "INFO " & computerName & ": " & system.Caption & " " & system.Version
    answer = AnswerTo("os get Caption,CSName,Version /value", "os")
    Check Contains(answer, "CSName=" & computerName) And Contains(answer, "Version=" & system.Version), "os", FirstWords(answer)
  Next
  expected = CountOf("SELECT Name FROM Win32_Service WHERE Name LIKE 's%'")
  answer = AnswerTo("service where ""name like 's%'"" get Name /value", "like")
  Check CountOfValues(answer, "Name") = expected And expected > 0, "like", CountOfValues(answer, "Name") & " of " & expected
  answer = AnswerTo("path Win32_Service where ""Name='winmgmt'"" get State /value", "path")
  Check Contains(answer, "State=Running"), "path", FirstWords(answer)
  answer = AnswerTo("/namespace:\\root path __Namespace get Name /value", "namespace")
  Check Contains(answer, "Name=CIMV2") And Contains(answer, "Name=default"), "namespace", CountOfValues(answer, "Name") & " namespaces"
  answer = AnswerTo("process call create ""cmd /c exit""", "method")
  Check Contains(answer, "ReturnValue = 0"), "a-method-with-an-argument", ""
End Sub

Sub TestFormats()
  Dim format, answer, path
  For Each format In Array("csv", "hform", "htable", "list", "mof", "rawxml", "table", "value", "htable:""sortby=Name""", _
                           "texttablewsys", "textvaluelist", "xml")
    answer = AnswerTo("process where ""Name='csrss.exe'"" get Name,ProcessId /format:" & format, "format " & format)
    Check Contains(answer, "csrss.exe"), "format " & format, Len(answer) & " characters"
  Next
  answer = AnswerTo("os get CSName /format:csv", "csv")
  Check Contains(answer, "Node,CSName") And Contains(answer, computerName & "," & computerName), "csv-names-the-computer", FirstWords(answer)
  path = files.BuildPath(folder, "output file.txt")
  AnswerTo "/output:""" & path & """ os get CSName /value", "output"
  Check Contains(TextOf(path), "CSName=" & computerName), "into-a-file", ""
  AnswerTo "/append:""" & path & """ os get CSName /value", "append"
  Check CountOfValues(TextOf(path), "CSName") = 2, "behind-what-is-in-it", ""
End Sub

' Its messages come in the language of its file; it is the exit code that counts.
Sub TestWrongInput()
  Dim line, code
  For Each line In Array("nosuchalias", "path NoSuchClass get x", "os get NoSuchProperty", "process where ""name like"" get name", _
                         "os get Version /format:nosuchformat")
    code = EndOf(Started(Wmic(line)))
    Check code <> 0 And code <> -1 And code <> -1073741819, "wrong-input " & Split(line)(0), Hex(code) & " " & FirstWords(TextOf(answerFile))
  Next
  code = EndOf(Started("wmic /? < nul"))
  Check code = 0 And Len(TextOf(answerFile)) > 1000, "its-help", Len(TextOf(answerFile)) & " characters"
End Sub

' Commands one after the other, as somebody types them.
Sub TestPipe()
  Dim code, answer
  code = EndOf(Started("(echo " & computerSwitches & "os get CSName /value& echo " & computerSwitches & _
                       "service where ""name='winmgmt'"" get State /value& echo quit) | wmic"))
  answer = TextOf(answerFile)
  Check code = 0 And Contains(answer, "CSName=" & computerName) And Contains(answer, "State=Running"), "through-a-pipe", ""
End Sub

' Every alias finds as many objects as the query it stands for.
Sub TestAliases()
  Dim alias, name, expected, found, answer, count, code
  count = 0
  For Each alias In CreateObject("WbemScripting.SWbemLocator").ConnectServer(".", "root\cli").ExecQuery("SELECT * FROM MSFT_CliAlias")
    name = LCase(alias.FriendlyName)
    count = count + 1
    If InStr(LONG_LISTS, " " & name & " ") = 0 And name <> "alias" Then
      expected = CountOf(alias.Target)
      code = EndOf(Started(Wmic(name & " get __PATH /value")))
      answer = TextOf(answerFile)
      found = CountOfValues(answer, "__PATH")
      If expected <= 0 Then                         ' there is none, or nobody has the class: wmic says so and ends
        Check found = 0 And code <> -1 And code <> -1073741819, "alias " & name, "nothing there: " & FirstWords(answer)
      ElseIf InStr(CHANGING_LISTS, " " & name & " ") > 0 Then
        Check found > 0 And code = 0, "alias " & name, found & " (" & expected & " just before)"
      Else
        Check found = expected And code = 0, "alias " & name, found & " of " & expected & " " & Hex(code)
      End If
    End If
  Next
  Check count > 70, "aliases", count
End Sub

Sub TestOneAfterTheOther(times)
  Dim run, wrong, began, code
  wrong = 0
  began = Timer
  For run = 1 To times
    code = EndOf(Started(Wmic("os get CSName /value")))
    If code <> 0 Or Not Contains(TextOf(answerFile), "CSName=" & computerName) Then wrong = wrong + 1
  Next
  Check wrong = 0, "one-after-the-other", times & " times, " & wrong & " wrong, " & FormatNumber(Timer - began, 1) & " s"
End Sub

Sub TestTogether(together, rounds)
  Dim processes(), places(), number, round_, wrong, answer, code
  ReDim processes(together - 1)
  ReDim places(together - 1)
  For number = 0 To together - 1
    places(number) = files.BuildPath(folder, "place" & number)
    files.CreateFolder places(number)
  Next
  wrong = 0
  For round_ = 1 To rounds
    For number = 0 To together - 1
      Set processes(number) = StartedIn(places(number), Wmic("service where ""name like 's%'"" get Name /format:csv"))
    Next
    For number = 0 To together - 1
      code = EndOf(processes(number))
      answer = TextOf(files.BuildPath(places(number), "answer.txt"))
      If code <> 0 Or Not Contains(answer, "Spooler") Then
        wrong = wrong + 1
        If wrong < 4 Then Say "INFO together: " & code & " " & FirstWords(answer)
      End If
    Next
  Next
  Check wrong = 0, "many-at-the-same-time", rounds & " times " & together & ", " & wrong & " wrong"
End Sub

Sub Main()
  server = Setting("server", "")
  computerSwitches = ""
  If server <> "" Then
    computerSwitches = "/node:""" & server & """ /user:""" & Setting("user", "") & """ /password:""" & Setting("password", "") & """ "
  End If
  folder = files.BuildPath(files.GetSpecialFolder(2), "xpwmicommandtest")
  If files.FolderExists(folder) Then files.DeleteFolder folder, True
  files.CreateFolder folder
  answerFile = files.BuildPath(folder, "answer.txt")
  Set services = Namespace("root\cimv2")

  TestLogFolder
  TestQueries
  TestFormats
  TestWrongInput
  TestPipe
  If Not WScript.Arguments.Named.Exists("noaliases") Then TestAliases
  TestOneAfterTheOther CLng(Setting("stress", 20))
  TestTogether CLng(Setting("together", 8)), 3
  files.DeleteFolder folder, True
  Say "RESULT pass=" & passed & " fail=" & failed
  WScript.Quit failed
End Sub

Main
