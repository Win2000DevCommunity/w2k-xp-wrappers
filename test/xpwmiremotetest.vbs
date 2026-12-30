'===========================================================================
' xpwmiremotetest.vbs -- on-target test of the WMI of another computer: queries
'                        with LIKE, objects, methods and events over the network.
'
' Two computers take part. The one that asks may be a Windows XP or a Windows 2000,
' with ExWrapper or without; so may the one that is asked:
'
'   asked has ExWrapper      the query arrives as it was written, and Windows XP's LIKE
'                            is understood in the service there (exwbem_calls.c);
'   only the asking one has  the query is made ready before it leaves (exwbem_query.c),
'                            and a plain Windows 2000 answers it.
'
' What the other computer says to a query with LIKE is compared with what is counted
' here, from all objects of the class.
'
'     cscript //nologo xpwmiremotetest.vbs SERVER USER PASSWORD [/plain]
'
'     /plain    the computer that is asked is a Windows 2000 without ExWrapper: it has
'               no Win32_PingStatus
'
' SERVER is the computer's name, USER one of its administrators, with a password: scripts
' cannot say "none". Notepad is started there for a moment, without a window.
'
' The asynchronous query is answered by calls in the other direction. A Windows XP SP2 or
' later lets nobody call back who is not a user it knows (two computers without a domain):
' from there it ends with "access is denied" whatever is asked, a plain Windows 2000, too,
' and is counted as INFO.
'
' OUTPUT: "XPWMIR: PASS|FAIL|INFO <check> <value>" and "XPWMIR: RESULT pass=<n>
' fail=<m>"; the exit code is the number of failed checks.
'===========================================================================
Option Explicit

Const wbemFlagReturnImmediately = 16
Const wbemFlagForwardOnly = 32
Const wbemImpersonationLevelImpersonate = 3
Const EVENT_WAIT_MS = 60000
Const ASYNCHRONOUS_WAIT_SECONDS = 60
Const REPETITIONS = 40

Dim passed, failed, server, isPlain, services, asyncObjects, asyncResult
passed = 0
failed = 0

Sub Say(line)
  WScript.Echo "XPWMIR: " & line
End Sub

Sub Check(isRight, what, value)
  If isRight Then
    passed = passed + 1
    Say "PASS " & what & " " & value
  Else
    failed = failed + 1
    Say "FAIL " & what & " " & value
  End If
End Sub

' No error since the last look: an error is shown and forgotten.
Sub NoError(what)
  If Err.Number = 0 Then
    Check True, what, ""
  Else
    Check False, what, Hex(Err.Number) & " " & Replace(Err.Description, vbCrLf, " ")
  End If
  Err.Clear
End Sub

Sub Finish()
  Say "RESULT pass=" & passed & " fail=" & failed
  WScript.Quit failed
End Sub

Function Ask(query)
  Set Ask = services.ExecQuery(query, "WQL", wbemFlagReturnImmediately + wbemFlagForwardOnly)
End Function

' The parts of the test catch their errors themselves ("On Error Resume Next" does not reach into the procedures
' that are called): an error in one of these counting functions ends it, and the part that asked sees it.

' How many objects the other computer answers a query with.
Function CountOf(query)
  Dim answer, count
  count = 0
  For Each answer In Ask(query)
    count = count + 1
  Next
  CountOf = count
End Function

' How many of all objects of a class have a name that begins so, counted here.
Function CountBeginning(className, beginning)
  Dim answer, count
  count = 0
  For Each answer In Ask("SELECT Name FROM " & className)
    If LCase(Left(answer.Name & "", Len(beginning))) = LCase(beginning) Then count = count + 1
  Next
  CountBeginning = count
End Function

Sub TestQueries()
  Dim question, className, beginning, expected, count, all, answer, wrong, repetition, beginningSo, others
  On Error Resume Next
  For Each question In Array("Win32_Service s", "Win32_Service w", "Win32_Process s", "Win32_SystemDriver p", _
                             "Win32_Environment p", "Win32_Group a")
    className = Split(question)(0)
    beginning = Split(question)(1)
    expected = CountBeginning(className, beginning)
    count = CountOf("SELECT * FROM " & className & " WHERE Name LIKE '" & beginning & "%'")
    Check Err.Number = 0 And count = expected And count > 0, "like " & question, _
          count & " of " & expected & " " & Hex(Err.Number)
    Err.Clear
  Next

  all = CountOf("SELECT Name FROM Win32_Service")
  count = CountOf("SELECT Name FROM Win32_Service WHERE NOT Name LIKE 's%'")
  Check Err.Number = 0 And count + CountBeginning("Win32_Service", "s") = all, "not-like", _
        count & " of " & all & " " & Hex(Err.Number)
  Err.Clear

  wrong = 0
  count = 0
  For Each answer In Ask("SELECT Name, State FROM Win32_Service WHERE Name LIKE '[a-m]%' AND State = 'Running'")
    count = count + 1
    If LCase(answer.Name) < "a" Or LCase(answer.Name) >= "n" Or answer.State <> "Running" Then wrong = wrong + 1
  Next
  Check Err.Number = 0 And count > 0 And wrong = 0, "each-answer-meets-both-conditions", _
        count & " answers, " & wrong & " wrong " & Hex(Err.Number)
  Err.Clear

  ' Those that begin so and those that do not are all there are, each time.
  wrong = 0
  For repetition = 1 To REPETITIONS
    beginningSo = CountOf("SELECT Name FROM Win32_Service WHERE Name LIKE 's%'")
    others = CountOf("SELECT Name FROM Win32_Service WHERE NOT Name LIKE 's%'")
    If beginningSo = 0 Or beginningSo + others <> all Then wrong = wrong + 1
  Next
  Check Err.Number = 0 And wrong = 0, "the-same-again-and-again", _
        REPETITIONS & " times, " & wrong & " wrong " & Hex(Err.Number)
  Err.Clear
End Sub

Sub TestObjects()
  Dim answer
  On Error Resume Next
  Set answer = services.Get("Win32_Service.Name=""lanmanserver""")
  Check Err.Number = 0 And answer.State = "Running", "an-object-by-its-path", Hex(Err.Number)
  Err.Clear
  If isPlain Then Exit Sub
  For Each answer In Ask("SELECT * FROM Win32_PingStatus WHERE Address = '127.0.0.1'")
    Check answer.StatusCode = 0, "a-class-of-Windows-XP's", "Win32_PingStatus " & answer.StatusCode
  Next
  NoError "Win32_PingStatus"
End Sub

' A program is started there; the event of it is asked for with LIKE.
Sub TestMethodAndEvent()
  Dim events, processId, result, created
  On Error Resume Next
  Set events = services.ExecNotificationQuery("SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE " & _
                                              "TargetInstance ISA 'Win32_Process' AND TargetInstance.Name LIKE 'not%'")
  NoError "a-query-for-events-with-like"
  result = services.Get("Win32_Process").Create("notepad.exe", Null, Null, processId)
  Check Err.Number = 0 And result = 0, "a-program-is-started-there", result & " " & Hex(Err.Number)
  Err.Clear
  Set created = events.NextEvent(EVENT_WAIT_MS)
  Check Err.Number = 0 And LCase(created.TargetInstance.Name) = "notepad.exe" And _
        created.TargetInstance.ProcessId = processId, "its-event-comes", Hex(Err.Number) & " " & Err.Description
  Err.Clear
  result = services.Get("Win32_Process.Handle=""" & processId & """").Terminate()
  Check Err.Number = 0 And result = 0, "it-is-ended-there", result & " " & Hex(Err.Number)
  Err.Clear
End Sub

Sub Asynchronous_OnObjectReady(answer, context)
  asyncObjects = asyncObjects + 1
End Sub

Sub Asynchronous_OnCompleted(result, errorObject, context)
  asyncResult = Hex(result)
End Sub

' The other computer calls back.
Sub TestAsynchronousQuery()
  Dim sink, started, expected
  On Error Resume Next
  Set sink = WScript.CreateObject("WbemScripting.SWbemSink", "Asynchronous_")
  asyncObjects = 0
  asyncResult = ""
  services.ExecQueryAsync sink, "SELECT Name FROM Win32_Service WHERE Name LIKE 's%'"
  If Err.Number = &H80070005 Or Err.Number = 70 Then
    Say "INFO asynchronous-query this computer lets nobody call back: " & Hex(Err.Number)
    Err.Clear
    Exit Sub
  End If
  NoError "an-asynchronous-query"
  started = Timer
  Do While asyncResult = "" And Timer - started < ASYNCHRONOUS_WAIT_SECONDS
    WScript.Sleep 200
  Loop
  expected = CountBeginning("Win32_Service", "s")
  Check asyncResult = "0" And asyncObjects = expected, "its-answers-come", _
        asyncObjects & " of " & expected & " " & asyncResult
  Err.Clear
End Sub

Sub Main()
  Dim locator, answer
  If WScript.Arguments.Count < 3 Then
    Say "usage: xpwmiremotetest.vbs SERVER USER PASSWORD [/plain]"
    WScript.Quit 1
  End If
  server = WScript.Arguments(0)
  isPlain = False
  If WScript.Arguments.Count > 3 Then isPlain = LCase(WScript.Arguments(3)) = "/plain"

  On Error Resume Next
  Set locator = CreateObject("WbemScripting.SWbemLocator")
  Set services = locator.ConnectServer(server, "root\cimv2", WScript.Arguments(1), WScript.Arguments(2))
  If Err.Number <> 0 Then
    NoError "connect"
    Finish
  End If
  NoError "connect"
  services.Security_.ImpersonationLevel = wbemImpersonationLevelImpersonate
  For Each answer In Ask("SELECT * FROM Win32_OperatingSystem")
    Say "INFO " & answer.CSName & ": " & answer.Caption & " " & answer.Version
    Check UCase(answer.CSName) = UCase(server), "it-is-that-computer", answer.CSName
  Next
  NoError "its-operating-system"

  TestQueries
  TestObjects
  TestMethodAndEvent
  TestAsynchronousQuery
  Finish
End Sub

Main
