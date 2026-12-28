'===========================================================================
' xpwmiscripttest.vbs -- on-target test of Windows XP's WMI for scripts
'                        (wbemdisp.dll 5.1, "WMI Scripting V1.2") on Windows 2000.
'
' The same script runs on Windows XP, whose answers are the reference. It asks for
' what version 1.2 has and Windows 2000's version 1.1 has not -- SWbemDateTime,
' SWbemRefresher, an object's Refresh_, SystemProperties_ and GetText_, a namespace's
' Put -- and goes through what both have, for the scripts written for Windows 2000
' run through the same library.
'
'     cscript //nologo xpwmiscripttest.vbs
'
' OUTPUT: "XPWMIS: PASS|FAIL|INFO <check> <value>" and "XPWMIS: RESULT pass=<n>
' fail=<m>"; the exit code is the number of failed checks. The script needs an
' administrator; it writes a class of its own into root\default and deletes it.
'===========================================================================
Option Explicit

Dim passed, failed
passed = 0
failed = 0

Sub Say(line)
  WScript.Echo "XPWMIS: " & line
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

Sub Same(what, value, expected)
  If value = expected Then
    Check True, what, "'" & value & "'"
  Else
    Check False, what, "'" & value & "' not '" & expected & "'"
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

Sub ThisError(what, number)
  Same what, Hex(Err.Number), number
  Err.Clear
End Sub

'---------------------------------------------------------------------------
' Dates.
'---------------------------------------------------------------------------
Sub CheckDates()
  Dim moment, other, stored
  On Error Resume Next
  Set moment = CreateObject("WbemScripting.SWbemDateTime")
  NoError "a date object"
  moment.Value = "20010203040506.789012+060"
  Same "its year", moment.Year, 2001
  Same "its month", moment.Month, 2
  Same "its day", moment.Day, 3
  Same "its hours", moment.Hours, 4
  Same "its minutes", moment.Minutes, 5
  Same "its seconds", moment.Seconds, 6
  Same "its microseconds", moment.Microseconds, 789012
  Same "its distance from Greenwich", moment.UTC, 60
  Same "it is no span of time", moment.IsInterval, False
  Same "as a VBScript date in Greenwich", CStr(moment.GetVarDate(False)), CStr(DateSerial(2001, 2, 3) + TimeSerial(3, 5, 6))
  Same "as a file's time", moment.GetFileTime(False), "126256431067890120"
  stored = Now
  moment.SetVarDate stored, True
  Same "there and back", CStr(moment.GetVarDate(True)), CStr(stored)
  Set other = CreateObject("WbemScripting.SWbemDateTime")
  other.SetFileTime "126256431067890120", False
  Same "from a file's time", other.Value, "20010203030506.789012+000"
  moment.Value = "00000005010203.000004:000"
  Same "a span of time", moment.IsInterval, True
  Same "its days", moment.Day, 5
  NoError "dates"
  moment.Value = "nonsense"
  ThisError "a date that is none", "80041021"
End Sub

'---------------------------------------------------------------------------
' Objects.
'---------------------------------------------------------------------------
Sub CheckObjects(services)
  Dim system, text, found, item, disk, copy, before
  On Error Resume Next
  For Each system In services.InstancesOf("Win32_OperatingSystem"): Exit For: Next
  NoError "an object of a class"
  Set system = services.Get(system.Path_.RelPath)
  NoError "an object by its path"
  Same "its class", system.SystemProperties_("__CLASS").Value, "Win32_OperatingSystem"
  Same "the number of its system properties", system.SystemProperties_.Count, 10
  text = system.GetText_(2)
  NoError "an object as text"
  Check InStr(text, "<INSTANCE CLASSNAME=""Win32_OperatingSystem"">") = 1, "how it begins", Left(text, 48)
  Check InStr(text, "<VALUE>" & system.Version & "</VALUE>") > 0, "the version is in it", Len(text)
  Check InStr(text, "</INSTANCE>") > 0, "its end is in it", ""
  text = system.GetText_(1)
  NoError "... of the CIM's document type"
  Check InStr(text, "<INSTANCE CLASSNAME=""Win32_OperatingSystem"">") = 1, "how that begins", Left(text, 48)
  text = system.GetText_(7)
  ThisError "a text of an unknown kind", "80041002"
  text = services.Get("Win32_LogicalDisk").GetText_(2)
  NoError "a class as text"
  Check InStr(text, "<CLASS NAME=""Win32_LogicalDisk"" SUPERCLASS=""CIM_LogicalDisk"">") = 1, "how it begins", Left(text, 60)
  Set copy = system.Clone_
  Same "a copy is the same", copy.CompareTo_(system), True
  before = system.LocalDateTime
  WScript.Sleep 1500
  system.Refresh_
  NoError "an object brought up to date"
  Check system.LocalDateTime > before, "it has another time", system.LocalDateTime
  Check InStr(system.GetObjectText_, "instance of Win32_OperatingSystem") > 0, "its MOF text", ""
  Same "a class it derives from", services.Get("Win32_LogicalDisk").Derivation_(0), "CIM_LogicalDisk"
  Set found = services.InstancesOf("Win32_LogicalDisk")
  Check found.Count > 0, "disks", found.Count
  For Each disk In found: Exit For: Next
  Same "one of them", disk.Path_.Class, "Win32_LogicalDisk"
  Same "the same by its path", found.Item(disk.Path_.RelPath).DeviceID, disk.DeviceID
  Same "the computer it belongs to", disk.Associators_("Win32_SystemDevices").Count, 1
  Check disk.References_.Count > 0, "what ties it to others", disk.References_.Count
  Check services.SubclassesOf("CIM_LogicalDisk").Count > 0, "subclasses", services.SubclassesOf("CIM_LogicalDisk").Count
  NoError "objects"
End Sub

'---------------------------------------------------------------------------
' A class of the script's own.
'---------------------------------------------------------------------------
Sub CheckPutting()
  Const testClass = "ExWrapperScriptTest"
  Dim services, made, path, instance
  On Error Resume Next
  Set services = GetObject("winmgmts:{impersonationLevel=impersonate}!root\default")
  NoError "root\default"
  services.Delete testClass
  Err.Clear
  Set made = services.Get
  made.Path_.Class = testClass
  made.Properties_.Add "Number", 19
  made.Properties_.Add "Text", 8
  made.Properties_("Number").Qualifiers_.Add "key", True
  Set path = services.Put(made)
  NoError "a class put by its namespace"
  Same "its path", path.Class, testClass
  Set instance = services.Get(testClass).SpawnInstance_
  instance.Number = 7
  instance.Text = "seven"
  Set path = services.Put(instance)
  NoError "an instance put by its namespace"
  Same "its path", path.RelPath, testClass & ".Number=7"
  Same "what it says", services.Get(testClass & ".Number=7").Text, "seven"
  services.Delete testClass
  NoError "the class deleted"
  services.Get testClass
  ThisError "it is gone", "80041002"
End Sub

'---------------------------------------------------------------------------
' Refreshers.
'---------------------------------------------------------------------------
Sub CheckRefreshers(services)
  Dim refresher, processItem, processes, processor, item, wanted, count
  On Error Resume Next
  Set refresher = CreateObject("WbemScripting.SWbemRefresher")
  NoError "a refresher"
  Set processItem = refresher.AddEnum(services, "Win32_PerfFormattedData_PerfProc_Process")
  Set processes = processItem.ObjectSet
  NoError "a class in it"
  Set processor = refresher.Add(services, "Win32_PerfFormattedData_PerfOS_Processor.Name=""_Total""").Object
  NoError "an object in it"
  Same "how many things are in it", refresher.Count, 2
  Same "it reconnects by itself", refresher.AutoReconnect, True
  refresher.Refresh
  WScript.Sleep 1000
  refresher.Refresh
  NoError "refreshed"
  count = 0
  wanted = 0
  For Each item In processes
    count = count + 1
    If LCase(item.Name) = "cscript" Then wanted = wanted + 1
  Next
  Check count > 10, "processes", count
  Check wanted > 0, "the script's own is among them", wanted
  Check processor.PercentProcessorTime <= 100, "the processors' use, in percent", processor.PercentProcessorTime
  Same "the class is a set of objects", refresher.Item(processItem.Index).IsSet, True
  refresher.Remove processItem.Index
  NoError "one taken out"
  Same "how many are left", refresher.Count, 1
  refresher.DeleteAll
  Same "all taken out", refresher.Count, 0
  NoError "refreshers"
End Sub

'---------------------------------------------------------------------------
' What version 1.1 has, too.
'---------------------------------------------------------------------------
Dim eventsSeen, isDone
Sub Sink_OnObjectReady(found, context)
  eventsSeen = eventsSeen + 1
End Sub
Sub Sink_OnCompleted(result, lastError, context)
  isDone = True
  Same "an asynchronous query's end", Hex(result), "0"
End Sub

Sub CheckTheRest(services)
  Dim locator, path, values, sink, waited, found, item, input, output, names
  On Error Resume Next
  Set locator = CreateObject("WbemScripting.SWbemLocator")
  Set found = locator.ConnectServer(".", "root\cimv2", "", "", "", "", 128).ExecQuery("SELECT * FROM Win32_ComputerSystem")
  Same "a connection that waits no longer than it must", found.Count, 1
  NoError "a connection"

  Set path = CreateObject("WbemScripting.SWbemObjectPath")
  path.Path = "\\server\root\cimv2:Win32_Service.Name=""Winmgmt"""
  Same "a path's computer", path.Server, "server"
  Same "its namespace", path.Namespace, "root\cimv2"
  Same "its class", path.Class, "Win32_Service"
  Same "its key", path.Keys("Name").Value, "Winmgmt"
  Same "it is no class", path.IsClass, False
  Same "the rest", path.RelPath, "Win32_Service.Name=""Winmgmt"""
  path.Keys.Add "Other", 5
  Check InStr(path.Path, "Other=5") > 0, "a key more", path.Path
  NoError "paths"

  Set values = CreateObject("WbemScripting.SWbemNamedValueSet")
  values.Add "One", 1
  values.Add "Two", Array(1, 2)
  Same "named values", values.Count, 2
  Same "one of them", values("Two").Value(1), 2
  Same "one is sent along", services.Get("Win32_ComputerSystem", 0, values).Path_.Class, "Win32_ComputerSystem"
  values.Remove "One"
  Same "one less", values.Count, 1
  NoError "named values"

  Set input = services.Get("Win32_Process").Methods_("Create").InParameters.SpawnInstance_
  input.CommandLine = "cmd /c exit"
  Set output = services.ExecMethod("Win32_Process", "Create", input)
  Same "a method", output.ReturnValue, 0
  Same "... as if it were the object's", services.Get("Win32_Process").Create("cmd /c exit", Null, Null, found), 0
  NoError "methods"

  Same "a moniker with an object", GetObject("winmgmts:{impersonationLevel=impersonate,authenticationLevel=pktPrivacy}!\\.\root\cimv2:Win32_WMISetting=@").Path_.Class, "Win32_WMISetting"
  services.Security_.Privileges.AddAsString "SeDebugPrivilege"
  NoError "a privilege"
  Same "it by its number", services.Security_.Privileges(19).Name, "SeDebugPrivilege"
  Same "the impersonation level", services.Security_.ImpersonationLevel, 3

  eventsSeen = 0
  isDone = False
  Set sink = WScript.CreateObject("WbemScripting.SWbemSink", "Sink_")
  services.ExecQueryAsync sink, "SELECT * FROM Win32_Service"
  NoError "an asynchronous query"
  For waited = 1 To 300
    If isDone Then Exit For
    WScript.Sleep 100
  Next
  Check isDone And eventsSeen > 10, "its answers", eventsSeen

  Set found = services.ExecNotificationQuery("SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'")
  services.Get("Win32_Process").Create "cmd /c ping -n 5 127.0.0.1", Null, Null, item
  Set item = found.NextEvent(15000)
  NoError "an event"
  Check InStr(LCase(item.TargetInstance.Name), ".exe") > 0, "a program's start", item.TargetInstance.Name
  Set item = found.NextEvent(0)
  Err.Clear

  services.Get "Win32_NoSuchClass"
  ThisError "a class there is not", "80041002"
  Set item = CreateObject("WbemScripting.SWbemLastError")
  Same "what WMI says about it", item.Operation, "GetObject"
  Err.Clear
End Sub

Dim cimv2
On Error Resume Next
Set cimv2 = GetObject("winmgmts:{impersonationLevel=impersonate}!root\cimv2")
NoError "root\cimv2"
CheckDates
CheckObjects cimv2
CheckPutting
CheckRefreshers cimv2
CheckTheRest cimv2
WScript.Echo "XPWMIS: RESULT pass=" & passed & " fail=" & failed
WScript.Quit failed
