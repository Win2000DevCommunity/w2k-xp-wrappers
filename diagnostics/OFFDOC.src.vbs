' OFFDOC.VBS -- document round trips through the Office 2010 applications' own
' automation interfaces, on Windows 2000 + ExWrapper (OFFCHECK.BAT runs it).
'
'   cscript //nologo //T:900 OFFDOC.VBS <output folder>
'
' Word, Excel, Access and Publisher each create a document the way a user's
' macro or another program would, save it in the 2010 format, in the 97-2003
' format and as PDF where the application can, close it, open it again and
' check its content (the 97-2003 files and the publication are compound
' files: ole32's structured storage reads them). A chart is added to an Excel workbook last, separately:
' Office's graphics engine (GFX.DLL) draws it. PowerPoint is left out while
' DirectX 9.0c is missing (its graphics engine calls Direct3D 9 at start-up).
' Excel lays its pages out with the default printer's driver, so its PDF
' export needs a printer installed (on every Windows); OFFCHECK.BAT gives the
' test machine Windows 2000's own "Generic / Text Only" printer first.
'
' Output: one "OFFDOC: PASS|FAIL <check> [detail]" line per check, then
' "OFFDOC: RESULT pass=<n> fail=<m>". The exit code is the number of failures.
Option Explicit

Dim outputFolder, fileSystem, passed, failed
passed = 0
failed = 0
Set fileSystem = CreateObject("Scripting.FileSystemObject")
If WScript.Arguments.Count < 1 Then
    WScript.Echo "usage: cscript //nologo OFFDOC.VBS <output folder>"
    WScript.Quit 1
End If
outputFolder = WScript.Arguments(0)
If Not fileSystem.FolderExists(outputFolder) Then fileSystem.CreateFolder outputFolder

' Office's own constants (the type libraries are not loaded by VBScript).
Const wdAlertsNone = 0
Const wdFormatDocument = 0                  ' Word 97-2003
Const wdFormatDocumentDefault = 16          ' Word 2010 (.docx)
Const wdExportFormatPDF = 17
Const wdDoNotSaveChanges = 0
Const xlOpenXMLWorkbook = 51                ' Excel 2010 (.xlsx)
Const xlExcel8 = 56                         ' Excel 97-2003 (.xls)
Const xlTypePDF = 0
Const xlColumnClustered = 51
Const pbTextOrientationHorizontal = 1
Const pbFixedFormatTypePDF = 2

Sub Verdict(ok, check, detail)
    Dim line
    If ok Then
        line = "OFFDOC: PASS " & check
        passed = passed + 1
    Else
        line = "OFFDOC: FAIL " & check
        failed = failed + 1
    End If
    If detail <> "" Then line = line & " " & detail
    WScript.Echo line
End Sub

' The error the last call raised, for a verdict line ("" when none).
Function ErrorText()
    If Err.Number = 0 Then
        ErrorText = ""
    Else
        ErrorText = "error 0x" & Hex(Err.Number) & " " & Replace(Err.Description, vbCrLf, " ")
    End If
End Function

' A file that exists and is not empty, with its size for the verdict line.
Function FileWritten(path, ByRef detail)
    FileWritten = False
    detail = "(not written)"
    If fileSystem.FileExists(path) Then
        detail = fileSystem.GetFile(path).Size & " bytes"
        FileWritten = fileSystem.GetFile(path).Size > 0
    End If
End Function

Sub RemoveFile(path)
    If fileSystem.FileExists(path) Then fileSystem.DeleteFile path, True
End Sub

' The verdict on a save: the error the save raised, or else the file it wrote.
Sub CheckSave(check, path, errorDescription)
    Dim detail
    If errorDescription <> "" Then
        Verdict False, check, errorDescription
    Else
        Verdict FileWritten(path, detail), check, detail
    End If
End Sub

'---------------------------------------------------------------------------
' Word
'---------------------------------------------------------------------------
Const kText = "ExWrapper document round trip on Windows 2000"

Sub TestWord()
    Dim word, document, text
    On Error Resume Next
    Set word = CreateObject("Word.Application")
    If Err.Number <> 0 Then
        Verdict False, "word-start", ErrorText()
        Exit Sub
    End If
    word.Visible = False
    word.DisplayAlerts = wdAlertsNone

    Err.Clear
    Set document = word.Documents.Add
    document.Content.Text = kText
    Verdict Err.Number = 0, "word-new", ErrorText()

    RemoveFile outputFolder & "\word.docx"
    Err.Clear
    document.SaveAs outputFolder & "\word.docx", wdFormatDocumentDefault
    CheckSave "word-save-docx", outputFolder & "\word.docx", ErrorText()

    RemoveFile outputFolder & "\word.doc"
    Err.Clear
    document.SaveAs outputFolder & "\word.doc", wdFormatDocument
    CheckSave "word-save-doc", outputFolder & "\word.doc", ErrorText()

    RemoveFile outputFolder & "\word.pdf"
    Err.Clear
    document.ExportAsFixedFormat outputFolder & "\word.pdf", wdExportFormatPDF
    CheckSave "word-save-pdf", outputFolder & "\word.pdf", ErrorText()

    Err.Clear
    document.Close wdDoNotSaveChanges
    Set document = word.Documents.Open(outputFolder & "\word.docx")
    text = ""
    If Err.Number = 0 Then text = document.Content.Text
    Verdict Err.Number = 0 And InStr(text, kText) = 1, "word-reopen", ErrorText()
    document.Close wdDoNotSaveChanges

    ' The 97-2003 document is a compound file (ole32's structured storage).
    Err.Clear
    Set document = word.Documents.Open(outputFolder & "\word.doc")
    text = ""
    If Err.Number = 0 Then text = document.Content.Text
    Verdict Err.Number = 0 And InStr(text, kText) = 1, "word-reopen-doc", ErrorText()
    document.Close wdDoNotSaveChanges

    Err.Clear
    word.Quit wdDoNotSaveChanges
    Verdict Err.Number = 0, "word-quit", ErrorText()
End Sub

'---------------------------------------------------------------------------
' Excel
'---------------------------------------------------------------------------
Sub TestExcel()
    Dim excel, workbook, sheet, value
    On Error Resume Next
    Set excel = CreateObject("Excel.Application")
    If Err.Number <> 0 Then
        Verdict False, "excel-start", ErrorText()
        Exit Sub
    End If
    excel.Visible = False
    excel.DisplayAlerts = False

    Err.Clear
    Set workbook = excel.Workbooks.Add
    Set sheet = workbook.Worksheets(1)
    sheet.Cells(1, 1).Value = 2
    sheet.Cells(1, 2).Formula = "=A1*21"
    value = sheet.Cells(1, 2).Value
    Verdict Err.Number = 0 And value = 42, "excel-formula", ErrorText()

    RemoveFile outputFolder & "\excel.xlsx"
    Err.Clear
    workbook.SaveAs outputFolder & "\excel.xlsx", xlOpenXMLWorkbook
    CheckSave "excel-save-xlsx", outputFolder & "\excel.xlsx", ErrorText()

    RemoveFile outputFolder & "\excel.xls"
    Err.Clear
    workbook.SaveAs outputFolder & "\excel.xls", xlExcel8
    CheckSave "excel-save-xls", outputFolder & "\excel.xls", ErrorText()

    RemoveFile outputFolder & "\excel.pdf"
    Err.Clear
    workbook.ExportAsFixedFormat xlTypePDF, outputFolder & "\excel.pdf"
    CheckSave "excel-save-pdf", outputFolder & "\excel.pdf", ErrorText()

    Err.Clear
    workbook.Close False
    Set workbook = excel.Workbooks.Open(outputFolder & "\excel.xlsx")
    value = 0
    If Err.Number = 0 Then value = workbook.Worksheets(1).Cells(1, 2).Value
    Verdict Err.Number = 0 And value = 42, "excel-reopen", ErrorText()
    workbook.Close False

    ' The 97-2003 workbook is a compound file (ole32's structured storage).
    Err.Clear
    Set workbook = excel.Workbooks.Open(outputFolder & "\excel.xls")
    value = 0
    If Err.Number = 0 Then value = workbook.Worksheets(1).Cells(1, 2).Value
    Verdict Err.Number = 0 And value = 42, "excel-reopen-xls", ErrorText()
    workbook.Close False

    Err.Clear
    excel.Quit
    Verdict Err.Number = 0, "excel-quit", ErrorText()
End Sub

' A chart, in its own Excel session: Office's graphics engine draws it.
Sub TestExcelChart()
    Dim excel, workbook, sheet, chart
    On Error Resume Next
    Set excel = CreateObject("Excel.Application")
    If Err.Number <> 0 Then
        Verdict False, "excel-chart", "start: " & ErrorText()
        Exit Sub
    End If
    excel.Visible = False
    excel.DisplayAlerts = False
    Err.Clear
    Set workbook = excel.Workbooks.Add
    Set sheet = workbook.Worksheets(1)
    sheet.Range("A1:B3").Value = 1
    sheet.Cells(2, 2).Value = 5
    sheet.Cells(3, 2).Value = 3
    Set chart = sheet.ChartObjects.Add(100, 50, 300, 200).Chart
    chart.ChartType = xlColumnClustered
    chart.SetSourceData sheet.Range("A1:B3")
    RemoveFile outputFolder & "\chart.xlsx"
    workbook.SaveAs outputFolder & "\chart.xlsx", xlOpenXMLWorkbook
    CheckSave "excel-chart", outputFolder & "\chart.xlsx", ErrorText()
    workbook.Close False
    excel.Quit
End Sub

'---------------------------------------------------------------------------
' Access
'---------------------------------------------------------------------------
' Access writes a database as it goes, and the database engine keeps the file
' open while any Database object of it is alive -- the one this script gets
' from CurrentDb included. Windows records a file's size in its directory
' entry when the file is flushed or closed, not on every write, and
' FileSystemObject reads that entry: while the engine still has the file open
' the size it reports is a stale one (0, 64 KB or 128 KB in the acceptance
' runs, for a database that ends up 280 KB). So the save is judged after the
' engine has closed the file, which it signals by deleting the database's
' lock file (<name>.laccdb), and the database is then opened again and its
' table read back, as the other applications' documents are.

' Waits up to 30 seconds for the database engine to close a database: true
' once the database's lock file is gone.
Function DatabaseClosed(databasePath)
    Const kWaitStepMilliseconds = 250
    Const kWaitLimitMilliseconds = 30000
    Dim lockFilePath, waitedMilliseconds
    lockFilePath = fileSystem.BuildPath(fileSystem.GetParentFolderName(databasePath), _
                                        fileSystem.GetBaseName(databasePath) & ".laccdb")
    waitedMilliseconds = 0
    Do While fileSystem.FileExists(lockFilePath) And waitedMilliseconds < kWaitLimitMilliseconds
        WScript.Sleep kWaitStepMilliseconds
        waitedMilliseconds = waitedMilliseconds + kWaitStepMilliseconds
    Loop
    DatabaseClosed = Not fileSystem.FileExists(lockFilePath)
End Function

Sub TestAccess()
    Dim access, database, databasePath, count, secondPerson, closeError, detail
    On Error Resume Next
    Set access = CreateObject("Access.Application")
    If Err.Number <> 0 Then
        Verdict False, "access-start", ErrorText()
        Exit Sub
    End If
    databasePath = outputFolder & "\access.accdb"
    RemoveFile databasePath
    Err.Clear
    access.NewCurrentDatabase databasePath
    Set database = access.CurrentDb
    database.Execute "CREATE TABLE People (ID LONG, Name TEXT(50))"
    database.Execute "INSERT INTO People (ID, Name) VALUES (1, 'Ada')"
    database.Execute "INSERT INTO People (ID, Name) VALUES (2, 'Grace')"
    count = access.DCount("*", "People")
    Verdict Err.Number = 0 And count = 2, "access-table", ErrorText()

    ' Save: let go of this script's Database object, close the database, and
    ' judge the file once the engine has closed it.
    Err.Clear
    Set database = Nothing
    access.CloseCurrentDatabase
    closeError = ErrorText()
    If closeError <> "" Then
        Verdict False, "access-save", closeError
    ElseIf Not DatabaseClosed(databasePath) Then
        Verdict False, "access-save", "(the database is still open 30 s after closing it)"
    Else
        Verdict FileWritten(databasePath, detail), "access-save", detail
    End If

    ' Open the saved database again and read the table back.
    Err.Clear
    access.OpenCurrentDatabase databasePath
    count = 0
    secondPerson = ""
    If Err.Number = 0 Then
        count = access.DCount("*", "People")
        secondPerson = access.DLookup("Name", "People", "ID = 2")
        If IsNull(secondPerson) Then secondPerson = ""   ' no such row
    End If
    Verdict Err.Number = 0 And count = 2 And secondPerson = "Grace", "access-reopen", ErrorText()
    access.CloseCurrentDatabase

    Err.Clear
    access.Quit
    Verdict Err.Number = 0, "access-quit", ErrorText()
End Sub

'---------------------------------------------------------------------------
' Publisher
'---------------------------------------------------------------------------
Sub TestPublisher()
    Dim publisher, document, text
    On Error Resume Next
    Set publisher = CreateObject("Publisher.Application")
    If Err.Number <> 0 Then
        Verdict False, "publisher-start", ErrorText()
        Exit Sub
    End If
    Err.Clear
    Set document = publisher.NewDocument
    document.Pages(1).Shapes.AddTextbox(pbTextOrientationHorizontal, 72, 72, 300, 100) _
            .TextFrame.TextRange.Text = kText
    Verdict Err.Number = 0, "publisher-new", ErrorText()

    RemoveFile outputFolder & "\publisher.pub"
    Err.Clear
    document.SaveAs outputFolder & "\publisher.pub"
    CheckSave "publisher-save-pub", outputFolder & "\publisher.pub", ErrorText()

    RemoveFile outputFolder & "\publisher.pdf"
    Err.Clear
    document.ExportAsFixedFormat pbFixedFormatTypePDF, outputFolder & "\publisher.pdf"
    CheckSave "publisher-save-pdf", outputFolder & "\publisher.pdf", ErrorText()

    ' A publication is a compound file (ole32's structured storage): open the
    ' saved one in place of the new one and read its text box back.
    Err.Clear
    Set document = publisher.Open(outputFolder & "\publisher.pub", True, False)
    text = ""
    If Err.Number = 0 Then text = document.Pages(1).Shapes(1).TextFrame.TextRange.Text
    Verdict Err.Number = 0 And InStr(text, kText) = 1, "publisher-reopen", ErrorText()

    Err.Clear
    document.Close
    publisher.Quit
    Verdict Err.Number = 0, "publisher-quit", ErrorText()
End Sub

TestWord
TestExcel
TestAccess
TestPublisher
TestExcelChart
WScript.Echo "OFFDOC: RESULT pass=" & passed & " fail=" & failed
WScript.Quit failed
