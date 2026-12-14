' OFFDOC.VBS -- document round trips through the Office 2010 applications' own
' automation interfaces, on Windows 2000 + ExWrapper (OFFCHECK.BAT runs it).
'
'   cscript //nologo //T:900 OFFDOC.VBS <output folder>
'
' Word, Excel, PowerPoint, Access and Publisher each create a document the
' way a user's macro or another program would, save it in the 2010 format, in
' the 97-2003 format and as PDF where the application can, close it, open it
' again and check its content (the 97-2003 files and the publication are
' compound files: ole32's structured storage reads them). Two documents are
' made last, each in a session of its own, for Office's graphics engine
' (GFX.DLL), which draws them: a chart in an Excel workbook, and WordArt with
' Office 2010's text effects in a Word document. Excel lays its pages out with the default printer's driver, so its PDF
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
Const ppLayoutText = 2                      ' a title and a body
Const ppSaveAsPresentation = 1              ' PowerPoint 97-2003 (.ppt)
Const ppSaveAsOpenXMLPresentation = 24      ' PowerPoint 2010 (.pptx)
Const ppSaveAsPDF = 32
Const msoTrue = -1
Const msoFalse = 0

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
' PowerPoint
'---------------------------------------------------------------------------
' PowerPoint does not let automation hide its application window, so the
' window is left as PowerPoint opens it; the presentation is made without one.
Sub TestPowerPoint()
    Dim powerPoint, presentation, slide, text
    On Error Resume Next
    Set powerPoint = CreateObject("PowerPoint.Application")
    If Err.Number <> 0 Then
        Verdict False, "powerpoint-start", ErrorText()
        Exit Sub
    End If

    Err.Clear
    Set presentation = powerPoint.Presentations.Add(msoFalse)          ' without a window
    Set slide = presentation.Slides.Add(1, ppLayoutText)
    slide.Shapes(1).TextFrame.TextRange.Text = kText
    slide.Shapes(2).TextFrame.TextRange.Text = "Direct3D 9 on Windows 2000"
    Verdict Err.Number = 0, "powerpoint-new", ErrorText()

    RemoveFile outputFolder & "\powerpoint.pptx"
    Err.Clear
    presentation.SaveAs outputFolder & "\powerpoint.pptx", ppSaveAsOpenXMLPresentation
    CheckSave "powerpoint-save-pptx", outputFolder & "\powerpoint.pptx", ErrorText()

    RemoveFile outputFolder & "\powerpoint.ppt"
    Err.Clear
    presentation.SaveAs outputFolder & "\powerpoint.ppt", ppSaveAsPresentation
    CheckSave "powerpoint-save-ppt", outputFolder & "\powerpoint.ppt", ErrorText()

    RemoveFile outputFolder & "\powerpoint.pdf"
    Err.Clear
    presentation.SaveAs outputFolder & "\powerpoint.pdf", ppSaveAsPDF
    CheckSave "powerpoint-save-pdf", outputFolder & "\powerpoint.pdf", ErrorText()

    ' Open the saved presentation again -- read-only, under its own name,
    ' without a window -- and read the slide's title back.
    Err.Clear
    presentation.Close
    Set presentation = powerPoint.Presentations.Open(outputFolder & "\powerpoint.pptx", msoTrue, msoFalse, msoFalse)
    text = ""
    If Err.Number = 0 Then text = presentation.Slides(1).Shapes(1).TextFrame.TextRange.Text
    Verdict Err.Number = 0 And text = kText, "powerpoint-reopen", ErrorText()
    presentation.Close

    ' The 97-2003 presentation is a compound file (ole32's structured storage).
    Err.Clear
    Set presentation = powerPoint.Presentations.Open(outputFolder & "\powerpoint.ppt", msoTrue, msoFalse, msoFalse)
    text = ""
    If Err.Number = 0 Then text = presentation.Slides(1).Shapes(1).TextFrame.TextRange.Text
    Verdict Err.Number = 0 And text = kText, "powerpoint-reopen-ppt", ErrorText()
    presentation.Close

    Err.Clear
    powerPoint.Quit
    Verdict Err.Number = 0, "powerpoint-quit", ErrorText()
End Sub

'---------------------------------------------------------------------------
' WordArt, in its own Word session
'---------------------------------------------------------------------------
' WordArt made through Word's object model: Shapes.AddTextEffect with one of
' the WordArt presets, given a 3-D rotation, exported to PDF (Office's graphics
' engine, GFX.DLL, draws it), saved in the 2010 and the 97-2003 formats and
' read back from both: its text and its rotation. A document opened again
' describes the preset through the effects it is made of, so Word then
' reports the preset itself as "mixed" (-2) and it is not compared.
'
' Word 2010 answers its newer text-effect interface, Shape.TextFrame2, with
' "not implemented" (0x80004001) -- on Windows XP SP3 exactly as on Windows
' 2000 -- so the WordArt interface every Word has is used. The WordArt gallery
' itself, which a script cannot open, draws its previews through Direct3D 9:
' before ExWrapper brought Windows XP's Direct3D 9, Word ended the moment the
' gallery opened. That road is guarded by D3D9TEST.EXE and by PowerPoint's
' start-up, which takes it at once.
Const kWordArtText = "Windows 2000"
Const msoTextEffect29 = 28                  ' a WordArt preset (MsoPresetTextEffect)
Const msoTextEffectShape = 15               ' MsoShapeType of WordArt
Const kWordArtRotationX = 20                ' degrees, the 3-D rotation given and read back
Const kWordArtRotationY = 40

' The first WordArt shape of a document (Nothing when it has none).
Function FirstWordArt(document)
    Dim index
    On Error Resume Next
    Set FirstWordArt = Nothing
    For index = 1 To document.Shapes.Count
        If document.Shapes(index).Type = msoTextEffectShape Then
            Set FirstWordArt = document.Shapes(index)
            Exit Function
        End If
    Next
End Function

' Open a saved WordArt document and read its WordArt back.
Sub CheckWordArtReopened(word, path, check)
    Dim document, wordArt, text, rotationX, rotationY
    On Error Resume Next                    ' each failure becomes this check's verdict
    Err.Clear
    Set document = word.Documents.Open(path)
    text = ""
    rotationX = -1
    rotationY = -1
    If Err.Number = 0 Then
        Set wordArt = FirstWordArt(document)
        If Not wordArt Is Nothing Then
            text = wordArt.TextEffect.Text
            rotationX = wordArt.ThreeD.RotationX
            rotationY = wordArt.ThreeD.RotationY
        End If
    End If
    Verdict Err.Number = 0 And text = kWordArtText And _
            rotationX = kWordArtRotationX And rotationY = kWordArtRotationY, check, _
            Trim(ErrorText() & " text='" & text & "' rotation=" & rotationX & "/" & rotationY)
    document.Close wdDoNotSaveChanges
End Sub

Sub TestWordArt()
    Dim word, document, wordArt
    On Error Resume Next
    Set word = CreateObject("Word.Application")
    If Err.Number <> 0 Then
        Verdict False, "wordart-start", ErrorText()
        Exit Sub
    End If
    word.Visible = False
    word.DisplayAlerts = wdAlertsNone

    Err.Clear
    Set document = word.Documents.Add
    Set wordArt = document.Shapes.AddTextEffect(msoTextEffect29, kWordArtText, "Arial Black", 36, _
                                                msoTrue, msoFalse, 72, 72)
    wordArt.ThreeD.RotationX = kWordArtRotationX
    wordArt.ThreeD.RotationY = kWordArtRotationY
    Verdict Err.Number = 0, "wordart-new", ErrorText()

    RemoveFile outputFolder & "\wordart.pdf"
    Err.Clear
    document.ExportAsFixedFormat outputFolder & "\wordart.pdf", wdExportFormatPDF
    CheckSave "wordart-save-pdf", outputFolder & "\wordart.pdf", ErrorText()

    RemoveFile outputFolder & "\wordart.docx"
    Err.Clear
    document.SaveAs outputFolder & "\wordart.docx", wdFormatDocumentDefault
    CheckSave "wordart-save-docx", outputFolder & "\wordart.docx", ErrorText()

    RemoveFile outputFolder & "\wordart.doc"
    Err.Clear
    document.SaveAs outputFolder & "\wordart.doc", wdFormatDocument
    CheckSave "wordart-save-doc", outputFolder & "\wordart.doc", ErrorText()

    Err.Clear
    document.Close wdDoNotSaveChanges
    CheckWordArtReopened word, outputFolder & "\wordart.docx", "wordart-reopen"
    ' The 97-2003 document is a compound file (ole32's structured storage).
    CheckWordArtReopened word, outputFolder & "\wordart.doc", "wordart-reopen-doc"

    Err.Clear
    word.Quit wdDoNotSaveChanges
    Verdict Err.Number = 0, "wordart-quit", ErrorText()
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
TestPowerPoint
TestAccess
TestPublisher
TestExcelChart
TestWordArt
WScript.Echo "OFFDOC: RESULT pass=" & passed & " fail=" & failed
WScript.Quit failed
