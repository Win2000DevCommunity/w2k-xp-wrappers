'===========================================================================
' msxmltest.vbs -- on-target test of MSXML 6.0 and MSXML 3.0, Microsoft's XML parsers, as
'                  Windows XP SP3 has them and the ExWrapper installer puts them into
'                  Windows 2000.
'
' The same script runs on Windows XP SP3, whose answers are the reference. It begins with
' what the setup of Office 2010 does before anything else, a document of MSXML 6.0 made by
' its class identifier, and with what SharePoint Workspace needs of MSXML 3.0. Then it
' works with both: every class there is, documents in many encodings, what is wrong in one
' and the words for it, XPath, style sheets, schemas, the reader and the writer without a
' document (SAX), the way to a server, and big, deep and many documents.
'
'     cscript //nologo msxmltest.vbs [/rounds:N]
'
'     /rounds:N     how often the stress part runs (20)
'
' OUTPUT: "MSXMLT: PASS|FAIL|INFO <check> <value>" and "MSXMLT: RESULT pass=<n> fail=<m>";
' the exit code is the number of failed checks. Nothing is changed on the machine but a
' folder in the user's temporary one, which goes at the end.
'===========================================================================
Option Explicit

Const OFFICE_ASKS_FOR = "{88D96A05-F192-11D4-A65F-0040963251E5}"        ' CLSID_DOMDocument60
Const XPATH_NAMESPACE = "xmlns:b='urn:books' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'"
Const adTypeText = 2
Const adSaveCreateOverWrite = 2

Dim passed, failed, shell, files, folder
passed = 0
failed = 0
Set shell = CreateObject("WScript.Shell")
Set files = CreateObject("Scripting.FileSystemObject")

Sub Say(line)
  WScript.Echo "MSXMLT: " & line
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

Sub Same(what, value, expected)
  If value = expected Then Check True, what, value Else Check False, what, "'" & value & "' not '" & expected & "'"
End Sub

Function NewDocument(version)
  Set NewDocument = CreateObject("Msxml2.DOMDocument." & version)
  NewDocument.async = False
End Function

Function DocumentOf(version, text)
  Set DocumentOf = NewDocument(version)
  DocumentOf.loadXML text
End Function

'---------------------------------------------------------------------------
' What Office asks for.
'---------------------------------------------------------------------------
Sub TestOffice()
  Dim document
  On Error Resume Next
  Set document = GetObject("new:" & OFFICE_ASKS_FOR)
  NoError "office-setup-asks-for-6.0"
  document.async = False
  Check document.loadXML("<Configuration Product=""ProPlus""/>"), "office-setup-reads-a-document", Hex(Err.Number)
  Err.Clear
  Set document = NewDocument("3.0")
  document.setProperty "MaxElementDepth", 256
  NoError "sharepoint-workspace-sets-MaxElementDepth"
  Same "MaxElementDepth", document.getProperty("MaxElementDepth"), 256
  Err.Clear
End Sub

' The version numbers of two files compared, part by part: is the first at least the second?
Function IsAtLeast(version, wanted)
  Dim parts, wantedParts, index
  parts = Split(version & ".0.0.0.0", ".")
  wantedParts = Split(wanted, ".")
  IsAtLeast = True
  For index = 0 To UBound(wantedParts)
    If CLng(parts(index)) <> CLng(wantedParts(index)) Then
      IsAtLeast = CLng(parts(index)) > CLng(wantedParts(index))
      Exit Function
    End If
  Next
End Function

Sub TestFiles()
  Dim wanted, path, version
  For Each wanted In Array("msxml3.dll 8.90", "msxml3r.dll 8.20", "msxml6.dll 6.10.1129.0", "msxml6r.dll 6.0")
    path = files.BuildPath(files.GetSpecialFolder(1), Split(wanted)(0))
    version = ""
    If files.FileExists(path) Then version = files.GetFileVersion(path)
    If version = "" Then
      Check False, Split(wanted)(0), "is not there"
    Else
      Check IsAtLeast(version, Split(wanted)(1)), Split(wanted)(0), version
    End If
  Next
End Sub

'---------------------------------------------------------------------------
' Every class.
'---------------------------------------------------------------------------
Sub TestClasses()
  Dim name, object, server
  On Error Resume Next
  For Each name In Array("DOMDocument.6.0", "FreeThreadedDOMDocument.6.0", "XMLSchemaCache.6.0", "XSLTemplate.6.0", "XMLHTTP.6.0", _
                         "ServerXMLHTTP.6.0", "SAXXMLReader.6.0", "MXXMLWriter.6.0", "SAXAttributes.6.0", "MXNamespaceManager.6.0", _
                         "DOMDocument.3.0", "FreeThreadedDOMDocument.3.0", "XMLSchemaCache.3.0", "XSLTemplate.3.0", "XMLHTTP.3.0", _
                         "ServerXMLHTTP.3.0", "SAXXMLReader.3.0", "MXXMLWriter.3.0", "SAXAttributes.3.0", "DSOControl.3.0", _
                         "DOMDocument", "FreeThreadedDOMDocument", "XMLSchemaCache", "XSLTemplate", "XMLHTTP", "ServerXMLHTTP", _
                         "SAXXMLReader", "MXXMLWriter", "SAXAttributes", "DSOControl")
    Set object = Nothing
    Set object = CreateObject("Msxml2." & name)
    Check Err.Number = 0 And Not object Is Nothing, "class " & name, Hex(Err.Number)
    Err.Clear
  Next
  For Each name In Array("Microsoft.XMLDOM", "Microsoft.XMLHTTP", "Microsoft.FreeThreadedXMLDOM", "Microsoft.XMLParser")
    Set object = Nothing
    Set object = CreateObject(name)
    Check Err.Number = 0 And Not object Is Nothing, "class " & name, Hex(Err.Number)
    Err.Clear
  Next
  ' The file behind the names without a version is MSXML 3.0's, on both systems.
  server = shell.RegRead("HKCR\CLSID\" & shell.RegRead("HKCR\Msxml2.DOMDocument\CLSID\") & "\InprocServer32\")
  Same "Msxml2.DOMDocument is", LCase(files.GetFileName(server)), "msxml3.dll"
  Err.Clear
End Sub

'---------------------------------------------------------------------------
' Documents.
'---------------------------------------------------------------------------
Sub WriteFile(path, text, ByVal encoding)
  Dim stream
  Set stream = CreateObject("ADODB.Stream")
  stream.Type = adTypeText
  If encoding = "utf-16" Then encoding = "unicode"              ' the only name Windows 2000's library has for it
  stream.Charset = encoding
  stream.Open
  stream.WriteText text
  stream.SaveToFile path, adSaveCreateOverWrite
  stream.Close
End Sub

' The same words, written in several encodings and read back from the file.
Sub TestEncodings(version)
  Dim entry, name, words, path, document
  For Each entry In Array(Array("utf-8", "Gr" & ChrW(252) & ChrW(223) & "e " & ChrW(&H416) & ChrW(&H7A93)), _
                          Array("utf-16", "Gr" & ChrW(252) & ChrW(223) & "e " & ChrW(&H416) & ChrW(&H7A93)), _
                          Array("iso-8859-1", "Fen" & ChrW(234) & "tres"), Array("windows-1252", "Fen" & ChrW(234) & "tres"), _
                          Array("windows-1251", ChrW(&H41E) & ChrW(&H43A) & ChrW(&H43D) & ChrW(&H43E)), Array("us-ascii", "Windows"))
    name = entry(0)
    words = entry(1)
    path = files.BuildPath(folder, name & ".xml")
    WriteFile path, "<?xml version=""1.0"" encoding=""" & name & """?><text>" & words & "</text>", name
    Set document = NewDocument(version)
    If document.load(path) Then
      Check document.documentElement.text = words, version & " encoding " & name, Len(document.documentElement.text) & " characters"
    Else
      Check False, version & " encoding " & name, Hex(document.parseError.errorCode) & " " & Trim(document.parseError.reason)
    End If
  Next
End Sub

' What is wrong in a document: the code, and the parser's words for it (from msxml6r.dll and
' msxml3r.dll, in the language of those files).
Sub TestErrors(version)
  Dim entry, document
  For Each entry In Array(Array("<a><b></a>", "C00CE56D"), Array("<a>", "C00CE553"), Array("<a b=1/>", "C00CE502"), Array("", "C00CE558"), _
                          Array("<a>&nothing;</a>", "C00CE002"), Array("<a:b/>", "C00CE01D"), Array("<a/><b/>", "C00CE555"), _
                          Array("<a b='1' b='2'/>", "C00CE554"), Array("<a>]]></a>", "C00CE55C"))
    Set document = DocumentOf(version, entry(0))
    Check Hex(document.parseError.errorCode) = entry(1) And Len(document.parseError.reason) > 10, version & " error " & entry(1), _
          Hex(document.parseError.errorCode) & " " & Replace(document.parseError.reason, vbCrLf, "")
  Next
End Sub

Function Books()
  Dim index
  Books = "<b:books xmlns:b=""urn:books"">"
  For index = 1 To 20
    Books = Books & "<b:book id=""" & index & """><b:title>Title " & index & "</b:title><b:pages>" & (index * 37 Mod 100 + 1) & "</b:pages></b:book>"
  Next
  Books = Books & "</b:books>"
End Function

Sub TestXPath(version)
  Dim document
  Set document = DocumentOf(version, Books)
  document.setProperty "SelectionLanguage", "XPath"
  document.setProperty "SelectionNamespaces", XPATH_NAMESPACE
  Same version & " xpath books", document.selectNodes("//b:book").length, 20
  Same version & " xpath condition", document.selectNodes("//b:book[b:pages > 50]").length, 9
  Same version & " xpath position", document.selectSingleNode("//b:book[last()]/b:title").text, "Title 20"
  Same version & " xpath functions", document.selectSingleNode("//b:book[starts-with(b:title, 'Title 1') and @id mod 7 = 0]/@id").value, "14"
End Sub

Sub TestStyleSheet(version)
  Dim sheet, template, processor, document, output
  Set document = DocumentOf(version, Books)
  Set sheet = CreateObject("Msxml2.FreeThreadedDOMDocument." & version)
  sheet.async = False
  sheet.loadXML "<xsl:stylesheet version=""1.0"" xmlns:xsl=""http://www.w3.org/1999/XSL/Transform"" xmlns:b=""urn:books"">" & _
                "<xsl:output method=""text""/><xsl:param name=""limit"">0</xsl:param><xsl:template match=""/"">" & _
                "<xsl:for-each select=""//b:book[b:pages &gt; $limit]""><xsl:sort select=""b:pages"" data-type=""number"" order=""descending""/>" & _
                "<xsl:value-of select=""@id""/><xsl:if test=""position() != last()"">,</xsl:if></xsl:for-each>;" & _
                "<xsl:value-of select=""format-number(sum(//b:pages), '#,##0.00')""/></xsl:template></xsl:stylesheet>"
  Same version & " style sheet", sheet.parseError.errorCode, 0
  Set template = CreateObject("Msxml2.XSLTemplate." & version)
  Set template.stylesheet = sheet
  Set processor = template.createProcessor
  processor.input = document
  processor.addParameter "limit", 80
  processor.transform
  Same version & " transform", processor.output, "8,16,5,13;990.00"
  output = document.transformNode(sheet)
  Same version & " transform without the parameter", Split(output, ";")(1) & " " & (UBound(Split(Split(output, ";")(0), ",")) + 1), "990.00 20"
End Sub

' Schemas: XSD is MSXML 6.0's, XDR MSXML 3.0's.
Sub TestSchemas()
  Dim cache, document, schema
  Set schema = DocumentOf("6.0", "<xs:schema xmlns:xs=""http://www.w3.org/2001/XMLSchema"" targetNamespace=""urn:book"" elementFormDefault=""qualified"">" & _
    "<xs:element name=""book""><xs:complexType><xs:sequence><xs:element name=""title"" type=""xs:string""/>" & _
    "<xs:element name=""pages"" type=""xs:positiveInteger""/></xs:sequence></xs:complexType></xs:element></xs:schema>")
  Set cache = CreateObject("Msxml2.XMLSchemaCache.6.0")
  cache.add "urn:book", schema
  Set document = NewDocument("6.0")
  Set document.schemas = cache
  document.loadXML "<book xmlns=""urn:book""><title>T</title><pages>12</pages></book>"
  Same "6.0 schema, a right document", document.validate.errorCode, 0
  document.loadXML "<book xmlns=""urn:book""><title>T</title><pages>none</pages></book>"
  Check document.parseError.errorCode <> 0 Or document.validate.errorCode <> 0, "6.0 schema, a wrong value", Hex(document.parseError.errorCode)

  Set schema = DocumentOf("3.0", "<Schema xmlns=""urn:schemas-microsoft-com:xml-data"" xmlns:dt=""urn:schemas-microsoft-com:datatypes"">" & _
    "<ElementType name=""pages"" content=""textOnly"" dt:type=""int""/><ElementType name=""book"" content=""eltOnly"" model=""closed"">" & _
    "<element type=""pages""/></ElementType></Schema>")
  Set cache = CreateObject("Msxml2.XMLSchemaCache.3.0")
  cache.add "urn:book", schema
  Set document = NewDocument("3.0")
  Set document.schemas = cache
  Check document.loadXML("<book xmlns=""urn:book""><pages>12</pages></book>"), "3.0 schema, a right document", Hex(document.parseError.errorCode)
  Check Not document.loadXML("<book xmlns=""urn:book""><pages>none</pages></book>"), "3.0 schema, a wrong value", Hex(document.parseError.errorCode)
End Sub

' MSXML 6.0 reads no document type until it is told to; 3.0 always has. (Without
' `validateOnParse` what the document type does not declare is no error.)
Sub TestDocumentTypes()
  Dim document, version, text
  text = "<!DOCTYPE a [<!ENTITY word ""known"">]><a>&word;</a>"
  Same "6.0 refuses a document type", Hex(DocumentOf("6.0", text).parseError.errorCode), "C00CE584"
  For Each version In Array("6.0", "3.0")
    Set document = NewDocument(version)
    document.validateOnParse = False
    If version = "6.0" Then document.setProperty "ProhibitDTD", False
    If document.loadXML(text) Then
      Same version & " reads a document type", document.documentElement.text, "known"
    Else
      Check False, version & " reads a document type", document.parseError.reason
    End If
  Next
End Sub

Sub TestReaderAndWriter(version)
  Dim reader, writer
  Set reader = CreateObject("Msxml2.SAXXMLReader." & version)
  Set writer = CreateObject("Msxml2.MXXMLWriter." & version)
  writer.omitXMLDeclaration = True
  Set reader.contentHandler = writer
  reader.parse Books
  Same version & " reader and writer", writer.output = Books, True
End Sub

' An error of WinINet's or WinHTTP's (0x80072xxx), or of the library in front of WinINet (0x800C0xxx).
Function IsNetworkError(number)
  IsNetworkError = Left(Hex(number), 5) = "80072" Or Left(Hex(number), 5) = "800C0"
End Function

' No server is needed: that nothing answers at a port nobody listens to is said by WinINet and
' WinHTTP, which each class has to find.
Sub TestServer()
  Dim name, request
  On Error Resume Next
  For Each name In Array("XMLHTTP.6.0", "ServerXMLHTTP.6.0", "XMLHTTP.3.0", "ServerXMLHTTP.3.0")
    Set request = CreateObject("Msxml2." & name)
    request.open "GET", "http://127.0.0.1:9/", False
    request.send
    Check IsNetworkError(Err.Number), name & " finds nobody", Hex(Err.Number)
    Err.Clear
  Next
End Sub

Sub TestStress(rounds)
  Dim round_, version, document, element, index, text, documents(), wrong
  For Each version In Array("6.0", "3.0")
    wrong = 0
    For round_ = 1 To rounds
      Set document = DocumentOf(version, "<list/>")
      For index = 1 To 2000
        Set element = document.createElement("entry")
        element.setAttribute "number", index
        element.text = "Text " & index
        document.documentElement.appendChild element
      Next
      text = document.xml
      Set document = DocumentOf(version, text)
      If document.documentElement.childNodes.length <> 2000 Or document.xml <> text Then wrong = wrong + 1
    Next
    Check wrong = 0, version & " big documents", rounds & " of 2000 elements, " & wrong & " wrong"

    text = ""
    For index = 1 To 200
      text = "<level>" & text & "</level>"
    Next
    ReDim documents(rounds * 20)
    For index = 0 To UBound(documents)
      Set documents(index) = DocumentOf(version, text)
      If documents(index).parseError.errorCode <> 0 Then wrong = wrong + 1
    Next
    Check wrong = 0, version & " many deep documents at once", (UBound(documents) + 1) & " of 200 levels, " & wrong & " wrong"
    Erase documents
  Next
End Sub

Sub Main()
  Dim version, rounds
  rounds = 20
  If WScript.Arguments.Named.Exists("rounds") Then rounds = CLng(WScript.Arguments.Named("rounds"))
  folder = files.BuildPath(files.GetSpecialFolder(2), "msxmltest")
  If files.FolderExists(folder) Then files.DeleteFolder folder, True
  files.CreateFolder folder

  TestOffice
  TestFiles
  TestClasses
  For Each version In Array("6.0", "3.0")
    TestEncodings version
    TestErrors version
    TestXPath version
    TestStyleSheet version
    TestReaderAndWriter version
  Next
  TestSchemas
  TestDocumentTypes
  TestServer
  TestStress rounds
  files.DeleteFolder folder, True
  Say "RESULT pass=" & passed & " fail=" & failed
  WScript.Quit failed
End Sub

Main
