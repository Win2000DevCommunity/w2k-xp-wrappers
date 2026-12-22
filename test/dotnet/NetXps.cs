// NetXps.cs -- on-target check of the XML Paper Specification support the
// .NET Framework 3.0 brings (ReachFramework, System.Printing and the XPS
// Essentials Pack's PrintTicket provider prntvpt.dll) on Windows 2000 +
// ExWrapper, as on Windows XP SP2 and later:
//
//   read-printed    the document XPSPRINT.EXE printed through the "Microsoft
//                   XPS Document Writer" (%TEMP%\EXSXPST.XPS, from a GDI
//                   program) opens with System.Windows.Xps.Packaging's
//                   XpsDocument and has a fixed document with a page;
//   write-read      a WPF visual written to an XPS document of its own with
//                   XpsDocumentWriter reads back with one page;
//   print-queue     the local print server lists the XPS Document Writer's
//                   queue (System.Printing over the spooler);
//   capabilities    the queue's PrintCapabilities -- built by the XPS pack's
//                   PrintTicket provider (prntvpt.dll, PTGetPrintCapabilities
//                   over the printer driver) -- name at least one page size;
//   ticket          the queue's default PrintTicket (PTConvertDevModeToPrintTicket)
//                   gives a page size.
//
// One "NETXPS: PASS|FAIL|INFO <check> <detail>" line per check and
// "NETXPS: RESULT pass=<n> fail=<m>"; the exit code is the number of
// failures. A document that XPSPRINT did not leave is reported as INFO, not
// as a failure of this program.
using System;
using System.IO;
using System.IO.Packaging;
using System.Printing;
using System.Windows;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Xps;
using System.Windows.Xps.Packaging;

internal static class NetXps
{
    private const string PrinterName = "Microsoft XPS Document Writer";
    private static int passed;
    private static int failed;

    private static void Check(bool condition, string name, string detail)
    {
        if (condition) passed++; else failed++;
        Console.WriteLine("NETXPS: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    // The number of pages of the first fixed document of an XPS package.
    private static int CountPages(string path)
    {
        using (XpsDocument document = new XpsDocument(path, FileAccess.Read))
        {
            FixedDocumentSequence sequence = document.GetFixedDocumentSequence();
            if (sequence == null || sequence.References.Count == 0) return 0;
            FixedDocument fixedDocument = sequence.References[0].GetDocument(false);
            return fixedDocument == null ? 0 : fixedDocument.Pages.Count;
        }
    }

    private static void ReadPrintedDocument()
    {
        string printed = Path.Combine(Path.GetTempPath(), "EXSXPST.XPS");
        if (!File.Exists(printed))
        {
            Console.WriteLine("NETXPS: INFO read-printed no {0} (XPSPRINT.EXE did not run first)", printed);
            return;
        }
        try
        {
            int pages = CountPages(printed);
            Check(pages >= 1, "read-printed", "pages=" + pages);
        }
        catch (Exception error)
        {
            Check(false, "read-printed", error.GetType().Name + ": " + error.Message);
        }
    }

    private static void WriteAndReadBack()
    {
        string path = Path.Combine(Path.GetTempPath(), "EXSNETX.XPS");
        try
        {
            if (File.Exists(path)) File.Delete(path);
            DrawingVisual visual = new DrawingVisual();
            using (DrawingContext context = visual.RenderOpen())
            {
                context.DrawRectangle(Brushes.SteelBlue, null, new Rect(48, 48, 200, 100));
                context.DrawText(new FormattedText("ExWrapper XPS", System.Globalization.CultureInfo.InvariantCulture,
                                                   FlowDirection.LeftToRight, new Typeface("Arial"), 24,
                                                   Brushes.Black), new Point(56, 160));
            }
            using (XpsDocument document = new XpsDocument(path, FileAccess.ReadWrite))
            {
                XpsDocumentWriter writer = XpsDocument.CreateXpsDocumentWriter(document);
                writer.Write(visual);
            }
            int pages = CountPages(path);
            Check(pages == 1, "write-read", "pages=" + pages + " bytes=" + new FileInfo(path).Length);
        }
        catch (Exception error)
        {
            Check(false, "write-read", error.GetType().Name + ": " + error.Message);
        }
        finally
        {
            try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { }
        }
    }

    private static void AskThePrinter()
    {
        PrintQueue queue = null;
        try
        {
            using (LocalPrintServer server = new LocalPrintServer())
            {
                foreach (PrintQueue candidate in server.GetPrintQueues())
                {
                    if (string.Equals(candidate.Name, PrinterName, StringComparison.OrdinalIgnoreCase))
                        queue = candidate;
                }
                Check(queue != null, "print-queue", queue != null ? queue.Name : "not listed");
                if (queue == null) return;

                PrintCapabilities capabilities = queue.GetPrintCapabilities();
                int sizes = capabilities.PageMediaSizeCapability.Count;
                Check(sizes > 0, "capabilities", "page-sizes=" + sizes);

                PrintTicket ticket = queue.DefaultPrintTicket;
                PageMediaSize size = ticket == null ? null : ticket.PageMediaSize;
                Check(size != null && size.Width.HasValue && size.Height.HasValue, "ticket",
                      size == null ? "no page size"
                                   : (size.PageMediaSizeName.HasValue ? size.PageMediaSizeName.Value.ToString() : "unnamed") +
                                     " " + (size.Width.HasValue ? size.Width.Value.ToString("F0") : "?") + "x" +
                                     (size.Height.HasValue ? size.Height.Value.ToString("F0") : "?"));
            }
        }
        catch (Exception error)
        {
            Check(false, "printer", error.GetType().Name + ": " + error.Message);
        }
        finally
        {
            if (queue != null) queue.Dispose();
        }
    }

    [STAThread]
    private static int Main()
    {
        ReadPrintedDocument();
        WriteAndReadBack();
        AskThePrinter();
        Console.WriteLine("NETXPS: RESULT pass={0} fail={1}", passed, failed);
        return failed;
    }
}
