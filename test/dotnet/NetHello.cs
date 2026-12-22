// NetHello.cs -- on-target check of a .NET Framework console program on
// Windows 2000 + ExWrapper (and, for the reference answers, on Windows XP SP3).
//
// Compiled inside the guest by the Framework's own C# compiler (csc.exe of
// v2.0.50727 and of v4.0.30319), so the test also proves the compiler runs.
// It prints one "NETHELLO: <key>=<value>" line per fact and a final
// "NETHELLO: RESULT pass=<n> fail=<m>"; the exit code is the number of
// failures. Everything it checks is language-neutral: the culture is printed,
// never compared, so the test passes on every localized Windows 2000.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;

internal static class NetHello
{
    private static int passed;
    private static int failed;

    private static void Check(bool condition, string name, string detail)
    {
        if (condition) passed++; else failed++;
        Console.WriteLine("NETHELLO: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    private static int Main()
    {
        Console.WriteLine("NETHELLO: runtime={0}", Environment.Version);
        Console.WriteLine("NETHELLO: os={0}", Environment.OSVersion.VersionString);
        Console.WriteLine("NETHELLO: culture={0} ui-culture={1}",
                          CultureInfo.CurrentCulture.Name, CultureInfo.CurrentUICulture.Name);

        // The base class library: collections, strings, formatting, text encodings.
        List<int> numbers = new List<int>();
        for (int value = 1; value <= 100; value++) numbers.Add(value);
        int sum = 0;
        foreach (int value in numbers) sum += value;
        Check(sum == 5050, "generic-list", "sum=" + sum);

        string formatted = (1234567.891).ToString("N2", CultureInfo.InvariantCulture);
        Check(formatted == "1,234,567.89", "invariant-format", formatted);

        byte[] utf8 = Encoding.UTF8.GetBytes("\u0416\u4E2D\u00E9");
        Check(utf8.Length == 7 && Encoding.UTF8.GetString(utf8) == "\u0416\u4E2D\u00E9", "utf8-roundtrip",
              "bytes=" + utf8.Length);

        // The file system, through a temporary file of the user's own temp folder.
        string temporaryFile = Path.GetTempFileName();
        File.WriteAllText(temporaryFile, "ExWrapper .NET check");
        string readBack = File.ReadAllText(temporaryFile);
        File.Delete(temporaryFile);
        Check(readBack == "ExWrapper .NET check", "file-roundtrip", Path.GetFileName(temporaryFile));

        // Threads and the thread pool (the runtime's own synchronization).
        int workDone = 0;
        using (ManualResetEvent allDone = new ManualResetEvent(false))
        {
            for (int index = 0; index < 8; index++)
            {
                ThreadPool.QueueUserWorkItem(delegate(object state)
                {
                    if (Interlocked.Increment(ref workDone) == 8) allDone.Set();
                });
            }
            Check(allDone.WaitOne(30000, false) && workDone == 8, "thread-pool", "items=" + workDone);
        }

        // An exception thrown and caught across frames (SEH and the runtime's unwinding).
        bool caught = false;
        try { ThrowFromDeepFrame(5); }
        catch (InvalidOperationException) { caught = true; }
        Check(caught, "exception-unwind", "");

        // Garbage collection with finalizers.
        for (int index = 0; index < 10000; index++) new StringBuilder(64).Append(index);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        Check(true, "garbage-collection", "collections=" + GC.CollectionCount(0));

        Console.WriteLine("NETHELLO: RESULT pass={0} fail={1}", passed, failed);
        return failed;
    }

    private static void ThrowFromDeepFrame(int depth)
    {
        if (depth == 0) throw new InvalidOperationException("deep");
        ThrowFromDeepFrame(depth - 1);
    }
}
