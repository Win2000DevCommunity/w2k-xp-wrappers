// NetWmi.cs -- on-target check of .NET programs that show themselves in WMI, on
// Windows 2000 + ExWrapper (and on Windows XP): their provider runs in the program
// ("decoupled", IWbemDecoupledRegistrar; DEFERRED_LOWLEVEL.md A34).
//
//   instrumentation   System.Management.Instrumentation of the .NET Framework 2.0:
//                     the program publishes two objects and fires events; WMI's
//                     clients (System.Management, in the same process and in a
//                     second one) find the objects, hear the events, and no longer
//                     find an object that is taken back;
//   like              Windows XP's LIKE, in every way System.Management asks: answers as
//                     they come or all at once, one by one or many together, gone through
//                     twice, with a sink, and for events;
//   wcf               Windows Communication Foundation's own provider, namespace
//                     root\ServiceModel (built with /define:WCF; the application's
//                     configuration NetWmi.exe.config switches it on): a service this
//                     program hosts, with its name and address.
//
// The first run enters the classes of the assembly into WMI (as InstallUtil.exe
// would), so it has to be an administrator's. One "NETWMI: PASS|FAIL <check>
// <detail>" line per check and "NETWMI: RESULT pass=<n> fail=<m>"; the exit code is
// the number of failures. "/ask PROCESS" and "/wait MILLISECONDS" are second processes.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management;
using System.Management.Instrumentation;
using System.Reflection;
using System.Threading;
#if WCF
using System.ServiceModel;
#endif

[assembly: Instrumented(@"root\ExWrapperNetWmi")]

[InstrumentationClass(InstrumentationType.Instance)]
public class ExWrapperNetState
{
    public int ProcessNumber;
    public string Name;
    public int Value;
}

[InstrumentationClass(InstrumentationType.Event)]
public class ExWrapperNetHappening
{
    public int ProcessNumber;
    public string Text;
    public int Number;
}

#if WCF
[ServiceContract]
public interface IExWrapperWmiEcho { [OperationContract] string Echo(string text); }
public sealed class ExWrapperWmiEcho : IExWrapperWmiEcho { public string Echo(string text) { return "echo:" + text; } }
#endif

internal static class NetWmi
{
    private const string Namespace = @"root\ExWrapperNetWmi";
    private static int passed, failed;
    private static readonly int Self = Process.GetCurrentProcess().Id;

    private static void Check(bool condition, string name, string detail)
    {
        if (condition) passed++; else failed++;
        Console.WriteLine("NETWMI: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    private static void Try(string name, ThreadStart check)
    {
        try { check(); }
        catch (Exception error) { Check(false, name, error.GetType().Name + ": " + error.Message.Trim()); }
    }

    // The names of the states a process shows, with their values.
    private static Dictionary<string, int> StatesOf(int process)
    {
        Dictionary<string, int> states = new Dictionary<string, int>();
        ManagementObjectSearcher searcher = new ManagementObjectSearcher(Namespace, "SELECT * FROM ExWrapperNetState WHERE ProcessNumber = " + process);
        foreach (ManagementObject found in searcher.Get()) states[(string)found["Name"]] = Convert.ToInt32(found["Value"]);
        return states;
    }

    private static void CheckObjects()
    {
        ExWrapperNetState first = new ExWrapperNetState(), second = new ExWrapperNetState();
        Dictionary<string, int> states;
        first.ProcessNumber = second.ProcessNumber = Self;
        first.Name = "first"; first.Value = 11;
        second.Name = "second \u0444\u4E2D"; second.Value = 22;                     // in any language
        Instrumentation.Publish(first);
        Instrumentation.Publish(second);
        states = StatesOf(Self);
        Check(states.Count == 2, "both objects are there", states.Count.ToString());
        Check(states.ContainsKey(second.Name) && states[second.Name] == 22, "with their properties", "");
        first.Value = 12;
        Check(StatesOf(Self)["first"] == 12, "a property that has changed", "");
        // another process asks
        ProcessStartInfo start = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, "/ask " + Self);
        start.UseShellExecute = false;
        using (Process other = Process.Start(start)) {
            other.WaitForExit();
            Check(other.ExitCode == 2, "another process finds them", other.ExitCode.ToString());
        }
        Instrumentation.Revoke(second);
        states = StatesOf(Self);
        Check(states.Count == 1 && states.ContainsKey("first"), "one is taken back", states.Count.ToString());
        Instrumentation.Revoke(first);
        Check(StatesOf(Self).Count == 0, "both are", "");
    }

    private static void CheckEvents()
    {
        const int Events = 20;
        int heard = 0, sum = 0;
        using (ManagementEventWatcher watcher = new ManagementEventWatcher(Namespace, "SELECT * FROM ExWrapperNetHappening")) {
            watcher.EventArrived += delegate(object sender, EventArrivedEventArgs arrived) {
                if (Convert.ToInt32(arrived.NewEvent["ProcessNumber"]) != Self) return;
                Interlocked.Add(ref sum, Convert.ToInt32(arrived.NewEvent["Number"]));
                Interlocked.Increment(ref heard);
            };
            watcher.Start();
            Thread.Sleep(3000);
            for (int number = 1; number <= Events; number++) {
                ExWrapperNetHappening happening = new ExWrapperNetHappening();
                happening.ProcessNumber = Self;
                happening.Text = "number " + number;
                happening.Number = number;
                Instrumentation.Fire(happening);
            }
            for (int waited = 0; waited < 200 && heard < Events; waited++) Thread.Sleep(100);
            watcher.Stop();
        }
        Check(heard == Events, "every event is heard", heard.ToString());
        Check(sum == Events * (Events + 1) / 2, "each once", sum.ToString());
    }

    // The names of what there is, in order.
    private static string NamesOf(System.Collections.IEnumerable objects)
    {
        List<string> names = new List<string>();
        foreach (ManagementBaseObject found in objects) names.Add((string)found["Name"]);
        names.Sort(StringComparer.Ordinal);
        return string.Join(" ", names.ToArray());
    }

    private static void CheckLike()
    {
        const string Query = "SELECT Name FROM Win32_Service WHERE Name LIKE '%r%' AND NOT DisplayName LIKE '%[x-z]%_'";
        List<ManagementBaseObject> wanted = new List<ManagementBaseObject>(), heard = new List<ManagementBaseObject>();
        foreach (ManagementObject service in new ManagementObjectSearcher("SELECT * FROM Win32_Service").Get()) {
            string shown = ((string)service["DisplayName"]).ToLowerInvariant();
            int first = shown.IndexOfAny(new char[] { 'x', 'y', 'z' });
            if (((string)service["Name"]).ToLowerInvariant().IndexOf('r') >= 0 && (first < 0 || first == shown.Length - 1)) wanted.Add(service);
        }
        string names = NamesOf(wanted);
        Check(wanted.Count > 5, "like: services to look for", names);

        ManagementObjectCollection found = new ManagementObjectSearcher(Query).Get();
        Check(NamesOf(found) == names, "like: as they come", NamesOf(found));
        Check(found.Count == wanted.Count, "like: gone through again", found.Count.ToString());
        foreach (int block in new int[] { 1, 7, 1000 }) {
            EnumerationOptions options = new EnumerationOptions();
            options.ReturnImmediately = false;
            options.Rewindable = false;
            options.EnsureLocatable = true;
            options.BlockSize = block;
            found = new ManagementObjectSearcher(null, new ObjectQuery(Query), options).Get();
            Check(NamesOf(found) == names, "like: all at once, together " + block, "");
        }

        ManagementOperationObserver observer = new ManagementOperationObserver();
        ManualResetEvent isComplete = new ManualResetEvent(false);
        ManagementStatus status = ManagementStatus.Pending;
        observer.ObjectReady += delegate(object sender, ObjectReadyEventArgs ready) { lock (heard) heard.Add(ready.NewObject); };
        observer.Completed += delegate(object sender, CompletedEventArgs completed) { status = completed.Status; isComplete.Set(); };
        new ManagementObjectSearcher(Query).Get(observer);
        Check(isComplete.WaitOne(60000, false) && status == ManagementStatus.NoError, "like: a sink's end", status.ToString());
        Check(NamesOf(heard) == names, "like: a sink's answers", NamesOf(heard));
    }

    // Events with LIKE: a second process of this program starts, whose name the query knows
    // only by its beginning; and one that does not count.
    private static void CheckLikeEvents()
    {
        const string Query = "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name LIKE 'NETWMI%.exe'";
        string own = Assembly.GetExecutingAssembly().Location;
        List<string> heard = new List<string>();
        using (ManagementEventWatcher watcher = new ManagementEventWatcher(Query)) {
            watcher.EventArrived += delegate(object sender, EventArrivedEventArgs arrived) {
                lock (heard) heard.Add((string)((ManagementBaseObject)arrived.NewEvent["TargetInstance"])["Name"]);
            };
            watcher.Start();
            Thread.Sleep(3000);
            foreach (string program in new string[] { "ping.exe", own }) {
                ProcessStartInfo start = new ProcessStartInfo(program, program == own ? "/wait 5000" : "-n 5 127.0.0.1");
                start.UseShellExecute = false;
                start.RedirectStandardOutput = true;
                using (Process other = Process.Start(start)) other.StandardOutput.ReadToEnd();
            }
            for (int waited = 0; waited < 100 && heard.Count == 0; waited++) Thread.Sleep(100);
            watcher.Stop();
        }
        Check(heard.Count == 1 && string.Equals(heard[0], System.IO.Path.GetFileName(own), StringComparison.OrdinalIgnoreCase),
              "like: the event of the process, no other's", string.Join(" ", heard.ToArray()));
    }

#if WCF
    // WCF's own names of what a query finds, those `isWanted` says yes to. WCF registers its
    // provider in a thread of its own: some time is given to it.
    private static int CountWcf(string query, Predicate<ManagementObject> isWanted)
    {
        int count = 0;
        for (int waited = 0; waited < 60 && count == 0; waited++) {
            if (waited != 0) Thread.Sleep(500);
            foreach (ManagementObject found in new ManagementObjectSearcher(@"root\ServiceModel", query).Get()) {
                if (isWanted(found)) count++;
                else Console.WriteLine("NETWMI: INFO another one: {0}", found.Path.RelativePath);
            }
        }
        return count;
    }

    private static void CheckWcf()
    {
        const string Address = "net.pipe://localhost/ExWrapperWmi/";
        using (ServiceHost host = new ServiceHost(typeof(ExWrapperWmiEcho), new Uri(Address))) {
            host.AddServiceEndpoint(typeof(IExWrapperWmiEcho), new NetNamedPipeBinding(), "echo");
            host.Open();
            int services = CountWcf("SELECT * FROM Service", delegate(ManagementObject service) {
                return (string)service["Name"] == "ExWrapperWmiEcho" && Convert.ToInt32(service["ProcessId"]) == Self;
            });
            Check(services == 1, "WCF's service", services.ToString());
            int endpoints = CountWcf("SELECT * FROM Endpoint", delegate(ManagementObject endpoint) {
                return ((string)endpoint["Address"]).StartsWith(Address, StringComparison.OrdinalIgnoreCase);
            });
            Check(endpoints == 1, "its endpoint", endpoints.ToString());
            host.Close();
        }
    }
#endif

    private static int Main(string[] arguments)
    {
        if (arguments.Length == 2 && arguments[0] == "/ask") return StatesOf(int.Parse(arguments[1])).Count;
        if (arguments.Length == 2 && arguments[0] == "/wait") { Thread.Sleep(int.Parse(arguments[1])); return 0; }
        Console.WriteLine("NETWMI: INFO runtime {0}", Environment.Version);
        Try("the classes are entered", delegate {
            Assembly self = Assembly.GetExecutingAssembly();
            if (!Instrumentation.IsAssemblyRegistered(self)) Instrumentation.RegisterAssembly(self);
            Check(Instrumentation.IsAssemblyRegistered(self), "the classes are entered", "");
        });
        Try("objects", CheckObjects);
        Try("events", CheckEvents);
        Try("like", CheckLike);
        Try("like, events", CheckLikeEvents);
#if WCF
        Try("wcf", CheckWcf);
#endif
        Console.WriteLine("NETWMI: RESULT pass={0} fail={1}", passed, failed);
        return failed;
    }
}
