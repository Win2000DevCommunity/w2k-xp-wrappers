// NetLinq.cs -- on-target check of the .NET Framework 3.5 on Windows 2000 +
// ExWrapper (and, for the reference answers, on Windows XP SP3).
//
// Compiled inside the guest by the Framework 3.5's own C# 3.0 compiler
// (Microsoft.NET\Framework\v3.5\csc.exe), so the test also proves the 3.5
// compiler runs: query expressions, lambdas, extension methods, anonymous
// types, implicitly typed locals and expression trees are C# 3.0. It then
// exercises what the 3.5 assemblies bring on top of the 2.0 runtime:
//   System.Core          LINQ to Objects, expression trees, HashSet<T>,
//                        ReaderWriterLockSlim, TimeZoneInfo (the system's
//                        time zones from the registry), named pipes
//                        (System.IO.Pipes), AesCryptoServiceProvider and
//                        SHA256CryptoServiceProvider (CryptoAPI's AES provider,
//                        PROV_RSA_AES, which ExWrapper gives Windows 2000);
//   System.Xml.Linq      LINQ to XML;
//   System.ServiceModel.Web (3.5)  the JSON serializer, and a REST service
//                        (WebServiceHost, WebGet) through the HTTP Server API.
// It prints one "NETLINQ: PASS|FAIL <check> <detail>" line per check and a
// final "NETLINQ: RESULT pass=<n> fail=<m>"; the exit code is the number of
// failures. Nothing it compares depends on the language of Windows: names
// and cultures are printed, never compared.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Linq.Expressions;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.ServiceModel;
using System.ServiceModel.Web;
using System.Text;
using System.Threading;
using System.Xml.Linq;

/// <summary>An extension method of the test's own: C# 3.0's extension syntax.</summary>
internal static class NumberExtensions
{
    public static bool IsEven(this int value) { return value % 2 == 0; }
}

/// <summary>A data contract for the JSON serializer check.</summary>
[DataContract]
public sealed class Shipment
{
    [DataMember] public string Destination { get; set; }
    [DataMember] public int Parcels { get; set; }
}

/// <summary>The REST service of the WCF 3.5 check.</summary>
[ServiceContract]
public interface IGreeting
{
    [OperationContract]
    [WebGet(UriTemplate = "greet/{name}")]
    string Greet(string name);
}

public sealed class GreetingService : IGreeting
{
    public string Greet(string name) { return "Hello, " + name; }
}

internal static class NetLinq
{
    private static int passed;
    private static int failed;

    private static void Check(bool condition, string name, string detail)
    {
        if (condition) passed++; else failed++;
        Console.WriteLine("NETLINQ: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    /// <summary>Runs one check; an exception is that check's failure, not the program's end.</summary>
    private static void Guard(string name, Action check)
    {
        try { check(); }
        catch (Exception exception)
        {
            failed++;
            Console.WriteLine("NETLINQ: FAIL {0} {1}: {2}", name, exception.GetType().Name, exception.Message);
        }
    }

    private static string Hex(byte[] bytes)
    {
        StringBuilder text = new StringBuilder(bytes.Length * 2);
        foreach (byte value in bytes) text.Append(value.ToString("x2"));
        return text.ToString();
    }

    private static int Main()
    {
        Console.WriteLine("NETLINQ: runtime={0} system-core={1}", Environment.Version,
                          typeof(Enumerable).Assembly.GetName().Version);

        Guard("linq-to-objects", delegate
        {
            // Query syntax, an extension method, ordering and an anonymous type.
            var evenSquares = from number in Enumerable.Range(1, 10)
                              where number.IsEven()
                              orderby number descending
                              select new { Number = number, Square = number * number };
            int sum = evenSquares.Sum(item => item.Square);
            string order = string.Join(",", evenSquares.Select(item => item.Number.ToString()).ToArray());
            Check(sum == 220 && order == "10,8,6,4,2", "linq-to-objects", "sum=" + sum + " order=" + order);
        });

        Guard("linq-grouping", delegate
        {
            var groups = Enumerable.Range(1, 12).GroupBy(number => number % 3)
                                   .OrderBy(group => group.Key)
                                   .Select(group => group.Key + ":" + group.Count()).ToArray();
            string shape = string.Join(" ", groups);
            Check(shape == "0:4 1:4 2:4", "linq-grouping", shape);
        });

        Guard("expression-tree", delegate
        {
            // An expression tree compiled at run time (System.Linq.Expressions, Reflection.Emit).
            Expression<Func<int, int>> doubling = value => value * 2;
            int result = doubling.Compile()(21);
            Check(result == 42 && doubling.Body.NodeType == ExpressionType.Multiply, "expression-tree",
                  doubling.ToString() + " -> " + result);
        });

        Guard("hashset", delegate
        {
            HashSet<int> first = new HashSet<int>(new int[] { 1, 2, 3, 4 });
            HashSet<int> second = new HashSet<int>(new int[] { 3, 4, 5 });
            first.IntersectWith(second);
            Check(first.SetEquals(new int[] { 3, 4 }), "hashset", "intersection=" + string.Join(",",
                  first.OrderBy(value => value).Select(value => value.ToString()).ToArray()));
        });

        Guard("linq-to-xml", delegate
        {
            XDocument document = new XDocument(
                new XElement("catalog",
                    new XElement("item", new XAttribute("id", 1), "pen"),
                    new XElement("item", new XAttribute("id", 2), "ink"),
                    new XElement("item", new XAttribute("id", 3), "paper")));
            XDocument parsed = XDocument.Parse(document.ToString());
            var names = (from item in parsed.Root.Elements("item")
                         where (int)item.Attribute("id") >= 2
                         select item.Value).ToArray();
            Check(string.Join(",", names) == "ink,paper", "linq-to-xml", string.Join(",", names));
        });

        Guard("reader-writer-lock-slim", delegate
        {
            ReaderWriterLockSlim gate = new ReaderWriterLockSlim();
            int shared = 0;
            Thread writer = new Thread(delegate()
            {
                gate.EnterWriteLock();
                try { shared = 7; } finally { gate.ExitWriteLock(); }
            });
            writer.Start();
            writer.Join();
            gate.EnterReadLock();
            int seen;
            try { seen = shared; } finally { gate.ExitReadLock(); }
            Check(seen == 7, "reader-writer-lock-slim", "value=" + seen);
        });

        Guard("timezoneinfo", delegate
        {
            // The system's own time zones (registry "Time Zones"); their names are
            // the system's language, so only their number and a round trip are compared.
            int zones = TimeZoneInfo.GetSystemTimeZones().Count;
            DateTime utcNow = new DateTime(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc);
            DateTime local = TimeZoneInfo.ConvertTimeFromUtc(utcNow, TimeZoneInfo.Local);
            DateTime back = TimeZoneInfo.ConvertTimeToUtc(local, TimeZoneInfo.Local);
            Console.WriteLine("NETLINQ: local-time-zone={0}", TimeZoneInfo.Local.Id);
            Check(zones > 10 && back == utcNow, "timezoneinfo", "zones=" + zones);
        });

        Guard("named-pipes", delegate
        {
            string pipeName = "ExWrapperNetLinq" + Environment.TickCount;
            using (NamedPipeServerStream server = new NamedPipeServerStream(pipeName, PipeDirection.InOut))
            {
                int received = -1;
                Thread client = new Thread(delegate()
                {
                    using (NamedPipeClientStream stream = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut))
                    {
                        stream.Connect(10000);
                        stream.WriteByte(42);
                        stream.Flush();
                        received = stream.ReadByte();
                    }
                });
                client.Start();
                server.WaitForConnection();
                int fromClient = server.ReadByte();
                server.WriteByte((byte)(fromClient + 1));
                server.Flush();
                client.Join();
                Check(fromClient == 42 && received == 43, "named-pipes", "server=" + fromClient + " client=" + received);
            }
        });

        Guard("aes-provider", delegate
        {
            // FIPS-197 appendix C.1: AES-128, key 00..0f, plaintext 00112233..eeff.
            using (AesCryptoServiceProvider aes = new AesCryptoServiceProvider())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
                byte[] plaintext = Enumerable.Range(0, 16).Select(value => (byte)(value * 0x11)).ToArray();
                byte[] ciphertext = aes.CreateEncryptor().TransformFinalBlock(plaintext, 0, 16);
                byte[] decrypted = aes.CreateDecryptor().TransformFinalBlock(ciphertext, 0, 16);
                Check(Hex(ciphertext) == "69c4e0d86a7b0430d8cdb78070b4c55a" && Hex(decrypted) == Hex(plaintext),
                      "aes-provider", Hex(ciphertext));
            }
        });

        Guard("sha256-provider", delegate
        {
            using (SHA256CryptoServiceProvider sha256 = new SHA256CryptoServiceProvider())
            {
                string digest = Hex(sha256.ComputeHash(Encoding.ASCII.GetBytes("abc")));
                Check(digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                      "sha256-provider", digest);
            }
        });

        Guard("json-serializer", delegate
        {
            DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(Shipment));
            using (MemoryStream buffer = new MemoryStream())
            {
                serializer.WriteObject(buffer, new Shipment { Destination = "Lyon", Parcels = 3 });
                string json = Encoding.UTF8.GetString(buffer.ToArray());
                buffer.Position = 0;
                Shipment back = (Shipment)serializer.ReadObject(buffer);
                Check(back.Destination == "Lyon" && back.Parcels == 3 && json.Contains("\"Parcels\":3"),
                      "json-serializer", json);
            }
        });

        Guard("wcf-rest", delegate
        {
            // A REST service hosted through the HTTP Server API, called with a plain GET.
            Uri address = new Uri("http://localhost:8737/ExWrapperNetLinq/");
            using (WebServiceHost host = new WebServiceHost(typeof(GreetingService), address))
            {
                host.Open();
                string reply;
                using (WebClient client = new WebClient())
                {
                    reply = client.DownloadString(new Uri(address, "greet/Windows2000"));
                }
                host.Close();
                Check(reply.Contains("Hello, Windows2000"), "wcf-rest", reply);
            }
        });

        Console.WriteLine("NETLINQ: RESULT pass={0} fail={1}", passed, failed);
        return failed;
    }
}
