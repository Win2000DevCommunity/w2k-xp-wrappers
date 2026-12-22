// NetWcf.cs -- on-target check of Windows Communication Foundation (.NET
// Framework 3.0 and 4.0) on Windows 2000 + ExWrapper: one service, hosted in
// this process, answered over WCF's three local transports by a client in the
// same process.
//
//   http        BasicHttpBinding at http://localhost:<port>/ExWrapperWcf/ --
//               the HTTP Server API (httpapi.dll / http.sys, which ExWrapper
//               brings to Windows 2000 as Windows XP's own) receives the
//               request;
//   tcp         NetTcpBinding (Windows security: the caller's own Kerberos /
//               NTLM negotiation, signed and encrypted) at net.tcp://localhost;
//   pipe        NetNamedPipeBinding at net.pipe://localhost -- a named pipe
//               whose name WCF publishes in a shared memory section;
//   identity    over the TCP binding the service sees the caller's own
//               Windows account (ServiceSecurityContext.WindowsIdentity).
//
// One "NETWCF: PASS|FAIL <check> <detail>" line per check and "NETWCF: RESULT
// pass=<n> fail=<m>"; the exit code is the number of failures. The ports are
// chosen above the ephemeral range Windows 2000 hands out (1024-5000).
using System;
using System.Security.Principal;
using System.ServiceModel;

[ServiceContract]
public interface IExWrapperEcho
{
    [OperationContract]
    string Echo(string text);

    [OperationContract]
    string CallerName();
}

[ServiceBehavior(InstanceContextMode = InstanceContextMode.Single, ConcurrencyMode = ConcurrencyMode.Multiple)]
public sealed class ExWrapperEcho : IExWrapperEcho
{
    public string Echo(string text)
    {
        return "echo:" + text;
    }

    public string CallerName()
    {
        ServiceSecurityContext context = ServiceSecurityContext.Current;
        if (context == null || context.WindowsIdentity == null) return "(anonymous)";
        return context.WindowsIdentity.Name;
    }
}

internal static class NetWcf
{
    private const int HttpPort = 18731;
    private const int TcpPort = 18732;
    private static int passed;
    private static int failed;

    private static void Check(bool condition, string name, string detail)
    {
        if (condition) passed++; else failed++;
        Console.WriteLine("NETWCF: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    private static string Describe(Exception error)
    {
        string text = error.GetType().Name + ": " + error.Message;
        if (error.InnerException != null) text += " <- " + error.InnerException.GetType().Name + ": " + error.InnerException.Message;
        return text.Replace('\r', ' ').Replace('\n', ' ');
    }

    // Call Echo over one binding and address; the channel is closed (or aborted) either way.
    private static void CallOver(string name, System.ServiceModel.Channels.Binding binding, string address)
    {
        ChannelFactory<IExWrapperEcho> factory = new ChannelFactory<IExWrapperEcho>(binding, new EndpointAddress(address));
        try
        {
            IExWrapperEcho channel = factory.CreateChannel();
            string answer = channel.Echo(name);
            Check(answer == "echo:" + name, name, answer);
            if (name == "tcp")
            {
                string caller = channel.CallerName();
                string self = WindowsIdentity.GetCurrent().Name;
                Check(string.Equals(caller, self, StringComparison.OrdinalIgnoreCase), "identity", caller);
            }
            ((IClientChannel)channel).Close();
            factory.Close();
        }
        catch (Exception error)
        {
            Check(false, name, Describe(error));
            factory.Abort();
        }
    }

    private static int Main()
    {
        string httpAddress = "http://localhost:" + HttpPort + "/ExWrapperWcf/";
        string tcpAddress = "net.tcp://localhost:" + TcpPort + "/ExWrapperWcf/";
        string pipeAddress = "net.pipe://localhost/ExWrapperWcf/";
        ServiceHost host = new ServiceHost(new ExWrapperEcho());
        try
        {
            host.AddServiceEndpoint(typeof(IExWrapperEcho), new BasicHttpBinding(), httpAddress);
            host.AddServiceEndpoint(typeof(IExWrapperEcho), new NetTcpBinding(SecurityMode.Transport), tcpAddress);
            host.AddServiceEndpoint(typeof(IExWrapperEcho), new NetNamedPipeBinding(), pipeAddress);
            host.Open();
            Check(host.State == CommunicationState.Opened, "host", host.State.ToString());
        }
        catch (Exception error)
        {
            Check(false, "host", Describe(error));
            Console.WriteLine("NETWCF: RESULT pass={0} fail={1}", passed, failed);
            return failed;
        }

        CallOver("http", new BasicHttpBinding(), httpAddress);
        CallOver("tcp", new NetTcpBinding(SecurityMode.Transport), tcpAddress);
        CallOver("pipe", new NetNamedPipeBinding(), pipeAddress);

        try { host.Close(); } catch (Exception error) { Console.WriteLine("NETWCF: INFO close {0}", Describe(error)); host.Abort(); }
        Console.WriteLine("NETWCF: RESULT pass={0} fail={1}", passed, failed);
        return failed;
    }
}
