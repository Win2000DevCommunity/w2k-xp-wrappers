// NetWf.cs -- on-target check of Windows Workflow Foundation (the .NET
// Framework 3.0's System.Workflow, also part of 4.0) on Windows 2000 +
// ExWrapper: a sequential workflow -- a code activity, a delay, a code
// activity -- runs in the workflow runtime of this process to completion.
//
//   runtime     the WorkflowRuntime starts (its default scheduler: the
//               thread pool);
//   sequential  the workflow completes and its output parameter is what its
//               two code activities computed, after the delay's timer fired
//               (the runtime's timer service);
//   delay       the delay took at least its 200 ms.
//
// One "NETWF: PASS|FAIL <check> <detail>" line per check and "NETWF: RESULT
// pass=<n> fail=<m>"; the exit code is the number of failures.
using System;
using System.Threading;
using System.Workflow.Activities;
using System.Workflow.ComponentModel;
using System.Workflow.Runtime;

public sealed class ExWrapperWorkflow : SequentialWorkflowActivity
{
    private int total;
    private DateTime delayStarted;
    private TimeSpan delayTaken;

    public ExWrapperWorkflow()
    {
        CodeActivity first = new CodeActivity("First");
        first.ExecuteCode += new EventHandler(AddFirst);
        DelayActivity pause = new DelayActivity("Pause");
        pause.TimeoutDuration = TimeSpan.FromMilliseconds(200);
        CodeActivity second = new CodeActivity("Second");
        second.ExecuteCode += new EventHandler(AddSecond);
        Activities.Add(first);
        Activities.Add(pause);
        Activities.Add(second);
    }

    // The workflow's output parameters: its public properties.
    public int Total { get { return total; } set { total = value; } }
    public double DelayMilliseconds { get { return delayTaken.TotalMilliseconds; } set { } }

    private void AddFirst(object sender, EventArgs e)
    {
        total += 20;
        delayStarted = DateTime.UtcNow;
    }

    private void AddSecond(object sender, EventArgs e)
    {
        delayTaken = DateTime.UtcNow - delayStarted;
        total += 22;
    }
}

internal static class NetWf
{
    private static int passed;
    private static int failed;

    private static void Check(bool condition, string name, string detail)
    {
        if (condition) passed++; else failed++;
        Console.WriteLine("NETWF: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    private static int Main()
    {
        try
        {
            using (WorkflowRuntime runtime = new WorkflowRuntime())
            {
                AutoResetEvent finished = new AutoResetEvent(false);
                int total = -1;
                double delayMilliseconds = -1;
                string failure = null;
                runtime.WorkflowCompleted += delegate(object sender, WorkflowCompletedEventArgs e)
                {
                    total = (int)e.OutputParameters["Total"];
                    delayMilliseconds = (double)e.OutputParameters["DelayMilliseconds"];
                    finished.Set();
                };
                runtime.WorkflowTerminated += delegate(object sender, WorkflowTerminatedEventArgs e)
                {
                    failure = e.Exception == null ? "terminated" : e.Exception.GetType().Name + ": " + e.Exception.Message;
                    finished.Set();
                };
                runtime.StartRuntime();
                Check(runtime.IsStarted, "runtime", "started");

                WorkflowInstance instance = runtime.CreateWorkflow(typeof(ExWrapperWorkflow));
                instance.Start();
                bool ended = finished.WaitOne(60000, false);
                Check(ended && failure == null && total == 42, "sequential",
                      !ended ? "no completion in 60 s" : failure != null ? failure : "total=" + total);
                Check(ended && failure == null && delayMilliseconds >= 190, "delay",
                      delayMilliseconds.ToString("F0") + " ms");
                runtime.StopRuntime();
            }
        }
        catch (Exception error)
        {
            string text = error.GetType().Name + ": " + error.Message;
            if (error.InnerException != null) text += " <- " + error.InnerException.Message;
            Check(false, "runtime", text.Replace('\r', ' ').Replace('\n', ' '));
        }
        Console.WriteLine("NETWF: RESULT pass={0} fail={1}", passed, failed);
        return failed;
    }
}
