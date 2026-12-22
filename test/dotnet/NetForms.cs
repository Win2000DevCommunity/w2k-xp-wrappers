// NetForms.cs -- on-target check of a Windows Forms program (.NET Framework 2.0
// and 4.0) on Windows 2000 + ExWrapper: a window with common controls is
// created, laid out and painted; the test reads back what the controls hold,
// then closes itself. One "NETFORMS: PASS|FAIL <check>" line per check and
// "NETFORMS: RESULT pass=<n> fail=<m>"; the exit code is the number of failures.
using System;
using System.Drawing;
using System.Windows.Forms;

internal sealed class NetFormsWindow : Form
{
    private readonly TextBox textBox = new TextBox();
    private readonly ListBox listBox = new ListBox();
    private readonly Button button = new Button();
    private readonly Timer closeTimer = new Timer();
    private int paintCount;
    internal int Passed;
    internal int Failed;

    internal NetFormsWindow()
    {
        Text = "ExWrapper Windows Forms check";
        ClientSize = new Size(360, 220);
        textBox.Location = new Point(10, 10);
        textBox.Width = 200;
        textBox.Text = "ExWrapper";
        listBox.Location = new Point(10, 40);
        listBox.Size = new Size(200, 100);
        for (int index = 0; index < 20; index++) listBox.Items.Add("Item " + index);
        button.Location = new Point(220, 10);
        button.Text = "OK";
        button.Click += delegate { Text = "clicked"; };
        Controls.Add(textBox);
        Controls.Add(listBox);
        Controls.Add(button);
        Paint += delegate { paintCount++; };
        closeTimer.Interval = 1500;
        closeTimer.Tick += OnCloseTimer;
        Load += delegate { closeTimer.Start(); };
    }

    private void Check(bool condition, string name, string detail)
    {
        if (condition) Passed++; else Failed++;
        Console.WriteLine("NETFORMS: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    private void OnCloseTimer(object sender, EventArgs arguments)
    {
        closeTimer.Stop();
        Check(IsHandleCreated && textBox.IsHandleCreated, "handles-created", "");
        Check(textBox.Text == "ExWrapper", "textbox-text", textBox.Text);
        listBox.SelectedIndex = 7;
        Check(listBox.SelectedItem != null && listBox.SelectedItem.ToString() == "Item 7", "listbox-selection",
              listBox.SelectedIndex.ToString());
        button.PerformClick();
        Check(Text == "clicked", "button-click", Text);
        Check(paintCount > 0, "painted", "paints=" + paintCount);
        using (Bitmap bitmap = new Bitmap(64, 64))
        using (Graphics graphics = Graphics.FromImage(bitmap))
        {
            graphics.Clear(Color.FromArgb(255, 10, 20, 30));
            Color pixel = bitmap.GetPixel(5, 5);
            Check(pixel.R == 10 && pixel.G == 20 && pixel.B == 30, "gdiplus-bitmap", pixel.ToString());
        }
        Close();
    }
}

internal static class NetForms
{
    [STAThread]
    private static int Main()
    {
        Application.EnableVisualStyles();
        NetFormsWindow window = new NetFormsWindow();
        Application.Run(window);
        Console.WriteLine("NETFORMS: RESULT pass={0} fail={1}", window.Passed, window.Failed);
        return window.Failed;
    }
}
