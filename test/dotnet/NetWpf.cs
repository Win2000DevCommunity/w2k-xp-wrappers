// NetWpf.cs -- on-target check of a Windows Presentation Foundation program
// (.NET Framework 3.0 and 4.0) on Windows 2000 + ExWrapper: a WPF window with
// text, a button and a shape is created and rendered by WPF's composition
// engine (milcore / wpfgfx); once its content has rendered, the test reads
// back the layout and renders a visual into a bitmap, then shuts down.
// One "NETWPF: PASS|FAIL <check>" line per check and "NETWPF: RESULT pass=<n>
// fail=<m>"; the exit code is the number of failures.
using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;

internal static class NetWpf
{
    private static int passed;
    private static int failed;

    private static void Check(bool condition, string name, string detail)
    {
        if (condition) passed++; else failed++;
        Console.WriteLine("NETWPF: {0} {1} {2}", condition ? "PASS" : "FAIL", name, detail);
    }

    [STAThread]
    private static int Main()
    {
        Application application = new Application();
        Window window = new Window();
        window.Title = "ExWrapper WPF check";
        window.Width = 360;
        window.Height = 240;
        StackPanel panel = new StackPanel();
        TextBlock text = new TextBlock();
        text.Text = "ExWrapper";
        text.FontSize = 20;
        Button button = new Button();
        button.Content = "OK";
        Rectangle rectangle = new Rectangle();
        rectangle.Width = 80;
        rectangle.Height = 40;
        rectangle.Fill = new SolidColorBrush(Color.FromRgb(10, 20, 30));
        panel.Children.Add(text);
        panel.Children.Add(button);
        panel.Children.Add(rectangle);
        window.Content = panel;
        Console.WriteLine("NETWPF: render-tier={0}", RenderCapability.Tier >> 16);

        window.ContentRendered += delegate
        {
            Check(text.ActualWidth > 0 && text.ActualHeight > 0, "text-layout",
                  text.ActualWidth.ToString("F0") + "x" + text.ActualHeight.ToString("F0"));
            Check(button.ActualHeight > 0, "button-layout", button.ActualHeight.ToString("F0"));
            // A drawing of its own (a visual in the window would carry its offset in the panel).
            DrawingVisual drawing = new DrawingVisual();
            using (DrawingContext context = drawing.RenderOpen())
                context.DrawRectangle(new SolidColorBrush(Color.FromRgb(10, 20, 30)), null, new Rect(0, 0, 80, 40));
            RenderTargetBitmap bitmap = new RenderTargetBitmap(80, 40, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render(drawing);
            byte[] pixels = new byte[80 * 40 * 4];
            bitmap.CopyPixels(pixels, 80 * 4, 0);
            Check(pixels[0] == 30 && pixels[1] == 20 && pixels[2] == 10 && pixels[3] == 255, "render-target-bitmap",
                  pixels[0] + "," + pixels[1] + "," + pixels[2] + "," + pixels[3]);
            window.Dispatcher.BeginInvoke(DispatcherPriority.Background,
                                          new DispatcherOperationCallback(delegate { application.Shutdown(); return null; }),
                                          null);
        };
        application.Run(window);
        Console.WriteLine("NETWPF: RESULT pass={0} fail={1}", passed, failed);
        return failed;
    }
}
