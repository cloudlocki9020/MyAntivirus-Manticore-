using System;
using System.IO;
using System.Runtime.CompilerServices;
using Manticore.Core.Diagnostics;

namespace Manticore.App;

/// <summary>
/// Runs before the generated Main and before WPF loads App.xaml, so host and
/// XAML initialisation failures still leave a trace in startup.log.
/// </summary>
internal static class StartupProbe
{
    [ModuleInitializer]
    internal static void Initialize()
    {
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Manticore", "logs");
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, "startup.log");
            File.AppendAllText(file,
                $"[{DateTime.Now:u}] module loaded (pid {Environment.ProcessId}, .NET {Environment.Version}, " +
                $"{(Environment.Is64BitProcess ? "x64" : "x86")}, exe {Environment.ProcessPath})\r\n");
            AppDomain.CurrentDomain.UnhandledException += (_, ev) =>
            {
                try
                {
                    File.AppendAllText(file,
                        $"[{DateTime.Now:u}] unhandled before WPF startup: {ev.ExceptionObject}\r\n");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // ثبت رویداد شکست خودش هم می‌تواند شکست بخورد؛ نباید کرش کند.
                }
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // اگر نتوانیم فایل لاگ را بسازیم، برنامه باید باز هم بالا بیاید.
        }
    }
}
