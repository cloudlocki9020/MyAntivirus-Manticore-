using Manticore.Core.Diagnostics;

namespace Manticore.Cli;

internal static class DiagnoseStartupCommand
{
    public static int Run(string[] args)
    {
        var path = args.Length > 0
            ? args[0]
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Manticore", "logs", "startup.log");

        string? content = null;
        if (File.Exists(path))
        {
            try
            {
                content = File.ReadAllText(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[fail] cannot read {path}: {ex.Message}");
                return 2;
            }
        }
        else
        {
            Console.WriteLine($"[fail] startup.log not found: {path}");
        }

        var d = StartupDfa.Analyze(content);
        var tag = d.Healthy ? "ok" : d.Running ? "warn" : "fail";
        Console.WriteLine($"[i] startup log : {path}");
        Console.WriteLine($"[i] stage       : {d.Stage}");
        Console.WriteLine($"[i] last event  : {d.LastEvent?.ToString() ?? "(none)"}");
        Console.WriteLine($"[i] expected    : {d.ExpectedNext?.ToString() ?? "(none)"}");
        Console.WriteLine($"[{tag}] {d.Summary}");
        return d.Running ? 0 : 2;
    }
}
