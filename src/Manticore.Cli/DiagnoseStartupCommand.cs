using Manticore.Core.Diagnostics;

namespace Manticore.Cli;

internal static class DiagnoseStartupCommand
{
    private const int MaxLogTailBytes = 256 * 1024;

    /// <summary>
    /// خواندن دنبالهٔ فایل لاگ: startup.log فقط افزوده می‌شود و اجرای آخر در
    /// انتهای آن است، پس برای فایل‌های بزرگ کل محتوا در حافظه بارگذاری نمی‌شود.
    /// اگر فایل کوچک‌تر از سقف باشد، همان کل فایل خوانده می‌شود.
    /// </summary>
    private static string ReadTail(string path, int maxBytes)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite,
            bufferSize: 8192, FileOptions.SequentialScan);
        var length = stream.Length;
        if (length <= maxBytes)
        {
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        }
        stream.Seek(-maxBytes, SeekOrigin.End);
        var buffer = new byte[maxBytes];
        var read = 0;
        while (read < buffer.Length)
        {
            var n = stream.Read(buffer, read, buffer.Length - read);
            if (n <= 0) break;
            read += n;
        }
        // نخستین خط ممکن است نیمه‌بریده باشد؛ از نخستین خط کامل شروع می‌کنیم.
        var text = System.Text.Encoding.UTF8.GetString(buffer, 0, read);
        var firstNewline = text.IndexOf('\n');
        return firstNewline >= 0 ? text[(firstNewline + 1)..] : text;
    }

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
                content = ReadTail(path, MaxLogTailBytes);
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
