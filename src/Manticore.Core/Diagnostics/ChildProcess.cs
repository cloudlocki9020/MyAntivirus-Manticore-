using System.Diagnostics;

namespace Manticore.Core.Diagnostics;

/// <summary>
/// نتیجهٔ اجرای یک فرایند فرزند: کد خروج، خروجی‌ها و پرچم «مهلت تمام شد».
/// </summary>
public readonly record struct ChildProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut)
{
    /// <summary>فرایند با کد ۰ تمام شد (نه مهلت‌خورده).</summary>
    public bool Succeeded => !TimedOut && ExitCode == 0;
}

/// <summary>
/// اجرای امن فرایند فرزند در یک جا، با سه قاعده‌ای که قبلاً در چند فایل تکرار
/// شده بود و هر کدام یک جای اشکال داشت:
/// <list type="bullet">
/// <item>خواندن هم‌زمان stdout و stderr: اگر خروجی خطا از بافر لوله بزرگ‌تر شود،
/// خواندن ترتیبی stdout و بعد stderr تا وقتی فرایند بسته نشده قفل می‌کند (deadlock).</item>
/// <item>مهلت واقعی: <c>WaitForExit(timeout)</c> بدون خواندن هم‌زمان لوله‌ها
/// مهلت را بی‌اثر می‌کند؛ اینجا خواندن‌ها در پس‌زمینه‌اند و مهلت رعایت می‌شود.</item>
/// <item>کشتن درخت فرایند در مهلت/لغو، تا <c>schtasks</c> یا <c>netsh</c> زامبی نماند.</item>
/// </list>
/// بدون <c>UseShellExecute</c> و بدون هیچ رشتهٔ فرمانی: آرگومان‌ها با
/// <see cref="ProcessStartInfo.ArgumentList"/> می‌روند تا تزریق آرگومان ممکن نباشد.
/// </summary>
public static class ChildProcess
{
    /// <summary>مهلت پیش‌فرض برای ابزارهای سیستمی سریع (netsh، schtasks، ipconfig).</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);

    /// <summary>
    /// فرمان را اجرا می‌کند و تا پایان یا مهلت منتظر می‌ماند. هیچ‌وقت استثنا پرت
    /// نمی‌کند: خطای شروع فرایند به‌صورت نتیجهٔ ناموفق برمی‌گردد.
    /// </summary>
    public static ChildProcessResult Run(
        string fileName,
        IEnumerable<string>? arguments = null,
        TimeSpan? timeout = null,
        string? standardInput = null,
        CancellationToken cancellationToken = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = standardInput is not null,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        if (arguments is not null)
            foreach (var a in arguments) psi.ArgumentList.Add(a);

        Process? process = null;
        try
        {
            process = Process.Start(psi);
            if (process is null)
                return new ChildProcessResult(-1, string.Empty, $"Unable to start {fileName}.", false);

            // خواندن هر دو لوله در پس‌زمینه، پیش از هر انتظاری: بدون این، خروجی
            // بزرگ‌تر از بافر (۶۴KB) قفل می‌کند.
            var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

            if (standardInput is not null)
            {
                try
                {
                    process.StandardInput.Write(standardInput);
                    process.StandardInput.Close();
                }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException)
                {
                    AppLog.Swallow("ChildProcess.Input", ex);
                }
            }

            var limit = timeout ?? DefaultTimeout;
            var exited = process.WaitForExit(limit);
            if (!exited || cancellationToken.IsCancellationRequested)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
                { AppLog.Swallow("ChildProcess.Kill", ex); }
                return new ChildProcessResult(-2,
                    SafeResult(stdoutTask), SafeResult(stderrTask),
                    true);
            }

            var stdout = SafeResult(stdoutTask);
            var stderr = SafeResult(stderrTask);
            return new ChildProcessResult(process.ExitCode, stdout.Trim(), stderr.Trim(), false);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            AppLog.Swallow("ChildProcess.Run", ex);
            return new ChildProcessResult(-1, string.Empty, ex.Message, false);
        }
        finally
        {
            process?.Dispose();
        }
    }

    private static string SafeResult(Task<string> task)
    {
        try { return task.Wait(TimeSpan.FromSeconds(5)) ? task.Result : string.Empty; }
        catch (Exception ex) when (ex is AggregateException or OperationCanceledException or ObjectDisposedException)
        { return string.Empty; }
    }
}
