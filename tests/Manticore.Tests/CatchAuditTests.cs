using System.Text.RegularExpressions;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// سنجش ثابت (بدون اجرا) روی درخت کد: هیچ «catch (Exception)» بی‌فیلتر و بی‌ثبت
/// نباید وارد شود، و هر استثنای عمدی باید با نشانگر INTENTIONAL-CATCH همراه باشد.
/// این تست جلوی برگشت الگوی «بلعیدن خطا» را در بازبینی‌های بعدی می‌گیرد.
/// </summary>
public class CatchAuditTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Manticore.sln"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Manticore.sln not found above the test binary.");
    }

    [Fact]
    public void NoBareSwallowingCatchRemainsInSource()
    {
        var root = Path.Combine(RepoRoot(), "src");
        var offenders = new List<string>();
        foreach (var file in Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") ||
                file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")) continue;
            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
            {
                if (!lines[i].Contains("catch (Exception)", StringComparison.Ordinal)) continue;
                // یک بلوک توضیحی (که در AppLog.cs هست) یا نشانگر عمدی مجاز است.
                var window = string.Join('\n', lines.Skip(Math.Max(0, i - 3)).Take(4));
                if (window.Contains("INTENTIONAL-CATCH", StringComparison.Ordinal)) continue;
                if (window.Contains("/// ", StringComparison.Ordinal)) continue;
                offenders.Add($"{Path.GetRelativePath(root, file)}:{i + 1}");
            }
        }
        Assert.True(offenders.Count == 0, "catch (Exception) بدون فیلتر یا ثبت:\n" + string.Join('\n', offenders));
    }

    [Fact]
    public void EveryUnfilteredCatchIsDocumentedAsIntentional()
    {
        var root = RepoRoot();
        var untagged = new List<string>();
        // فقط catchهایی که فیلتر when ندارند: بعد از پارامتر باید «{» یا «}» یا خط جدید بیاید،
        // نه کلمهٔ when. (الگوی قبلی با \s* و lookahead، catchهای when‌دار را هم می‌گرفت.)
        var pattern = new Regex(@"catch\s*\(Exception\s+\w+\)\s*[{\r\n]", RegexOptions.Compiled);
        foreach (var area in new[] { "src", "tests" })
        {
            foreach (var file in Directory.EnumerateFiles(Path.Combine(root, area), "*.cs", SearchOption.AllDirectories))
            {
                if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") ||
                    file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")) continue;
                var text = File.ReadAllText(file);
                var lines = text.Split('\n');
                for (var i = 0; i < lines.Length; i++)
                {
                    if (!pattern.IsMatch(lines[i])) continue;
                    var next = i + 1 < lines.Length ? lines[i + 1] : string.Empty;
                    // یک catch بدون فیلتر یا AppLog.Swallow/Error/ReportFatal را صدا می‌زند
                    // یا نشانگر INTENTIONAL-CATCH دارد یا در تست است (که خطا بالا می‌رود).
                    // پنجرهٔ بررسی از ۳ خط قبل تا ۶ خط بعد است تا هم توضیح بالای
                    // catch (که در RealTimeProtector.Worker هست) و هم بدنهٔ آن دیده شود.
                    var window = string.Join('\n', lines.Skip(Math.Max(0, i - 3)).Take(10));
                    if (window.Contains("AppLog.Swallow", StringComparison.Ordinal) ||
                        window.Contains("AppLog.Error", StringComparison.Ordinal) ||
                        window.Contains("ReportFatal", StringComparison.Ordinal) ||
                        window.Contains("WriteLog", StringComparison.Ordinal) ||
                        window.Contains("Trace(", StringComparison.Ordinal) ||
                        window.Contains("INTENTIONAL-CATCH", StringComparison.Ordinal) ||
                        area == "tests") continue;
                    untagged.Add($"{Path.GetRelativePath(root, file)}:{i + 1}");
                }
            }
        }
        Assert.True(untagged.Count == 0, "catch بدون فیلتر که مستند نشده:\n" + string.Join('\n', untagged));
    }
}
