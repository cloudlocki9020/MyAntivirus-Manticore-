using System.Text.Json;

namespace Manticore.Core.Detection;

/// <summary>
/// مدل خطی آموزش‌دیده برای طبقه‌بند PE. وزن‌ها از یک مجموعهٔ برچسب‌دار
/// (اسکریپت <c>tools/train-ml-model.py</c>) با رگرسیون لجستیک به‌دست می‌آیند و
/// در <c>data/ml-model.json</c> کنار پایگاه امضا نگه‌داری می‌شوند؛ این کلاس آن‌ها را
/// بار می‌کند و با <see cref="Score"/> احتمال بدخیم بودن را می‌دهد.
///
/// برخلاف <see cref="HeuristicClassifier"/> (وزن‌های دستی و توضیح‌پذیر)، این مدل
/// وزن‌های آموخته‌شده دارد و امضای دیجیتال فایل مدل در <c>manifest.json</c> ثبت
/// می‌شود تا دست‌کاری نشود.
/// </summary>
public sealed class MlModel
{
    public string Version { get; init; } = "0";
    public string[] FeatureNames { get; init; } = Array.Empty<string>();
    public double[] Weights { get; init; } = Array.Empty<double>();
    public double Bias { get; init; }
    /// <summary>آستانهٔ تصمیم روی احتمال (پیش‌فرض ۰٫۵).</summary>
    public double Threshold { get; init; } = 0.5;
    public double Accuracy { get; init; }
    public int TrainingSamples { get; init; }

    public static readonly MlModel Empty = new();

    public bool IsLoaded => Weights.Length > 0 && Weights.Length == FeatureNames.Length;

    /// <summary>
    /// احتمال بدخیم بودن برای بردار ویژگی <paramref name="features"/>.
    /// اگر مدل بار نشده باشد <c>0</c> برمی‌گردد (یعنی هیچ تصمیمی نمی‌گیرد).
    /// </summary>
    public double Score(double[] features)
    {
        if (!IsLoaded || features.Length != Weights.Length) return 0;
        var z = Bias;
        for (var i = 0; i < Weights.Length; i++) z += Weights[i] * features[i];
        return 1.0 / (1.0 + Math.Exp(-z));
    }

    public bool IsMalicious(double[] features) => Score(features) >= Threshold;

    /// <summary>بارگذاری از JSON؛ در صورت خرابی یا ناسازگاری، <see cref="Empty"/>.</summary>
    public static MlModel LoadFromJson(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return Empty;
            if (!root.TryGetProperty("weights", out var w) || w.ValueKind != JsonValueKind.Array) return Empty;
            if (!root.TryGetProperty("feature_names", out var f) || f.ValueKind != JsonValueKind.Array) return Empty;

            var weights = w.EnumerateArray().Select(e => e.GetDouble()).ToArray();
            var names = f.EnumerateArray().Select(e => e.GetString() ?? string.Empty).ToArray();
            if (weights.Length == 0 || weights.Length != names.Length) return Empty;
            if (weights.Any(double.IsNaN) || weights.Any(double.IsInfinity)) return Empty;

            return new MlModel
            {
                Version = root.TryGetProperty("version", out var v) ? v.GetString() ?? "0" : "0",
                FeatureNames = names,
                Weights = weights,
                Bias = root.TryGetProperty("bias", out var b) && b.ValueKind == JsonValueKind.Number ? b.GetDouble() : 0,
                Threshold = root.TryGetProperty("threshold", out var t) && t.ValueKind == JsonValueKind.Number ? t.GetDouble() : 0.5,
                Accuracy = root.TryGetProperty("accuracy", out var a) && a.ValueKind == JsonValueKind.Number ? a.GetDouble() : 0,
                TrainingSamples = root.TryGetProperty("training_samples", out var n) && n.ValueKind == JsonValueKind.Number ? n.GetInt32() : 0,
            };
        }
        // INTENTIONAL-CATCH: مدل خراب/ناقص نباید اسکن را متوقف کند؛ Empty
        // یعنی «مدل در دسترس نیست» و موتور به طبقه‌بند وزن‌دار برمی‌گردد.
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException
                                       or ArgumentException or NotSupportedException)
        {
            return Empty;
        }
    }

    public static MlModel LoadFromFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return Empty;
            return LoadFromJson(File.ReadAllText(path));
        }
        // INTENTIONAL-CATCH: خواندن فایل مدل (IO/دسترسی/رمزگذاری) نباید اسکن را بشکند.
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or NotSupportedException or ArgumentException
                                       or System.Security.SecurityException)
        {
            return Empty;
        }
    }

    /// <summary>
    /// مسیر فایل مدل کنار پایگاه امضا. اولویت با <c>ml-model.json</c> در پوشهٔ داده است.
    /// </summary>
    public static string? ResolveModelFile(string dataDir)
    {
        var candidate = Path.Combine(dataDir, "ml-model.json");
        return File.Exists(candidate) ? candidate : null;
    }

    /// <summary>
    /// مثل <see cref="ResolveModelFile"/> ولی هش فایل را با <c>ml_model_sha256</c>
    /// در <c>manifest.json</c> همان پوشه هم می‌سنجد. اگر مانیفست این فیلد را داشته
    /// باشد و نخواند، <c>null</c> برمی‌گردد تا مدل دست‌کاری‌شده بارگذاری نشود.
    /// (اگر مانیفست فیلد را نداشته باشد، فایل پذیرفته می‌شود: مانیفست‌های قدیمی
    /// پیش از افزوده‌شدن این فیلد امضا شده‌اند.)
    /// </summary>
    public static string? ResolveVerifiedModelFile(string dataDir)
    {
        var candidate = ResolveModelFile(dataDir);
        if (candidate is null) return null;
        var manifestPath = Path.Combine(dataDir, "manifest.json");
        if (!File.Exists(manifestPath)) return candidate;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(manifestPath));
            if (!doc.RootElement.TryGetProperty("ml_model_sha256", out var el)) return candidate;
            var expected = el.GetString();
            if (string.IsNullOrWhiteSpace(expected)) return candidate;
            if (expected.Length != 64) return null;
            string actual;
            using (var stream = new FileStream(candidate, FileMode.Open, FileAccess.Read, FileShare.Read,
                       bufferSize: 81920, FileOptions.SequentialScan))
            {
                actual = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream)).ToLowerInvariant();
            }
            return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase) ? candidate : null;
        }
        // INTENTIONAL-CATCH: مانیفست خراب/خوانده‌نشدنی نباید اسکن را بشکند؛ مدل بدون
        // ادعای هش پذیرفته می‌شود (همان رفتار پیش از این بررسی).
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or System.Text.Json.JsonException or NotSupportedException
                                       or ArgumentException)
        {
            return candidate;
        }
    }
}
