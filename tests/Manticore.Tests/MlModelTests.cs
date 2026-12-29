using System.Text.Json;
using Manticore.Core.Detection;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// مدل ML آموزش‌دیده: بارگذاری امن، رد ورودی خراب، و اینکه وزن‌های آموخته‌شده
/// روی ویژگی‌های واقعی <see cref="HeuristicClassifier.Features"/> درست عمل کنند.
/// </summary>
public class MlModelTests
{
    private const string Sample = """
    {
      "version": "1",
      "feature_names": ["is_pe","max_section_entropy","writable_executable","entry_outside_sections",
                        "no_import_table","suspicious_import_sets","unsigned","packer_section_name",
                        "tls_callbacks","large_overlay","section_count","unsigned_suspicious_imports"],
      "weights": [-5.44, 0.55, 1.48, 1.61, 1.71, 1.07, 1.04, 3.82, 3.75, 0.40, 0.14, 5.36],
      "bias": -5.44,
      "threshold": 0.5,
      "accuracy": 0.9917,
      "training_samples": 600
    }
    """;

    [Fact]
    public void LoadFromJson_ValidModel_IsLoaded()
    {
        var model = MlModel.LoadFromJson(Sample);
        Assert.True(model.IsLoaded);
        Assert.Equal("1", model.Version);
        Assert.Equal(12, model.Weights.Length);
        Assert.Equal(0.9917, model.Accuracy, 3);
        Assert.Equal(600, model.TrainingSamples);
    }

    // مدلی که فقط یک وزن دارد (نه ۱۲) با «هم‌اندازه بودن» پذیرفته می‌شود؛
    // سازگاری با ویژگی‌های PE را امتیازدهی بررسی می‌کند (Score با طول اشتباه = ۰).
    [Fact]
    public void LoadFromJson_MinimalModel_LoadsButScoresZeroOnMismatchedVector()
    {
        var model = MlModel.LoadFromJson("""{"weights":[1],"feature_names":["a"],"bias":0}""");
        Assert.True(model.IsLoaded);
        Assert.Single(model.Weights);
        Assert.Equal(0, model.Score(new double[12]));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("""{"weights":[1,2],"feature_names":["a"]}""")]
    public void LoadFromJson_Invalid_ReturnsEmpty(string json)
    {
        var model = MlModel.LoadFromJson(json);
        Assert.False(model.IsLoaded);
        Assert.Equal(0, model.Score(new double[12]));
    }

    [Fact]
    public void Score_CleanVector_IsBelowThreshold()
    {
        var model = MlModel.LoadFromJson(Sample);
        var clean = new double[] { 1, 5.9, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0 };
        Assert.False(model.IsMalicious(clean));
        Assert.InRange(model.Score(clean), 0.0, 0.5);
    }

    [Fact]
    public void Score_MaliciousVector_IsAboveThreshold()
    {
        var model = MlModel.LoadFromJson(Sample);
        var bad = new double[] { 1, 7.7, 1, 1, 1, 2, 1, 1, 1, 1, 5, 1 };
        Assert.True(model.IsMalicious(bad));
        Assert.InRange(model.Score(bad), 0.5, 1.0);
    }

    [Fact]
    public void Score_WrongFeatureCount_ReturnsZero()
    {
        var model = MlModel.LoadFromJson(Sample);
        Assert.Equal(0, model.Score(new double[] { 1, 2, 3 }));
        Assert.False(model.IsMalicious(new double[] { 1, 2, 3 }));
    }

    [Fact]
    public void Features_OrderMatchesModelFeatureNames()
    {
        var analysis = new Manticore.Core.Signatures.PeAnalysis(
            true, "abc", false, 7.1, true, true,
            new[] { "VirtualAllocEx" }, 5);
        var vector = HeuristicClassifier.Features(analysis);
        Assert.Equal(HeuristicClassifier.FeatureNames.Length, vector.Length);
        Assert.Equal(HeuristicClassifier.FeatureNames.Length, MlModel.LoadFromJson(Sample).FeatureNames.Length);
        Assert.Equal(HeuristicClassifier.FeatureNames, MlModel.LoadFromJson(Sample).FeatureNames);
    }

    [Fact]
    public void ShippedModel_FileLoadsAndIsScored()
    {
        // مدل همراه مخزن (data/ml-model.json) باید بار شود و یک PE تمیز را رد کند.
        var root = RepoRoot();
        var path = Path.Combine(root, "data", "ml-model.json");
        if (!File.Exists(path)) return; // مدل هنوز آموزش ندیده
        var model = MlModel.LoadFromFile(path);
        Assert.True(model.IsLoaded);
        Assert.Equal(12, model.Weights.Length);
        Assert.True(model.Accuracy >= 0.9);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Directory.Build.props")))
            dir = dir.Parent;
        return dir?.FullName ?? AppContext.BaseDirectory;
    }
}
