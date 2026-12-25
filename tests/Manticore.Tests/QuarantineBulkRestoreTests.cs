using System.Text;
using Manticore.Core.Models;
using Manticore.Core.Quarantine;
using Xunit;

namespace Manticore.Tests;

public class QuarantineBulkRestoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "manticore-bulk-restore-tests", Guid.NewGuid().ToString("N"));
    public QuarantineBulkRestoreTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private (string Path, byte[] Bytes, QuarantineManager Q) QuarantineOne(string relative, QuarantineManager q)
    {
        var file = Path.Combine(_dir, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var bytes = Encoding.ASCII.GetBytes("payload for " + relative);
        File.WriteAllBytes(file, bytes);
        q.Quarantine(new ThreatInfo
        {
            FilePath = file, ThreatName = "Test.Threat",
            DetectionType = DetectionType.SignaturePattern, FileSize = bytes.Length
        });
        Assert.False(File.Exists(file), "file must have been quarantined");
        return (file, bytes, q);
    }

    [Fact]
    public void RestoreAll_RestoresEveryQuarantinedItem()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var a = QuarantineOne(Path.Combine("alpha", "one.bat"), q);
        var b = QuarantineOne(Path.Combine("beta", "two.bat"), q);
        var c = QuarantineOne("three.bat", q);
        Assert.Equal(3, q.Records.Count);

        var results = q.RestoreAll();

        Assert.Equal(3, results.Count);
        Assert.All(results, r => Assert.True(r.Success, r.Error));
        Assert.Empty(q.Records);
        Assert.Equal(a.Bytes, File.ReadAllBytes(a.Path));
        Assert.Equal(b.Bytes, File.ReadAllBytes(b.Path));
        Assert.Equal(c.Bytes, File.ReadAllBytes(c.Path));

        // فهرست روی دیسک هم خالی شده باشد (بعد از بازنشانی نمونه از index.json خوانده می‌شود).
        Assert.Empty(new QuarantineManager(Path.Combine(_dir, "q")).Records);
    }

    [Fact]
    public void RestoreAll_OnEmptyQuarantine_ReturnsNothing()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        Assert.Empty(q.RestoreAll());
    }

    [Fact]
    public void RestoreFolder_RestoresOnlyFilesUnderThatFolder()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var inside = QuarantineOne(Path.Combine("target", "sub", "in.bat"), q);
        var outside = QuarantineOne(Path.Combine("other", "out.bat"), q);

        var results = q.RestoreFolder(Path.Combine(_dir, "target"));

        var only = Assert.Single(results);
        Assert.True(only.Success, only.Error);
        Assert.Equal(inside.Path, only.Record.OriginalPath);
        Assert.True(File.Exists(inside.Path));
        Assert.False(File.Exists(outside.Path), "a file outside the folder must stay quarantined");
        Assert.Equal(outside.Path, Assert.Single(q.Records).OriginalPath);
    }

    [Fact]
    public void RestoreFolder_DoesNotMatchSiblingFolderWithSamePrefix()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var sibling = QuarantineOne(Path.Combine("data2", "x.bat"), q);
        QuarantineOne(Path.Combine("data", "y.bat"), q);

        var results = q.RestoreFolder(Path.Combine(_dir, "data"));

        Assert.Single(results);
        Assert.True(File.Exists(results[0].Record.OriginalPath));
        Assert.False(File.Exists(sibling.Path), "«data2» must not be treated as inside «data»");
    }

    [Fact]
    public void RestoreAll_WhenOriginalAlreadyRestored_IsNotAnError()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var item = QuarantineOne("again.bat", q);
        q.RestoreAll();
        Assert.True(File.Exists(item.Path));
        // همان فایل یک بار دیگر قرنطینه می‌شود و مقصد از قبل با همان محتوا موجود است.
        q.Quarantine(new ThreatInfo
        {
            FilePath = item.Path, ThreatName = "Test.Threat",
            DetectionType = DetectionType.SignaturePattern, FileSize = item.Bytes.Length
        });
        var results = q.RestoreAll();
        Assert.True(Assert.Single(results).Success);
        Assert.Equal(item.Bytes, File.ReadAllBytes(item.Path));
    }

    [Fact]
    public void RestoreAll_WhenDestinationHasDifferentContent_DoesNotOverwriteIt()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var item = QuarantineOne("conflict.bat", q);
        File.WriteAllBytes(item.Path, Encoding.ASCII.GetBytes("a different file the user put there"));
        var results = q.RestoreAll();
        var r = Assert.Single(results);
        Assert.False(r.Success);
        Assert.Equal("Restore destination already exists", r.Error);
        Assert.Equal("a different file the user put there", File.ReadAllText(item.Path));
        Assert.Single(q.Records);
    }

    [Fact]
    public void RestoreFolder_NoMatch_ReturnsEmptyAndKeepsQuarantine()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        QuarantineOne(Path.Combine("target", "in.bat"), q);

        var results = q.RestoreFolder(Path.Combine(_dir, "nowhere"));

        Assert.Empty(results);
        Assert.Single(q.Records);

        // مسیر خالی/نامعتبر باید خطا بدهد نه اینکه همه را بازیابی کند.
        Assert.Throws<ArgumentException>(() => q.RestoreFolder("   "));
        Assert.Single(q.Records);
    }

    [Fact]
    public void RestoreFolder_AcceptsTrailingSeparatorAndQuotes()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var inside = QuarantineOne(Path.Combine("quoted", "a.bat"), q);
        var results = q.RestoreFolder("\"" + Path.Combine(_dir, "quoted") + Path.DirectorySeparatorChar + "\"");
        Assert.True(Assert.Single(results).Success);
        Assert.True(File.Exists(inside.Path));
    }

    [Fact]
    public void IsUnderFolder_HandlesTrailingSeparatorsAndCase()
    {
        var root = Path.Combine(_dir, "Case Folder");
        var file = Path.Combine(root, "nested", "file.exe");
        Assert.True(QuarantineManager.IsUnderFolder(file, root));
        Assert.True(QuarantineManager.IsUnderFolder(file, root + Path.DirectorySeparatorChar));
        Assert.True(QuarantineManager.IsUnderFolder(file, root.ToUpperInvariant()));
        Assert.False(QuarantineManager.IsUnderFolder(file, Path.Combine(_dir, "Case")));
        Assert.False(QuarantineManager.IsUnderFolder(file, "   "));
        Assert.False(QuarantineManager.IsUnderFolder(file, "bad\0path"));
    }

    [Fact]
    public void RestoreAll_OneBrokenItemDoesNotBlockTheRest()
    {
        var q = new QuarantineManager(Path.Combine(_dir, "q"));
        var good = QuarantineOne("good.bat", q);
        var bad = QuarantineOne("bad.bat", q);
        var badRecord = q.Records.Single(r => r.OriginalPath == bad.Path);
        File.Delete(badRecord.EncryptedFile);

        var results = q.RestoreAll();

        Assert.Equal(2, results.Count);
        Assert.Contains(results, r => r.Record.Id == badRecord.Id && !r.Success && r.Error is not null);
        Assert.Contains(results, r => r.Success && r.Record.OriginalPath == good.Path);
        Assert.True(File.Exists(good.Path));
        Assert.Equal(badRecord.Id, Assert.Single(q.Records).Id);
    }
}
