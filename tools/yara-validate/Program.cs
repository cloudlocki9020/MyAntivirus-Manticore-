using System.Text.Json;
using Manticore.Core.Signatures;

// اعتبارسنجی قاعدهٔ YARA با پارسر واقعی Manticore.
//   --check-stdin : یک قاعده از stdin می‌خواند؛ کد خروج ۰ یعنی معتبر.
//   --batch <in> <out> : فایل JSON از [name, block] را می‌خواند و معتبرها را می‌نویسد.
if (args.Length > 0 && args[0] == "--check-stdin")
{
    var text = Console.In.ReadToEnd();
    try { YaraRule.Parse(text); return 0; }
    catch (Exception) { return 1; }
}
if (args.Length >= 3 && args[0] == "--batch")
{
    using var doc = JsonDocument.Parse(File.ReadAllText(args[1]));
    var good = new List<(string Name, string Block)>();
    foreach (var item in doc.RootElement.EnumerateArray())
    {
        var name = item[0].GetString() ?? "";
        var block = item[1].GetString() ?? "";
        try { YaraRule.Parse(block); good.Add((name, block)); }
        catch (Exception) { }
    }
    using (var w = File.Create(args[2]))
    using (var jw = new Utf8JsonWriter(w))
    {
        jw.WriteStartArray();
        foreach (var (name, block) in good)
        {
            jw.WriteStartArray();
            jw.WriteStringValue(name);
            jw.WriteStringValue(block);
            jw.WriteEndArray();
        }
        jw.WriteEndArray();
    }
    Console.WriteLine($"valid={good.Count} total={doc.RootElement.GetArrayLength()}");
    return 0;
}
Console.Error.WriteLine("usage: yara-validate --check-stdin | --batch <in> <out>");
return 2;
