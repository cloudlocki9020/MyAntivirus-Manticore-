using System.Formats.Tar;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Manticore.Core.Signatures;

namespace Manticore.Update;

/// <summary>Importers for open antivirus signature databases, YARA rule packs and advisory feeds.</summary>
public static class OpenThreatImporter
{
    public const int MaxCvdBytes = 64 * 1024 * 1024;
    private const int MaxCvdEntryBytes = 24 * 1024 * 1024;
    private const int MaxYaraFileBytes = 2 * 1024 * 1024;
    private const int MaxNameLength = 180;
    /// <summary>
    /// سقف حجم آرشیو tar.gz بازشده در <see cref="YaraTarGz"/> (دفاع در برابر
    /// compression bomb: ۲ مگابایت gzip می‌تواند گیگابایت‌ها tar بدهد).
    /// </summary>
    public const int MaxYaraArchiveBytes = 128 * 1024 * 1024;
    /// <summary>سقف تعداد عضوهای آرشیو YARA (فایل‌های .yar و غیره).</summary>
    public const int MaxYaraArchiveEntries = 50_000;

    private static readonly Regex CvePattern = new(@"CVE-\d{4}-\d{4,}", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);
    // این چهار الگو قبلاً درون متد و برای هر آرشیو دوباره ساخته (و کامپایل) می‌شدند.
    private static readonly Regex HashRegex = new(@"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{32})\b", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex TokenSplitRegex = new(@"[\s<>""'`|]+", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex ChaitinNameRegex = new(@"(?m)^\s*name\s*:\s*([^\r\n#]+)", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex WhitespaceRegex = new(@"\s+", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex LeadingDateRegex = new(@"^\d{4}(?:[\s_\-]\d{1,2}){0,2}[\s_\-]+", RegexOptions.Compiled | RegexOptions.CultureInvariant);


    /// <summary>
    /// MalwareBazaar آرشیو ZIP ساعتی/روزانه: نام هر عضو، هش SHA-256 نمونه است
    /// (مثل <c>7d801f...e5cc.elf</c>). تا سقف maxEntries فقط نام‌ها را می‌خوانیم
    /// و محتوای فایل‌ها را استخراج نمی‌کنیم؛ پس حافظه و زمان مصرفی کم است.
    /// </summary>
    public static List<SignatureEntry> MalwareBazaarZip(byte[] zip, int maxEntries, List<string> warnings)
    {
        if (zip is null) throw new ArgumentNullException(nameof(zip));
        if (zip.Length < 22 || zip.Length > MaxCvdBytes) throw new FormatException("MalwareBazaar archive: invalid size");
        if (zip[0] != 0x50 || zip[1] != 0x4B) throw new FormatException("MalwareBazaar archive: not a ZIP payload");
        if (maxEntries <= 0) maxEntries = 60_000;

        var entries = new List<SignatureEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var stream = new MemoryStream(zip, writable: false);
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: false);
            foreach (var item in archive.Entries)
            {
                if (entries.Count >= maxEntries) break;
                var name = item.Name;
                var dot = name.IndexOf('.');
                var stem = dot > 0 ? name[..dot] : name;
                if (stem.Length != 64 || !AllHex(stem)) continue;
                var hash = stem.ToLowerInvariant();
                if (!seen.Add(hash)) continue;
                var ext = dot > 0 && dot + 1 < name.Length ? name[(dot + 1)..].ToLowerInvariant() : "bin";
                if (ext.Length > 16 || !AllAlphaNumeric(ext)) ext = "bin";
                entries.Add(new SignatureEntry
                {
                    Name = Clip($"abuse.ch.MalwareBazaar.{hash[..12]}"),
                    Sha256 = hash,
                    Severity = "High",
                    Confidence = 90,
                    Vendor = "abuse.ch",
                    Family = "unknown",
                    Description = Clip($"MalwareBazaar sample sha256={hash} type={ext}")
                });
            }
        }
        catch (InvalidDataException ex)
        {
            warnings.Add("MalwareBazaar archive: " + ex.Message);
            throw new FormatException("MalwareBazaar archive: " + ex.Message);
        }
        return entries;
    }

    public static List<SignatureEntry> ClamAvCvd(byte[] cvd, int maxEntries, List<string> warnings)
    {
        if (cvd is null) throw new ArgumentNullException(nameof(cvd));
        if (cvd.Length < 520 || cvd.Length > MaxCvdBytes) throw new FormatException("ClamAV CVD: invalid size");
        var header = Encoding.ASCII.GetString(cvd, 0, 12);
        if (!header.StartsWith("ClamAV-VDB:", StringComparison.Ordinal))
            throw new FormatException("ClamAV CVD: invalid header");
        if (cvd[512] != 0x1f || cvd[513] != 0x8b)
            throw new FormatException("ClamAV CVD: unsupported compression");

        if (maxEntries <= 0) maxEntries = 80_000;
        var entries = new List<SignatureEntry>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ndbIndex = 0;

        // باز کردن با سقف: بدنهٔ gzip یک CVD می‌تواند چند برابر باد شود و
        // TarReader روی GZipStream خام هیچ سقفی روی حجم بازشده ندارد (bomb).
        var decompressed = Manticore.Core.Signatures.BoundedGunZip.Decompress(cvd, 512, MaxCvdBytes);
        using var gzip = new MemoryStream(decompressed, writable: false);
        using var reader = new TarReader(gzip);

        while (entries.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = Path.GetFileName(entry.Name);
            var ext = Path.GetExtension(name).ToLowerInvariant();
            if (ext is not (".hsb" or ".msb" or ".hdb" or ".mdb" or ".ndb"))
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }

            if (entry.Length > MaxCvdEntryBytes)
            {
                warnings.Add($"ClamAV: skipped oversized {name}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }

            var text = ReadTextBounded(entry.DataStream, MaxCvdEntryBytes);
            if (ext == ".ndb")
            {
                foreach (var line in text.Split('\n'))
                {
                    if (entries.Count >= maxEntries) break;
                    var converted = ConvertNdbLine(line, ndbIndex);
                    if (converted is null) continue;
                    ndbIndex++;
                    if (!seenNames.Add(converted.Name)) continue;
                    entries.Add(converted);
                }
                continue;
            }

            var sizeFirst = ext is ".mdb" or ".msb";
            foreach (var rawLine in text.Split('\n'))
            {
                if (entries.Count >= maxEntries) break;
                var line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                var parts = line.Split(':', 3);
                if (parts.Length < 3) continue;
                var hash = (sizeFirst ? parts[1] : parts[0]).Trim();
                var size = (sizeFirst ? parts[0] : parts[1]).Trim();
                if (size.Length == 0 || !(size == "*" || AllDigits(size))) continue;
                string? sha256 = null;
                string? md5 = null;
                if (hash.Length == 64 && AllHex(hash)) sha256 = hash.ToLowerInvariant();
                else if (hash.Length == 32 && AllHex(hash)) md5 = hash.ToLowerInvariant();
                else continue;
                var threat = Clip(StripTypeSuffix(parts[2]));
                if (threat.Length == 0) continue;
                if (!seenHashes.Add(hash)) continue;
                var entryName = Clip("ClamAV." + threat) + "." + hash[..8];
                if (!seenNames.Add(entryName)) continue;
                entries.Add(new SignatureEntry
                {
                    Name = entryName,
                    Sha256 = sha256,
                    Md5 = md5,
                    Severity = "High",
                    Description = "ClamAV " + (sha256 is not null ? "SHA-256" : "MD5") + " signature: " + threat,
                    Family = threat,
                    Vendor = "ClamAV",
                    Cve = FirstCve(threat),
                    Confidence = 90
                });
            }
        }
        return entries;
    }

    private static SignatureEntry? ConvertNdbLine(string rawLine, int index)
    {
        var line = rawLine.Trim();
        if (line.Length == 0 || line.StartsWith('#')) return null;
        var parts = line.Split(':');
        if (parts.Length is < 4 or > 6) return null;
        for (var i = 4; i < parts.Length; i++)
            if (!string.IsNullOrWhiteSpace(parts[i])) return null;
        var threat = Clip(parts[0].Trim());
        if (threat.Length == 0) return null;
        var magic = parts[1].Trim() switch
        {
            "0" or "3" or "7" => string.Empty,
            "1" => "uint16(0) == 0x5A4D",
            "2" => "uint32(0) == 0xE011CFD0",
            "6" => "uint32(0) == 0x464C457F",
            "10" => "uint32(0) == 0x46445025",
            "12" => "uint32(0) == 0xBEBAFECA",
            _ => null
        };
        if (magic is null) return null;

        var offset = parts[2].Trim();
        string? offsetClause = null;
        if (offset != "*")
        {
            if (!int.TryParse(offset, out var offsetValue) || offsetValue < 0 || offsetValue > 16 * 1024 * 1024) return null;
            offsetClause = "$a at " + offsetValue;
        }

        var hex = WhitespaceRegex.Replace(parts[3], string.Empty);
        if (hex.Length is < 8 or > 4096) return null;
        var regex = new StringBuilder();
        var fixedBytes = 0;
        if (!TryConvertNdbHex(hex, regex, 0, ref fixedBytes) || fixedBytes < 2) return null;

        var clauses = new List<string>();
        if (magic.Length > 0) clauses.Add(magic);
        if (offsetClause is not null) clauses.Add(offsetClause);
        clauses.Add("all of them");
        var condition = string.Join(" and ", clauses);

        var ruleName = "ClamAV_ndb_" + index;
        var escapedFamily = threat.Replace("\\", "\\\\").Replace("\"", "\\\"");
        var rule = $"rule {ruleName} {{\n  meta:\n    family = \"{escapedFamily}\"\n  strings:\n    $a = /{regex}/ s\n  condition:\n    {condition}\n}}\n";
        try { YaraRule.Parse(rule); }
        catch (FormatException) { return null; }
        return new SignatureEntry
        {
            Name = Clip("ClamAV." + threat) + ".ndb" + index,
            Rule = rule,
            Severity = "High",
            Description = "ClamAV extended signature: " + threat,
            Family = threat,
            Vendor = "ClamAV",
            Cve = FirstCve(threat),
            Confidence = 80
        };
    }

    private static bool TryConvertNdbHex(string hex, StringBuilder output, int depth, ref int fixedBytes)
    {
        if (depth > 4) return false;
        var i = 0;
        while (i < hex.Length)
        {
            var c = hex[i];
            if (c == '(')
            {
                var close = FindMatchingParen(hex, i);
                if (close < 0) return false;
                var inner = hex[(i + 1)..close];
                var alternatives = inner.Split('|');
                if (alternatives.Length < 2) return false;
                output.Append("(?:");
                for (var a = 0; a < alternatives.Length; a++)
                {
                    if (a > 0) output.Append('|');
                    if (!TryConvertNdbHex(alternatives[a], output, depth + 1, ref fixedBytes)) return false;
                }
                output.Append(')');
                i = close + 1;
                continue;
            }
            if (c == '{')
            {
                var close = hex.IndexOf('}', i + 1);
                if (close < 0) return false;
                var spec = hex[(i + 1)..close];
                var dash = spec.IndexOf('-');
                if (dash >= 0)
                {
                    if (dash == 0) return false;
                    if (!int.TryParse(spec[..dash], out var min) || !int.TryParse(spec[(dash + 1)..], out var max)) return false;
                    if (min < 0 || max < min || max > 4096) return false;
                    output.Append(".{").Append(min).Append(',').Append(max).Append('}');
                }
                else
                {
                    if (!int.TryParse(spec, out var n) || n < 0 || n > 4096) return false;
                    output.Append('.').Append('{').Append(n).Append('}');
                }
                i = close + 1;
                continue;
            }
            if (c == '*') { output.Append(".*?"); i++; continue; }
            if (c == '?')
            {
                if (i + 1 >= hex.Length) return false;
                var second = hex[i + 1];
                if (second == '?') { output.Append('.'); i += 2; continue; }
                if (!Uri.IsHexDigit(second)) return false;
                output.Append("[\\x0").Append(char.ToUpperInvariant(second));
                for (var hi = 1; hi < 16; hi++)
                {
                    output.Append("\\x").Append(hi.ToString("X1")).Append(char.ToUpperInvariant(second));
                }
                output.Append(']');
                fixedBytes++;
                i += 2;
                continue;
            }
            if (!Uri.IsHexDigit(c) || i + 1 >= hex.Length) return false;
            var next = hex[i + 1];
            if (next == '?')
            {
                output.Append("[\\x").Append(char.ToUpperInvariant(c)).Append("0-\\x").Append(char.ToUpperInvariant(c)).Append("F]");
                fixedBytes++;
                i += 2;
                continue;
            }
            if (!Uri.IsHexDigit(next)) return false;
            output.Append("\\x").Append(char.ToUpperInvariant(c)).Append(char.ToUpperInvariant(next));
            fixedBytes++;
            i += 2;
        }
        return true;
    }

    private static int FindMatchingParen(string text, int openIndex)
    {
        var depth = 0;
        for (var i = openIndex; i < text.Length; i++)
        {
            if (text[i] == '(') depth++;
            else if (text[i] == ')' && --depth == 0) return i;
        }
        return -1;
    }

    public static List<SignatureEntry> YaraTarGz(byte[] archive, string sourceId, int maxRules, List<string> warnings)
    {
        if (archive is null) throw new ArgumentNullException(nameof(archive));
        if (archive.Length < 2 || archive[0] != 0x1f || archive[1] != 0x8b)
            throw new FormatException("YARA archive: not a gzip stream");
        if (maxRules <= 0) maxRules = 300;

        var candidates = new List<(SignatureEntry Entry, string Fingerprint)>();
        var seenRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var files = 0;
        // آرشیو را با سقف باز می‌کنیم، نه مستقیم از GZipStream: TarReader بدون سقف
        // حجم، آرشیوی چند مگابایتی را تا گیگابایت‌ها می‌خواند (bomb) و تعداد
        // عضوها هم کنترل نشده بود.
        using var tarStream = OpenTarGz(archive, sourceId);
        using var reader = new TarReader(tarStream);
        while (true)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            if (!(name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".yara", StringComparison.OrdinalIgnoreCase)))
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            if (++files > MaxYaraArchiveEntries)
            {
                warnings.Add($"{sourceId}: archive entry limit reached ({MaxYaraArchiveEntries}); rest ignored");
                break;
            }
            if (entry.Length > MaxYaraFileBytes)
            {
                warnings.Add($"{sourceId}: skipped oversized {Path.GetFileName(name)}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxYaraFileBytes);
            foreach (var ruleSource in ExtractRuleSources(text))
            {
                YaraRule parsed;
                try { parsed = YaraRule.Parse(ruleSource); }
                catch (FormatException) { continue; }
                var entryName = Clip(sourceId + "." + parsed.Name);
                if (!seenRules.Add(entryName)) continue;
                var family = parsed.Family ?? parsed.Name;
                var description = string.IsNullOrWhiteSpace(parsed.Description)
                    ? $"{sourceId} YARA rule: {parsed.Name}"
                    : Clip(parsed.Description);
                var cve = FirstCve(parsed.Name + " " + family + " " + ruleSource);
                var risk = (parsed.Name + " " + family + " " + description).ToLowerInvariant();
                var severity = risk.Contains("ransomware") || risk.Contains("wiper") || risk.Contains("bootkit")
                    ? "Critical"
                    : risk.Contains("hacktool") || risk.Contains("exploit") || risk.Contains("cve")
                        ? "High"
                        : "Medium";
                candidates.Add((new SignatureEntry
                {
                    Name = entryName,
                    Rule = ruleSource,
                    Severity = severity,
                    Description = description,
                    Family = Clip(family),
                    Vendor = sourceId,
                    Cve = cve,
                    Confidence = 85
                }, name + "|" + parsed.Name));
                if (candidates.Count >= maxRules * 10) break;
            }
            if (candidates.Count >= maxRules * 10) break;
        }

        if (candidates.Count == 0)
            throw new FormatException($"{sourceId}: no supported YARA rules in archive ({files} files)");
        if (candidates.Count <= maxRules) return candidates.Select(c => c.Entry).ToList();
        var selected = new List<SignatureEntry>(maxRules);
        for (var i = 0; i < maxRules; i++)
        {
            var index = (int)((long)i * candidates.Count / maxRules);
            selected.Add(candidates[index].Entry);
        }
        return selected;
    }

    public static List<KnownExploitedVulnerability> GitHubAdvisories(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
            throw new FormatException("GitHub advisories: expected an array");
        var result = new List<KnownExploitedVulnerability>();
        foreach (var item in doc.RootElement.EnumerateArray())
        {
            if (result.Count >= 500) break;
            if (item.ValueKind != JsonValueKind.Object) continue;
            var ghsa = Str(item, "ghsa_id");
            var cve = Str(item, "cve_id");
            var id = !string.IsNullOrWhiteSpace(cve) ? cve! : ghsa;
            if (string.IsNullOrWhiteSpace(id)) continue;
            if (!id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase) && !id.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase)) continue;
            var summary = Clip(Or(Str(item, "summary"), id!));
            var severity = Or(Str(item, "severity"), "unknown");
            var cwe = string.Empty;
            if (item.TryGetProperty("cwes", out var cwes) && cwes.ValueKind == JsonValueKind.Array)
            {
                foreach (var cweItem in cwes.EnumerateArray())
                {
                    if (cweItem.ValueKind == JsonValueKind.Object)
                    {
                        cwe = Str(cweItem, "cwe_id") ?? string.Empty;
                        if (cwe.Length > 0) break;
                    }
                }
            }
            var vector = string.Empty;
            double score = 0;
            if (item.TryGetProperty("cvss", out var cvss) && cvss.ValueKind == JsonValueKind.Object)
            {
                vector = Str(cvss, "vector_string") ?? string.Empty;
                if (cvss.TryGetProperty("score", out var scoreElement) && scoreElement.ValueKind == JsonValueKind.Number)
                    scoreElement.TryGetDouble(out score);
            }
            var vendor = "GitHub";
            var product = "unknown";
            if (item.TryGetProperty("vulnerabilities", out var vulns) && vulns.ValueKind == JsonValueKind.Array)
            {
                foreach (var vuln in vulns.EnumerateArray())
                {
                    if (vuln.ValueKind != JsonValueKind.Object) continue;
                    if (vuln.TryGetProperty("package", out var package) && package.ValueKind == JsonValueKind.Object)
                    {
                        vendor = Or(Str(package, "ecosystem"), vendor);
                        product = Or(Str(package, "name"), product);
                    }
                    break;
                }
            }
            DateTime.TryParse(Str(item, "published_at"), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var added);
            result.Add(new KnownExploitedVulnerability(
                id.ToUpperInvariant(),
                Clip(vendor),
                Clip(product),
                summary,
                added,
                false,
                "GitHub Advisory",
                Clip(severity),
                Clip(cwe),
                AttackVectorFromCvss(vector),
                score));
        }
        return result;
    }

    private static string AttackVectorFromCvss(string vector)
    {
        if (string.IsNullOrWhiteSpace(vector)) return string.Empty;
        foreach (var part in vector.Split('/'))
        {
            if (!part.StartsWith("AV:", StringComparison.OrdinalIgnoreCase)) continue;
            return part[3..].ToUpperInvariant() switch
            {
                "N" => "Network",
                "A" => "Adjacent",
                "L" => "Local",
                "P" => "Physical",
                _ => string.Empty
            };
        }
        return string.Empty;
    }

    private static List<string> ExtractRuleSources(string text)
    {
        var results = new List<string>();
        var i = 0;
        while (i < text.Length && results.Count < 512)
        {
            var c = text[i];
            if (c == '/' && i + 1 < text.Length && text[i + 1] == '/')
            {
                i = SkipLineComment(text, i + 2);
                continue;
            }
            if (c == '/' && i + 1 < text.Length && text[i + 1] == '*')
            {
                i = SkipBlockComment(text, i + 2);
                continue;
            }
            if (c == '"')
            {
                i = SkipString(text, i + 1);
                continue;
            }
            if (char.IsLetter(c) || c == '_')
            {
                var tokenStart = i;
                while (i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '_')) i++;
                if (!string.Equals(text[tokenStart..i], "rule", StringComparison.Ordinal))
                    continue;
                var header = i;
                while (header < text.Length)
                {
                    var hc = text[header];
                    if (hc == '{') break;
                    if (hc == '/' && header + 1 < text.Length && text[header + 1] == '/') { header = SkipLineComment(text, header + 2); continue; }
                    if (hc == '/' && header + 1 < text.Length && text[header + 1] == '*') { header = SkipBlockComment(text, header + 2); continue; }
                    if (hc == ':' || char.IsWhiteSpace(hc)) { header++; continue; }
                    if (char.IsLetterOrDigit(hc) || hc == '_')
                    {
                        var wordStart = header;
                        while (header < text.Length && (char.IsLetterOrDigit(text[header]) || text[header] == '_')) header++;
                        if (string.Equals(text[wordStart..header], "rule", StringComparison.Ordinal)) break;
                        continue;
                    }
                    break;
                }
                if (header >= text.Length || text[header] != '{')
                {
                    i = header > i ? header : i + 1;
                    continue;
                }
                var close = FindRuleEnd(text, header);
                if (close < 0) break;
                var rule = text[tokenStart..(close + 1)];
                if (rule.Length > YaraRule.MaxRuleLength) continue;
                results.Add(rule);
                i = close + 1;
                continue;
            }
            i++;
        }
        return results;
    }

    private static int SkipLineComment(string text, int i)
    {
        while (i < text.Length && text[i] != '\n') i++;
        return i;
    }

    private static int SkipBlockComment(string text, int i)
    {
        while (i + 1 < text.Length && !(text[i] == '*' && text[i + 1] == '/')) i++;
        return Math.Min(text.Length, i + 2);
    }

    private static int SkipString(string text, int i)
    {
        while (i < text.Length)
        {
            if (text[i] == '\\') { i += 2; continue; }
            if (text[i] == '"') return i + 1;
            i++;
        }
        return i;
    }

    private static int FindRuleEnd(string text, int open)
    {
        var depth = 0;
        var i = open;
        while (i < text.Length)
        {
            var c = text[i];
            if (c == '/' && i + 1 < text.Length && text[i + 1] == '/') { i = SkipLineComment(text, i + 2); continue; }
            if (c == '/' && i + 1 < text.Length && text[i + 1] == '*') { i = SkipBlockComment(text, i + 2); continue; }
            if (c == '"') { i = SkipString(text, i + 1); continue; }
            if (c == '{') depth++;
            else if (c == '}')
            {
                depth--;
                if (depth == 0) return i;
            }
            i++;
        }
        return -1;
    }

    public const int MaxIocFileBytes = 8 * 1024 * 1024;

    /// <summary>ESET malware-ioc: campaign folders with samples.sha256/samples.md5 and root YARA rules.</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) EsetIocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "ESET IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ruleBudget = Math.Max(50, maxEntries / 10);
        using var tarStream = OpenTarGz(archive, "ESET IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            var fileName = Path.GetFileName(name).ToLowerInvariant();
            var isHashFile = fileName is "samples.sha256" or "samples.md5" or "samples.sha";
            var isYara = fileName.EndsWith(".yar", StringComparison.OrdinalIgnoreCase)
                         || fileName.EndsWith(".yara", StringComparison.OrdinalIgnoreCase);
            if (!isHashFile && !isYara)
                continue;
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"ESET: skipped oversized {Path.GetFileName(name)}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxIocFileBytes);
            if (isHashFile)
            {
                var family = FamilyFromPath(name);
                foreach (var rawLine in text.Split('\n'))
                {
                    if (entries.Count >= maxEntries) break;
                    var line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith('#')) continue;
                    TryAddHash(entries, seenHashes, line, family, "ESET",
                        $"ESET malware-ioc {family} sample", "High", 90);
                }
            }
            else if (seenRules.Count < ruleBudget)
            {
                AddYaraRules(text, "eset", "ESET", ruleBudget, entries, seenRules, warnings);
            }
        }
        if (entries.Count == 0) warnings.Add("ESET: no supported indicators in archive");
        return (entries, network);
    }

    /// <summary>SophosLabs IoCs: UTF-8 CSV files with columns Indicator_type,Data,Note.</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) SophosIocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "Sophos IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        const string source = "SophosLabs IoCs";
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var tarStream = OpenTarGz(archive, "Sophos IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count + network.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            if (!name.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
                continue;
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"Sophos: skipped oversized {Path.GetFileName(name)}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var csv = ReadTextBounded(entry.DataStream, MaxIocFileBytes).TrimStart('\uFEFF');
            List<string[]> rows;
            try { rows = ThreatFeedImporter.ParseCsv(csv); }
            catch (FormatException) { warnings.Add($"Sophos: skipped malformed {Path.GetFileName(name)}"); continue; }
            if (rows.Count < 2) continue;
            var header = BuildHeader(rows[0]);
            if (!header.TryGetValue("indicator_type", out var typeIdx) ||
                !header.TryGetValue("data", out var dataIdx))
            {
                warnings.Add($"Sophos: unrecognized CSV header in {Path.GetFileName(name)}");
                continue;
            }
            var noteIdx = header.TryGetValue("note", out var n) ? n : -1;
            var family = FamilyFromFileName(name);
            foreach (var row in rows.Skip(1))
            {
                if (entries.Count + network.Count >= maxEntries) break;
                if (typeIdx >= row.Length || dataIdx >= row.Length) continue;
                var type = row[typeIdx].Trim().ToLowerInvariant();
                var data = row[dataIdx].Trim().Trim(',');
                if (data.Length == 0) continue;
                var note = noteIdx >= 0 && noteIdx < row.Length ? row[noteIdx].Trim() : "";
                switch (type)
                {
                    case "md5":
                    case "sha1":
                    case "sha256":
                        TryAddHash(entries, seenHashes, data, family, "Sophos",
                            $"SophosLabs {family} {Clip(note)}", "High", 90);
                        break;
                    case "domain":
                    case "ip":
                    case "url":
                        var indicator = IndicatorOf(data, type, family, source);
                        if (indicator is not null) network.Add(indicator);
                        break;
                }
            }
        }
        if (entries.Count + network.Count == 0) warnings.Add("Sophos: no supported indicators in archive");
        return (entries, network);
    }

    /// <summary>Bitdefender malware-ioc: CSV files with indicator_type,nature,hash_type,data,... rows.</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) BitdefenderIocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "Bitdefender IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        const string source = "Bitdefender malware-ioc";
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var tarStream = OpenTarGz(archive, "Bitdefender IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count + network.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            var fileName = Path.GetFileName(name).ToLowerInvariant();
            var isHashFile = fileName is "samples.sha256" or "samples.md5" or "samples.sha";
            if (!isHashFile && !fileName.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
                continue;
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"Bitdefender: skipped oversized {Path.GetFileName(name)}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            if (isHashFile)
            {
                var hashText = ReadTextBounded(entry.DataStream, MaxIocFileBytes);
                var hashFamily = FamilyFromPath(name);
                foreach (var rawLine in hashText.Split('\n'))
                {
                    if (entries.Count + network.Count >= maxEntries) break;
                    var line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith('#')) continue;
                    TryAddHash(entries, seenHashes, line, hashFamily, "Bitdefender",
                        $"Bitdefender malware-ioc {hashFamily} sample", "High", 90);
                }
                continue;
            }
            var csv = ReadTextBounded(entry.DataStream, MaxIocFileBytes).TrimStart('\uFEFF');
            List<string[]> rows;
            try { rows = ThreatFeedImporter.ParseCsv(csv); }
            catch (FormatException) { warnings.Add($"Bitdefender: skipped malformed {Path.GetFileName(name)}"); continue; }
            if (rows.Count < 2) continue;
            var header = BuildHeader(rows[0]);
            if (!header.TryGetValue("indicator_type", out var typeIdx) ||
                !header.TryGetValue("data", out var dataIdx))
            {
                warnings.Add($"Bitdefender: unrecognized CSV header in {Path.GetFileName(name)}");
                continue;
            }
            var natureIdx = header.TryGetValue("nature", out var n) ? n : -1;
            var hashIdx = header.TryGetValue("hash_type", out var h) ? h : -1;
            var descIdx = header.TryGetValue("description", out var d) ? d : -1;
            var family = FamilyFromFileName(name);
            foreach (var row in rows.Skip(1))
            {
                if (entries.Count + network.Count >= maxEntries) break;
                if (typeIdx >= row.Length || dataIdx >= row.Length) continue;
                if (natureIdx >= 0 && natureIdx < row.Length)
                {
                    var nature = row[natureIdx].Trim();
                    if (nature.Length > 0 && !nature.Equals("malicious", StringComparison.OrdinalIgnoreCase))
                        continue;
                }
                var type = row[typeIdx].Trim().ToLowerInvariant();
                var data = Defang(row[dataIdx]);
                if (data.Length == 0) continue;
                var desc = descIdx >= 0 && descIdx < row.Length ? row[descIdx].Trim() : "";
                if (type == "file")
                {
                    var hashType = hashIdx >= 0 && hashIdx < row.Length ? row[hashIdx].Trim().ToLowerInvariant() : "";
                    if (hashType is "md5" or "sha1" or "sha256" or "")
                        TryAddHash(entries, seenHashes, data, family, "Bitdefender",
                            $"Bitdefender {family} {Clip(desc)}", "High", 90);
                }
                else if (type is "domain" or "ip" or "url")
                {
                    var indicator = IndicatorOf(data, type, family, source);
                    if (indicator is not null) network.Add(indicator);
                }
            }
        }
        if (entries.Count + network.Count == 0) warnings.Add("Bitdefender: no supported indicators in archive");
        return (entries, network);
    }

    /// <summary>Gen Digital (Avast/AVG) ioc: samples.sha256/md5 and network.txt per campaign folder.</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) GenDigitalIocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "Gen Digital IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        const string source = "Avast/AVG (Gen Digital) IoCs";
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var tarStream = OpenTarGz(archive, "Gen Digital IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count + network.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            var fileName = Path.GetFileName(name).ToLowerInvariant();
            var isHashFile = fileName is "samples.sha256" or "samples.md5" or "samples.sha";
            var isNetwork = fileName == "network.txt";
            if (!isHashFile && !isNetwork)
                continue;
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"Gen Digital: skipped oversized {Path.GetFileName(name)}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxIocFileBytes);
            var family = FamilyFromPath(name);
            if (isHashFile)
            {
                foreach (var rawLine in text.Split('\n'))
                {
                    if (entries.Count + network.Count >= maxEntries) break;
                    var line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith('#')) continue;
                    TryAddHash(entries, seenHashes, line, family, "Avast/AVG",
                        $"Gen Digital {family} sample", "High", 90);
                }
            }
            else
            {
                foreach (var rawLine in text.Split('\n'))
                {
                    if (entries.Count + network.Count >= maxEntries) break;
                    var line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith('#')) continue;
                    var token = line.Split(new[] { ' ', '\t', ',' }, StringSplitOptions.RemoveEmptyEntries)[0];
                    var indicator = IndicatorOf(token, null, family, source);
                    if (indicator is not null) network.Add(indicator);
                }
            }
        }
        if (entries.Count + network.Count == 0) warnings.Add("Gen Digital: no supported indicators in archive");
        return (entries, network);
    }

    /// <summary>WithSecure (F-Secure) iocs: campaign CSV indicator tables and YARA rules.</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) WithSecureIocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "WithSecure IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        const string vendor = "WithSecure (F-Secure)";
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenNetwork = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var files = 0;
        using var tarStream = OpenTarGz(archive, "WithSecure IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count + network.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            var fileName = Path.GetFileName(name);
            var lower = fileName.ToLowerInvariant();
            var isYara = lower.EndsWith(".yar") || lower.EndsWith(".yara");
            var isCsv = lower.EndsWith(".csv");
            if (!isYara && !isCsv)
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"WithSecure: skipped oversized {fileName}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxIocFileBytes).TrimStart('\uFEFF');
            files++;
            var family = FamilyFromPath(name);
            if (isYara)
            {
                AddYaraRules(text, "withsecure", vendor, Math.Min(maxEntries, 2_000), entries, seenRules, warnings);
                continue;
            }
            List<string[]> rows;
            try { rows = ThreatFeedImporter.ParseCsv(text); }
            catch (FormatException) { warnings.Add($"WithSecure: skipped malformed {fileName}"); continue; }
            if (rows.Count == 0) continue;
            var header = rows[0];
            int typeIdx = -1, dataIdx = -1;
            for (var i = 0; i < header.Length; i++)
            {
                var h = header[i].Trim().ToLowerInvariant();
                if (typeIdx < 0 && h.Contains("type")) typeIdx = i;
                if (dataIdx < 0 && (h is "data" or "value" or "ioc" or "address"
                                    || h.Contains("indicator") && !h.Contains("type"))) dataIdx = i;
            }
            var start = 0;
            if (typeIdx < 0 || dataIdx < 0)
            {
                typeIdx = 0;
                dataIdx = Math.Min(1, header.Length - 1);
                var looksLikeHeader = header.Length >= 2
                    && header[0].Any(char.IsLetter) && !header[0].Any(char.IsDigit)
                    && !header[1].Contains('.') && !header[1].Contains(':');
                if (looksLikeHeader) start = 1;
            }
            else
            {
                start = 1;
            }
            for (var r = start; r < rows.Count && entries.Count + network.Count < maxEntries; r++)
            {
                var row = rows[r];
                if (row.Length <= Math.Max(typeIdx, dataIdx)) continue;
                var type = row[typeIdx].Trim().ToLowerInvariant();
                var data = row[dataIdx].Trim();
                if (data.Length == 0) continue;
                if (type is "md5" or "sha1" or "sha256" or "sha-1" or "sha-256" or "hash" or "filehash" or "file hash")
                {
                    TryAddHash(entries, seenHashes, data, family, vendor,
                        $"WithSecure {family} IOC hash", "High", 88);
                    continue;
                }
                var kind = type switch
                {
                    "domain" or "hostname" or "fqdn" or "domain name" => "domain",
                    "ip" or "ipv4" or "ipv6" or "ip address" => "ip",
                    "url" or "uri" => "url",
                    "cidr" or "subnet" or "network" => "cidr",
                    _ => null
                };
                if (kind is null) continue;
                var indicator = IndicatorOf(data, kind, family, vendor);
                if (indicator is not null && seenNetwork.Add(indicator.Value + "|" + indicator.Kind))
                    network.Add(indicator);
            }
        }
        if (files == 0 || entries.Count + network.Count == 0)
            throw new FormatException("WithSecure: no supported indicators in archive");
        return (entries, network);
    }

    /// <summary>Palo Alto Unit 42 timely-threat-intel text reports: defanged domains, IPs, URLs and hashes.</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) Unit42IocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "Unit 42 IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        const string source = "Palo Alto Unit 42";
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenNetwork = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var files = 0;
        using var tarStream = OpenTarGz(archive, "Unit 42 IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count + network.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            var fileName = Path.GetFileName(name);
            var lower = fileName.ToLowerInvariant();
            if (lower.StartsWith("readme") || lower.StartsWith("license"))
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var ext = Path.GetExtension(lower);
            if (ext is not (".txt" or ".md" or ".csv" or ".ioc"))
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"Unit 42: skipped oversized {fileName}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxIocFileBytes);
            files++;
            var family = FamilyFromFileName(name);
            foreach (Match match in HashRegex.Matches(text))
            {
                if (entries.Count + network.Count >= maxEntries) break;
                TryAddHash(entries, seenHashes, match.Value, family, source,
                    $"Unit 42 {family} IOC hash", "High", 88);
            }
            foreach (var rawToken in TokenSplitRegex.Split(text))
            {
                if (entries.Count + network.Count >= maxEntries) break;
                var token = rawToken.Trim().TrimStart('(', '[', '{', '"', '\'', '`', '*')
                    .TrimEnd(',', ';', ')', ']', '}', '>', '"', '\'', '`', '*', '.');
                if (token.Length < 4) continue;
                var hasDefang = token.Contains("[.]", StringComparison.Ordinal)
                                || token.Contains("(.)", StringComparison.Ordinal)
                                || token.Contains("{.}", StringComparison.Ordinal)
                                || token.Contains("[dot]", StringComparison.OrdinalIgnoreCase)
                                || token.Contains("[:]", StringComparison.Ordinal)
                                || token.Contains("[://]", StringComparison.Ordinal)
                                || token.StartsWith("hxxp", StringComparison.OrdinalIgnoreCase);
                if (!hasDefang) continue;
                var indicator = IndicatorOf(token, null, family, source);
                if (indicator is not null && seenNetwork.Add(indicator.Value + "|" + indicator.Kind))
                    network.Add(indicator);
            }
        }
        if (files == 0 || entries.Count + network.Count == 0)
            throw new FormatException("Unit 42: no supported indicators in archive");
        return (entries, network);
    }

    /// <summary>Mandiant red_team_tool_countermeasures: hash table (CSV) and YARA rules archive.</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) MandiantIocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "Mandiant IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        const string vendor = "Mandiant";
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var files = 0;
        using var tarStream = OpenTarGz(archive, "Mandiant IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            var fileName = Path.GetFileName(name);
            var lower = fileName.ToLowerInvariant();
            var isYara = lower.EndsWith(".yar") || lower.EndsWith(".yara");
            var isCsv = lower.EndsWith(".csv");
            if (!isYara && !isCsv)
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"Mandiant: skipped oversized {fileName}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxIocFileBytes).TrimStart('\uFEFF');
            files++;
            if (isYara)
            {
                AddYaraRules(text, "mandiant", vendor, Math.Min(maxEntries, 2_000), entries, seenRules, warnings);
                continue;
            }
            List<string[]> rows;
            try { rows = ThreatFeedImporter.ParseCsv(text); }
            catch (FormatException) { warnings.Add($"Mandiant: skipped malformed {fileName}"); continue; }
            if (rows.Count < 2) continue;
            var header = BuildHeader(rows[0]);
            var family = lower == "all-hashes.csv" ? "Red Team Tool" : FamilyFromFileName(name);
            for (var r = 1; r < rows.Count && entries.Count < maxEntries; r++)
            {
                var row = rows[r];
                foreach (var column in new[] { "md5", "sha256" })
                {
                    if (entries.Count >= maxEntries) break;
                    if (!header.TryGetValue(column, out var idx) || idx >= row.Length) continue;
                    TryAddHash(entries, seenHashes, row[idx], family, vendor,
                        $"Mandiant {family} tool hash", "High", 92);
                }
            }
        }
        if (files == 0 || entries.Count == 0)
            throw new FormatException("Mandiant: no supported indicators in archive");
        return (entries, network);
    }

    /// <summary>AlienVault OTX subscribed pulses JSON (requires MANTICORE_OTX_API_KEY).</summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) OtxPulsesJson(
        string json, int maxEntries, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(json)) throw new FormatException("OTX: empty response");
        if (maxEntries <= 0) maxEntries = 15_000;
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 }); }
        catch (JsonException ex) { throw new FormatException($"OTX: invalid JSON: {ex.Message}"); }
        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("results", out var results)
                || results.ValueKind != JsonValueKind.Array)
                throw new FormatException("OTX: expected results array");
            const string source = "AlienVault OTX";
            var entries = new List<SignatureEntry>();
            var network = new List<NetworkIndicator>();
            var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenNetwork = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var pulses = 0;
            foreach (var pulse in results.EnumerateArray())
            {
                if (entries.Count + network.Count >= maxEntries) break;
                if (pulse.ValueKind != JsonValueKind.Object) continue;
                pulses++;
                var pulseName = GetJsonString(pulse, "name") ?? GetJsonString(pulse, "title") ?? "OTX Pulse";
                var family = NormalizeFamily(pulseName);
                if (!pulse.TryGetProperty("indicators", out var indicators)
                    || indicators.ValueKind != JsonValueKind.Array) continue;
                foreach (var ind in indicators.EnumerateArray())
                {
                    if (entries.Count + network.Count >= maxEntries) break;
                    if (ind.ValueKind != JsonValueKind.Object) continue;
                    var type = (GetJsonString(ind, "type") ?? "").Trim().ToLowerInvariant();
                    var value = (GetJsonString(ind, "indicator") ?? "").Trim();
                    if (value.Length == 0) continue;
                    if (type is "filehash-md5" or "filehash-sha1" or "filehash-sha256" or "filehash"
                        or "md5" or "sha1" or "sha256")
                    {
                        TryAddHash(entries, seenHashes, value, family, source,
                            $"AlienVault OTX pulse: {family}", "High", 85);
                        continue;
                    }
                    var kind = type switch
                    {
                        "ipv4" or "ipv6" or "ip" => "ip",
                        "cidr" => "cidr",
                        "domain" or "hostname" => "domain",
                        "url" or "uri" => "url",
                        _ => null
                    };
                    if (kind is null) continue;
                    var indicator = IndicatorOf(value, kind, family, source);
                    if (indicator is not null && seenNetwork.Add(indicator.Value + "|" + indicator.Kind))
                        network.Add(indicator);
                }
            }
            if (pulses == 0 || entries.Count + network.Count == 0)
                throw new FormatException("OTX: no usable pulses in response");
            return (entries, network);
        }
    }

    public static List<KnownExploitedVulnerability> MitreAttackStix(string json, int maxEntries, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(json)) throw new FormatException("MITRE ATT&CK: empty response");
        if (maxEntries <= 0) maxEntries = 5_000;
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object
            || !doc.RootElement.TryGetProperty("objects", out var objects)
            || objects.ValueKind != JsonValueKind.Array)
            throw new FormatException("MITRE ATT&CK: expected STIX objects array");
        var byCve = new Dictionary<string, KnownExploitedVulnerability>(StringComparer.OrdinalIgnoreCase);
        var scanned = 0;
        foreach (var obj in objects.EnumerateArray())
        {
            if (byCve.Count >= maxEntries || scanned++ > 50_000) break;
            if (obj.ValueKind != JsonValueKind.Object) continue;
            var type = Str(obj, "type") ?? "";
            if (type is not ("attack-pattern" or "malware" or "tool" or "intrusion-set" or "campaign")) continue;
            var name = Clip(Or(Str(obj, "name"), "MITRE ATT&CK"));
            var description = Str(obj, "description") ?? "";
            var text = new StringBuilder(name);
            text.Append(' ').Append(description.Length > 8_000 ? description[..8_000] : description);
            if (obj.TryGetProperty("external_references", out var refs) && refs.ValueKind == JsonValueKind.Array)
            {
                foreach (var reference in refs.EnumerateArray())
                {
                    if (reference.ValueKind != JsonValueKind.Object) continue;
                    var ext = Str(reference, "external_id");
                    var url = Str(reference, "url");
                    if (ext is not null) text.Append(' ').Append(ext);
                    if (url is not null) text.Append(' ').Append(url);
                }
            }
            DateTime.TryParse(Str(obj, "created") ?? Str(obj, "modified"), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var created);
            var ransom = description.Contains("ransom", StringComparison.OrdinalIgnoreCase);
            foreach (Match match in CvePattern.Matches(text.ToString()))
            {
                if (byCve.Count >= maxEntries) break;
                var cve = match.Value.ToUpperInvariant();
                if (byCve.ContainsKey(cve)) continue;
                byCve[cve] = new KnownExploitedVulnerability(cve, "MITRE ATT&CK", Clip(type), name, created,
                    ransom, "MITRE ATT&CK", "High", "", "", 0);
            }
        }
        if (byCve.Count == 0) warnings.Add("MITRE ATT&CK: no CVE references in feed");
        return byCve.Values.ToList();
    }

    public static List<KnownExploitedVulnerability> ExploitDbCsv(string csv, int maxEntries, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(csv)) throw new FormatException("Exploit-DB: empty response");
        if (maxEntries <= 0) maxEntries = 60_000;
        List<string[]> rows;
        try { rows = ThreatFeedImporter.ParseCsv(csv); }
        catch (FormatException ex) { throw new FormatException($"Exploit-DB: invalid CSV: {ex.Message}"); }
        if (rows.Count < 2) throw new FormatException("Exploit-DB: no rows");
        var header = rows[0];
        int descIdx = -1, codesIdx = -1, dateIdx = -1, platformIdx = -1, typeIdx = -1, tagsIdx = -1;
        for (var i = 0; i < header.Length; i++)
        {
            switch (header[i].Trim().ToLowerInvariant())
            {
                case "description": descIdx = i; break;
                case "codes": codesIdx = i; break;
                case "date_published":
                case "date_added": if (dateIdx < 0) dateIdx = i; break;
                case "platform": platformIdx = i; break;
                case "type": typeIdx = i; break;
                case "tags": tagsIdx = i; break;
            }
        }
        if (descIdx < 0 || codesIdx < 0) throw new FormatException("Exploit-DB: missing required columns");
        static string Cell(string[] row, int index) =>
            index >= 0 && index < row.Length ? row[index].Trim() : "";
        var byCve = new Dictionary<string, KnownExploitedVulnerability>(StringComparer.OrdinalIgnoreCase);
        for (var r = 1; r < rows.Count && byCve.Count < maxEntries; r++)
        {
            var row = rows[r];
            var codes = Cell(row, codesIdx);
            var description = Cell(row, descIdx);
            var matches = CvePattern.Matches(codes + " " + description);
            if (matches.Count == 0) continue;
            var platform = Cell(row, platformIdx);
            var type = Cell(row, typeIdx);
            var tags = Cell(row, tagsIdx);
            var title = Clip(Or(description, "Exploit-DB entry"));
            DateTime.TryParse(Cell(row, dateIdx), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var added);
            var ransom = (tags + " " + description).Contains("ransomware", StringComparison.OrdinalIgnoreCase);
            foreach (Match match in matches)
            {
                if (byCve.Count >= maxEntries) break;
                var cve = match.Value.ToUpperInvariant();
                if (byCve.ContainsKey(cve)) continue;
                byCve[cve] = new KnownExploitedVulnerability(cve, Clip(Or(platform, "Exploit-DB")),
                    Clip(Or(type, "exploit")), title, added, ransom, "Exploit-DB", "High", "", "", 0);
            }
        }
        if (byCve.Count == 0) warnings.Add("Exploit-DB: no CVE-tagged exploits found");
        return byCve.Values.ToList();
    }

    public static List<KnownExploitedVulnerability> NucleiCvesJson(string jsonl, int maxEntries, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(jsonl)) throw new FormatException("Nuclei CVEs: empty response");
        if (maxEntries <= 0) maxEntries = 10_000;
        var byCve = new Dictionary<string, KnownExploitedVulnerability>(StringComparer.OrdinalIgnoreCase);
        var invalid = 0;
        using var reader = new StringReader(jsonl);
        string? line;
        while ((line = reader.ReadLine()) is not null && byCve.Count < maxEntries)
        {
            line = line.Trim();
            if (line.Length == 0) continue;
            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) { invalid++; continue; }
                var id = Str(root, "ID") ?? Str(root, "id");
                if (string.IsNullOrWhiteSpace(id) || !CvePattern.IsMatch(id)) { invalid++; continue; }
                var name = id;
                var severity = "";
                var cwe = "";
                double score = 0;
                if (root.TryGetProperty("Info", out var info) && info.ValueKind == JsonValueKind.Object)
                {
                    name = Or(Str(info, "Name"), id);
                    severity = Str(info, "Severity") ?? "";
                    if (info.TryGetProperty("Classification", out var cls) && cls.ValueKind == JsonValueKind.Object)
                    {
                        if (cls.TryGetProperty("CWEID", out var cweEl))
                        {
                            if (cweEl.ValueKind == JsonValueKind.String) cwe = cweEl.GetString() ?? "";
                            else if (cweEl.ValueKind == JsonValueKind.Array)
                                foreach (var c in cweEl.EnumerateArray())
                                    if (c.ValueKind == JsonValueKind.String) { cwe = c.GetString() ?? ""; break; }
                        }
                        if (cls.TryGetProperty("CVSSScore", out var scoreEl))
                        {
                            if (scoreEl.ValueKind == JsonValueKind.Number) scoreEl.TryGetDouble(out score);
                            else if (scoreEl.ValueKind == JsonValueKind.String
                                     && double.TryParse(scoreEl.GetString(), System.Globalization.NumberStyles.Float,
                                         System.Globalization.CultureInfo.InvariantCulture, out var parsed)) score = parsed;
                        }
                    }
                }
                var cve = id.ToUpperInvariant();
                if (byCve.ContainsKey(cve)) continue;
                byCve[cve] = new KnownExploitedVulnerability(cve, "ProjectDiscovery", Clip(name), Clip(Or(name, cve)),
                    new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc), false, "Nuclei Templates",
                    Clip(severity), Clip(cwe), "", score);
            }
            catch (JsonException) { invalid++; }
        }
        if (invalid > 0) warnings.Add($"Nuclei: skipped {invalid} malformed entries");
        return byCve.Values.ToList();
    }

    public static List<KnownExploitedVulnerability> ChaitinXrayPocTarGz(byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "Chaitin xray POC");
        if (maxEntries <= 0) maxEntries = 500;
        var byCve = new Dictionary<string, KnownExploitedVulnerability>(StringComparer.OrdinalIgnoreCase);
        var files = 0;
        using var tarStream = OpenTarGz(archive, "Chaitin xray POC");
        using var reader = new TarReader(tarStream);
        while (byCve.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var name = entry.Name;
            var fileName = Path.GetFileName(name);
            var lower = fileName.ToLowerInvariant();
            if (!(name.Contains("/pocs/", StringComparison.OrdinalIgnoreCase)
                  || name.StartsWith("pocs/", StringComparison.OrdinalIgnoreCase))
                || !(lower.EndsWith(".yml") || lower.EndsWith(".yaml")))
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            if (entry.Length > 512 * 1024)
            {
                warnings.Add($"Chaitin xray: skipped oversized {fileName}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, 512 * 1024);
            files++;
            var match = ChaitinNameRegex.Match(text);
            var title = match.Success ? match.Groups[1].Value.Trim().Trim('"', '\'') : Path.GetFileNameWithoutExtension(fileName);
            var matches = CvePattern.Matches(fileName + " " + title);
            if (matches.Count == 0) matches = CvePattern.Matches(title + " " + text);
            foreach (Match cveMatch in matches)
            {
                if (byCve.Count >= maxEntries) break;
                var cve = cveMatch.Value.ToUpperInvariant();
                if (byCve.ContainsKey(cve)) continue;
                byCve[cve] = new KnownExploitedVulnerability(cve, "Chaitin xray", Clip(Or(title, "xray POC")),
                    Clip(Or(title, cve)), new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc), false,
                    "Chaitin xray POC", "High", "", "", 0);
            }
        }
        if (files == 0) throw new FormatException("Chaitin xray: no POC templates in archive");
        return byCve.Values.ToList();
    }

    /// <summary>
    /// مخزن رسمی Cisco Talos: پوشه‌های سال/ماه و درون هر کدام یک <c>.txt</c> از
    /// IP/دامنه/هش و یک <c>.json</c> از STIX. هر دو را می‌خوانیم تا هم IP و
    /// دامنه و هم هش به دست آید.
    /// </summary>
    public static (List<SignatureEntry> Entries, List<NetworkIndicator> Network) TalosIocTarGz(
        byte[] archive, int maxEntries, List<string> warnings)
    {
        RequireGzip(archive, "Cisco Talos IoC");
        if (maxEntries <= 0) maxEntries = 15_000;
        const string vendor = "Cisco Talos";
        var entries = new List<SignatureEntry>();
        var network = new List<NetworkIndicator>();
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenNetwork = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var tarStream = OpenTarGz(archive, "Cisco Talos IoC");
        using var reader = new TarReader(tarStream);
        while (entries.Count + network.Count < maxEntries)
        {
            TarEntry? entry;
            try { entry = reader.GetNextEntry(copyData: false); }
            catch (EndOfStreamException) { break; }
            if (entry is null) break;
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                continue;
            var fileName = Path.GetFileName(entry.Name);
            var lower = fileName.ToLowerInvariant();
            if (lower.StartsWith("readme") || lower.StartsWith("license"))
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var ext = Path.GetExtension(lower);
            if (ext is not (".txt" or ".json"))
            {
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            if (entry.Length > MaxIocFileBytes)
            {
                warnings.Add($"Cisco Talos: skipped oversized {fileName}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxIocFileBytes);
            var family = FamilyFromFileName(entry.Name);
            if (ext == ".json")
            {
                // STIX: فقط رشته‌های IPv4/دامنه/هش را با regex برمی‌داریم؛
                // ساختار کامل STIX برای این فید لازم نیست.
                foreach (Match match in HashRegex.Matches(text))
                {
                    if (entries.Count + network.Count >= maxEntries) break;
                    TryAddHash(entries, seenHashes, match.Value, family, vendor,
                        $"Cisco Talos {family} IOC hash", "High", 88);
                }
                continue;
            }
            foreach (var raw in text.Split('\n'))
            {
                if (entries.Count + network.Count >= maxEntries) break;
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
                var comment = line.IndexOfAny(new[] { '#', ';' });
                if (comment >= 0) line = line[..comment].Trim();
                if (line.Length == 0) continue;
                if (HashRegex.IsMatch(line) && line.Length <= 80)
                {
                    TryAddHash(entries, seenHashes, line, family, vendor,
                        $"Cisco Talos {family} IOC hash", "High", 88);
                    continue;
                }
                if (IPAddress.TryParse(line, out var ip))
                {
                    if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Loopback) || ip.Equals(IPAddress.IPv6Any)
                        || ip.Equals(IPAddress.IPv6Loopback)) continue;
                    if (seenNetwork.Add("ip:" + ip))
                        network.Add(new NetworkIndicator(ip.ToString(), "ip", "malicious", family, vendor));
                    continue;
                }
                if (line.Contains('/') && line.Contains('.') && seenNetwork.Add("domain:" + line.ToLowerInvariant()))
                {
                    network.Add(new NetworkIndicator(line.ToLowerInvariant(), "domain", "malicious", family, vendor));
                    continue;
                }
                if (line.Contains('.') && !line.Contains(' ') && line.Length <= 253
                    && seenNetwork.Add("domain:" + line.ToLowerInvariant()))
                {
                    network.Add(new NetworkIndicator(line.ToLowerInvariant(), "domain", "malicious", family, vendor));
                }
            }
        }
        return (entries, network);
    }

    public static List<NetworkIndicator> RansomwatchGroupsJson(string json, int maxEntries, List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(json)) throw new FormatException("RansomWatch: empty response");
        if (maxEntries <= 0) maxEntries = 5_000;
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
            throw new FormatException("RansomWatch: expected groups array");
        var network = new List<NetworkIndicator>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in doc.RootElement.EnumerateArray())
        {
            if (network.Count >= maxEntries) break;
            if (group.ValueKind != JsonValueKind.Object) continue;
            var name = Clip(Or(Str(group, "name"), "unknown"));
            var meta = Str(group, "meta") ?? "";
            if (meta.Contains("not a ransomware group", StringComparison.OrdinalIgnoreCase)) continue;
            if (!group.TryGetProperty("locations", out var locations) || locations.ValueKind != JsonValueKind.Array)
                continue;
            foreach (var location in locations.EnumerateArray())
            {
                if (network.Count >= maxEntries) break;
                if (location.ValueKind != JsonValueKind.Object) continue;
                var fqdn = (Str(location, "fqdn") ?? "").Trim().TrimEnd('.');
                if (fqdn.Length == 0) continue;
                if (fqdn.Contains("://", StringComparison.Ordinal)
                    && Uri.TryCreate(fqdn, UriKind.Absolute, out var uri)) fqdn = uri.Host;
                fqdn = StripPort(fqdn).ToLowerInvariant();
                if (!IsHostLike(fqdn) || !seen.Add(fqdn)) continue;
                network.Add(new NetworkIndicator(fqdn, "domain", "ransomware leak site", name, "RansomWatch"));
            }
        }
        if (network.Count == 0) warnings.Add("RansomWatch: no leak-site hosts in feed");
        return network;
    }

    private static string? GetJsonString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var element) && element.ValueKind == JsonValueKind.String
            ? element.GetString()
            : null;

    private static void RequireGzip(byte[] archive, string label)
    {
        if (archive is null) throw new ArgumentNullException(nameof(archive));
        if (archive.Length < 2 || archive[0] != 0x1f || archive[1] != 0x8b)
            throw new FormatException($"{label}: not a gzip stream");
    }

    /// <summary>
    /// آرشیو tar.gz را با سقف حجم بازشده در حافظه می‌گشاید. قبلاً TarReader
    /// مستقیم روی GZipStream می‌نشست و سقفی روی حجم بازشده نبود: یک آرشیو چند
    /// مگابایتی می‌توانست گیگابایت‌ها tar تولید کند (compression bomb).
    /// </summary>
    private static MemoryStream OpenTarGz(byte[] archive, string label)
    {
        RequireGzip(archive, label);
        try
        {
            var tar = BoundedGunZip.Decompress(archive, MaxYaraArchiveBytes);
            return new MemoryStream(tar, writable: false);
        }
        catch (InvalidDataException ex)
        {
            throw new FormatException($"{label}: archive rejected ({ex.Message})", ex);
        }
    }

    private static Dictionary<string, int> BuildHeader(string[] header)
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < header.Length; i++)
        {
            var key = header[i].Trim().Trim('\uFEFF').ToLowerInvariant();
            if (key.Length > 0 && !map.ContainsKey(key)) map[key] = i;
        }
        return map;
    }

    private static string Defang(string value)
    {
        var s = value.Trim();
        s = s.Replace("[.]", ".").Replace("(.)", ".").Replace("{.}", ".")
            .Replace("[dot]", ".", StringComparison.OrdinalIgnoreCase)
            .Replace("[://]", "://").Replace("[:]", ":").Replace("[@]", "@");
        if (s.StartsWith("hxxp", StringComparison.OrdinalIgnoreCase)) s = "http" + s[4..];
        return s.Trim();
    }

    private static bool AllDigits(string value)
    {
        foreach (var c in value)
            if (!char.IsDigit(c)) return false;
        return value.Length > 0;
    }

    private static bool AllHex(string value)
    {
        foreach (var c in value)
            if (!Uri.IsHexDigit(c)) return false;
        return value.Length > 0;
    }

    private static bool AllAlphaNumeric(string value)
    {
        foreach (var c in value)
            if (!char.IsLetterOrDigit(c)) return false;
        return value.Length > 0;
    }

    private static bool IsHostLike(string host)
    {
        if (host.Length < 4 || host.Length > 253 || !host.Contains('.')) return false;
        foreach (var label in host.Split('.'))
        {
            if (label.Length == 0 || label.Length > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (var c in label)
                if (!(char.IsAsciiLetterOrDigit(c) || c == '-')) return false;
        }
        return true;
    }

    private static string StripPort(string value)
    {
        var v = value.Trim();
        var colon = v.LastIndexOf(':');
        if (colon > 0 && colon < v.Length - 1 && AllDigits(v[(colon + 1)..]) && !v.Contains("::"))
            return v[..colon];
        return v;
    }

    private static NetworkIndicator? IndicatorOf(string raw, string? kindHint, string family, string source,
        string threat = "malicious")
    {
        var value = Defang(raw);
        if (value.Length == 0) return null;
        var hint = kindHint?.ToLowerInvariant() ?? "";
        var clippedFamily = Clip(Or(family, "unknown"));
        if (hint is "ip" or "cidr")
        {
            var cleaned = value.Trim().Trim('/');
            var slash = cleaned.IndexOf('/');
            if (slash > 0)
            {
                var prefix = cleaned[..slash];
                var suffix = cleaned[(slash + 1)..];
                if (IPAddress.TryParse(prefix, out _) && suffix.Length > 0 && suffix.Length <= 3 && AllDigits(suffix))
                    return new NetworkIndicator(cleaned.ToLowerInvariant(), "cidr", threat, clippedFamily, source);
                return null;
            }
            var hostPart = StripPort(cleaned);
            if (IPAddress.TryParse(hostPart, out _))
                return new NetworkIndicator(hostPart.ToLowerInvariant(), "ip", threat, clippedFamily, source);
            return null;
        }
        var host = Defang(value);
        if (!host.Contains("://")) host = "http://" + host;
        if (!Uri.TryCreate(host, UriKind.Absolute, out var uri)) return null;
        var hostName = uri.Host.TrimEnd('.').ToLowerInvariant();
        if (hostName.Length == 0) return null;
        if (IPAddress.TryParse(hostName, out _))
            return new NetworkIndicator(hostName, "ip", threat, clippedFamily, source);
        if (!IsHostLike(hostName)) return null;
        return new NetworkIndicator(hostName, "domain", threat, clippedFamily, source);
    }

    private static bool TryAddHash(List<SignatureEntry> entries, HashSet<string> seenHashes, string rawHash,
        string family, string vendor, string description, string severity, int confidence)
    {
        var hash = rawHash.Trim().Trim('*');
        var colon = hash.LastIndexOf(':');
        if (colon >= 0) hash = hash[(colon + 1)..].Trim();
        if (hash.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) hash = hash[2..];
        hash = hash.ToLowerInvariant();
        if (hash.Length is not (32 or 64) || !AllHex(hash)) return false;
        if (!seenHashes.Add(hash)) return false;
        var entry = new SignatureEntry
        {
            Name = Clip($"{vendor}.{Or(family, "unknown")}.{hash[..12]}"),
            Severity = severity,
            Confidence = confidence,
            Vendor = vendor,
            Family = Clip(Or(family, "unknown")),
            Description = Clip(description)
        };
        if (hash.Length == 32) entry.Md5 = hash;
        else entry.Sha256 = hash;
        entries.Add(entry);
        return true;
    }

    private static void AddYaraRules(string text, string sourceId, string vendor, int maxRules,
        List<SignatureEntry> entries, HashSet<string> seenRules, List<string> warnings)
    {
        foreach (var ruleSource in ExtractRuleSources(text))
        {
            if (seenRules.Count >= maxRules) break;
            YaraRule parsed;
            try { parsed = YaraRule.Parse(ruleSource); }
            catch (FormatException) { continue; }
            var entryName = Clip(sourceId + "." + parsed.Name);
            if (!seenRules.Add(entryName)) continue;
            var family = parsed.Family ?? parsed.Name;
            var description = string.IsNullOrWhiteSpace(parsed.Description)
                ? $"{sourceId} YARA rule: {parsed.Name}"
                : Clip(parsed.Description);
            var cve = FirstCve(parsed.Name + " " + family + " " + ruleSource);
            var risk = (parsed.Name + " " + family + " " + description).ToLowerInvariant();
            var severity = risk.Contains("ransomware") || risk.Contains("wiper") || risk.Contains("bootkit")
                ? "Critical"
                : risk.Contains("hacktool") || risk.Contains("exploit") || risk.Contains("cve")
                    ? "High"
                    : "Medium";
            entries.Add(new SignatureEntry
            {
                Name = entryName,
                Rule = ruleSource,
                Severity = severity,
                Description = description,
                Family = Clip(family),
                Vendor = vendor,
                Cve = cve,
                Confidence = 85
            });
        }
    }

    private static string FamilyFromPath(string path)
    {
        var normalized = path.Replace('\\', '/').Trim('/');
        var slash = normalized.LastIndexOf('/');
        if (slash <= 0) return "unknown";
        var dir = normalized[..slash];
        var last = dir[(dir.LastIndexOf('/') + 1)..];
        return NormalizeFamily(last);
    }

    private static string FamilyFromFileName(string path)
    {
        var stem = Path.GetFileNameWithoutExtension(path.Replace('\\', '/'));
        return NormalizeFamily(stem);
    }

    private static string NormalizeFamily(string value)
    {
        var stem = LeadingDateRegex.Replace(value, "");
        stem = stem.Replace('_', ' ').Replace('-', ' ').Trim();
        return stem.Length == 0 ? "unknown" : Clip(stem);
    }

    private static string ReadTextBounded(Stream? stream, int maxBytes)
    {
        if (stream is null) return string.Empty;
        // ظرفیت اولیه و سقف هر دو صریح: MemoryStream با ظرفیت پیش‌فرض تا
        // maxBytes رشد می‌کرد و برای هر ورودی آرشیو (هزاران فایل) تا ۸MB
        // تخصیص می‌داد. اینجا دقیقاً به اندازهٔ لازم رشد می‌کند و سقف هم
        // واقعاً در حین خواندن اعمال می‌شود.
        maxBytes = Math.Max(1, maxBytes);
        using var buffer = new MemoryStream(Math.Min(64 * 1024, maxBytes));
        // بافر موقت از ArrayPool و بازگرداندن آن در finally (قبلاً هر فراخوانی یک
        // byte[16384] تازه می‌ساخت و هرگز بازگردانده نمی‌شد).
        var chunk = System.Buffers.ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int read;
            while (buffer.Length < maxBytes && (read = stream.Read(chunk, 0, chunk.Length)) > 0)
            {
                var remaining = maxBytes - (int)buffer.Length;
                if (remaining <= 0) break;
                buffer.Write(chunk, 0, Math.Min(read, remaining));
            }
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(chunk);
        }
        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private static string? FirstCve(string text)
    {
        var match = CvePattern.Match(text);
        return match.Success ? match.Value.ToUpperInvariant() : null;
    }

    private static string? Str(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string Or(string? value, string fallback) =>
        string.IsNullOrWhiteSpace(value) ? fallback : value.Trim();

    private static string Clip(string value) =>
        value.Length <= MaxNameLength ? value : value[..MaxNameLength];

    private static string StripTypeSuffix(string value)
    {
        var trimmed = value.Trim();
        var colon = trimmed.LastIndexOf(':');
        if (colon > 0 && colon < trimmed.Length - 1 && trimmed[(colon + 1)..].All(char.IsDigit))
            return trimmed[..colon].Trim();
        return trimmed;
    }
}
