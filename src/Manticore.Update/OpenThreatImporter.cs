using System.Formats.Tar;
using System.IO.Compression;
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

    private static readonly Regex CvePattern = new(@"CVE-\d{4}-\d{4,}", RegexOptions.IgnoreCase | RegexOptions.Compiled);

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

        using var compressed = new MemoryStream(cvd, 512, cvd.Length - 512, writable: false);
        using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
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
                if (size.Length == 0 || !(size == "*" || size.All(char.IsDigit))) continue;
                string? sha256 = null;
                string? md5 = null;
                if (hash.Length == 64 && hash.All(Uri.IsHexDigit)) sha256 = hash.ToLowerInvariant();
                else if (hash.Length == 32 && hash.All(Uri.IsHexDigit)) md5 = hash.ToLowerInvariant();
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
        if (parts.Skip(4).Any(p => !string.IsNullOrWhiteSpace(p))) return null;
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

        var hex = Regex.Replace(parts[3], @"\s+", string.Empty);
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
        using var compressed = new MemoryStream(archive, writable: false);
        using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
        using var reader = new TarReader(gzip);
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
            if (entry.Length > MaxYaraFileBytes)
            {
                warnings.Add($"{sourceId}: skipped oversized {Path.GetFileName(name)}");
                entry.DataStream?.CopyTo(Stream.Null);
                continue;
            }
            var text = ReadTextBounded(entry.DataStream, MaxYaraFileBytes);
            files++;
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

    private static string ReadTextBounded(Stream? stream, int maxBytes)
    {
        if (stream is null) return string.Empty;
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (buffer.Length + read > maxBytes) break;
            buffer.Write(chunk, 0, read);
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
