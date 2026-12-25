using System.Text;
using System.Text.RegularExpressions;

namespace Manticore.Core.Detection;

public sealed record PhishingVerdict(bool IsPhishing, int Score, int TopSignal, string PrimaryReason, IReadOnlyList<string> Reasons);

/// <summary>
/// Static phishing-detection heuristics for documents, saved pages, mail
/// files, .url/.lnk shortcuts and any scanned file that contains links.
/// Signals are scored and a verdict requires both a combined score and at
/// least one strong individual signal, so ordinary links stay clean.
/// Feed-based phishing URLs/domains are matched separately by
/// ThreatIntelIndex; this module catches phishes that are not on any feed yet.
/// </summary>
public static class PhishingDetector
{
    private const int ThresholdScore = 45;
    private const int ThresholdTopSignal = 40;

    private static readonly Regex UrlRegex = new(
        @"(?:https?://|(?:ms-msdt|search-ms):)[^\s""'<>)\]]{4,512}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly string[] Brands =
    {
        "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "netflix",
        "amazon", "ebay", "google", "facebook", "whatsapp", "instagram", "coinbase",
        "binance", "metamask", "dhl", "fedex", "usps", "chase", "wellsfargo",
        "bankofamerica", "hsbc", "steamcommunity", "roblox", "discord", "spotify",
    };

    private static readonly string[] OfficialDomains =
    {
        "paypal.com", "apple.com", "icloud.com", "microsoft.com", "office.com",
        "outlook.com", "live.com", "netflix.com", "amazon.com", "ebay.com",
        "google.com", "facebook.com", "whatsapp.com", "instagram.com", "coinbase.com",
        "binance.com", "dhl.com", "fedex.com", "usps.com", "chase.com",
        "wellsfargo.com", "bankofamerica.com", "hsbc.com", "steampowered.com",
        "roblox.com", "discord.com", "spotify.com",
        // دامنه‌های رسمیِ جاافتاده که نبودشان باعث می‌شد لینک‌های واقعیِ همین
        // سرویس‌ها «جعل برند» شمرده شوند.
        "steamcommunity.com", "discord.gg", "discordapp.com", "spotify.link",
        "apple.co", "amzn.to", "paypal.me", "roblox.com", "rbx.com",
        "microsoftonline.com", "office365.com", "sharepoint.com", "onedrive.com",
        "googleusercontent.com", "gstatic.com", "youtube.com", "youtu.be",
        "icloud-content.com", "mzstatic.com", "fbcdn.net", "cdninstagram.com",
    };

    private static readonly string[] SuspiciousTlds =
    {
        ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".click", ".link",
        ".work", ".bar", ".rest", ".surf", ".live", ".cam", ".cfd", ".quest",
    };

    private static readonly string[] Shorteners =
    {
        "bit.ly", "t.co", "tinyurl.com", "cutt.ly", "is.gd", "rebrand.ly",
        "rb.gy", "ow.ly", "s.id", "shorturl.at", "t.ly", "lnkd.in",
    };

    private static readonly string[] CredentialQueryKeys =
    {
        "pass", "pwd", "passwd", "password", "token", "auth", "sessionkey", "otp", "pin",
    };

    private static readonly string[] RedirectQueryKeys =
    {
        "redirect", "url", "next", "continue", "goto", "return", "target", "u",
    };

    private static readonly Regex PasswordForm = new(
        @"<input[^>]+type\s*=\s*[""']?password",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex FormAction = new(
        @"<form[^>]+action\s*=\s*[""']?([^""'\s>]*)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static PhishingVerdict Analyze(string label, ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0) return Clean;
        var text = ExtractText(bytes);
        if (text.Length == 0) return Clean;

        var reasons = new List<string>();
        var maxSignal = 0;
        var score = 0;
        var html = text.Contains("<html", StringComparison.OrdinalIgnoreCase)
                   || text.Contains("<form", StringComparison.OrdinalIgnoreCase)
                   || label.EndsWith(".html", StringComparison.OrdinalIgnoreCase)
                   || label.EndsWith(".htm", StringComparison.OrdinalIgnoreCase);

        var considered = 0;
        foreach (Match m in UrlRegex.Matches(text))
        {
            if (++considered > 256) break;
            var url = m.Value.TrimEnd('.', ',', ')', ']');
            if (!Uri.TryCreate(NormalizeScheme(url), UriKind.Absolute, out var uri)) continue;
            var host = uri.Host.ToLowerInvariant();
            // رشته‌های UTF-16 داخل فایل‌های اجرایی (پس از استخراج متن) یک نویسهٔ
            // زائد مثل «0» به آخر دامنه می‌چسبانند: www.microsoft.com0. این
            // «دامنهٔ غیررسمی» نیست، آلودگی استخراج است و باعث می‌شد صدها DLL
            // مایکروسافت فیشینگ گزارش شوند. TLDهای واقعی هرگز رقم ندارند.
            while (host.Length > 1 && char.IsDigit(host[^1])) host = host[..^1];
            if (host.Length == 0) continue;
            var path = uri.AbsolutePath.ToLowerInvariant();
            var query = uri.Query.ToLowerInvariant();
            var raw = uri.ToString();

            if (url.StartsWith("ms-msdt:", StringComparison.OrdinalIgnoreCase)
                || url.StartsWith("search-ms:", StringComparison.OrdinalIgnoreCase))
            {
                // Exploit URI, scored by CveExploitScanner; ignore here to avoid double naming.
                continue;
            }

            if (host.StartsWith("xn--") || host.Contains(".xn--"))
            {
                maxSignal = Math.Max(maxSignal, 45);
                score += 45;
                reasons.Add($"punycode/homoglyph host {host}");
            }

            if (IPAddressLiteralRegex.IsMatch(host))
            {
                maxSignal = Math.Max(maxSignal, 40);
                score += 40;
                reasons.Add($"IP-literal URL {host}");
            }

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                maxSignal = Math.Max(maxSignal, 35);
                score += 35;
                reasons.Add("URL embeds user credentials (@)");
            }

            if (TryBrandImpersonation(host, out var brandReason))
            {
                maxSignal = Math.Max(maxSignal, 45);
                score += 45;
                reasons.Add(brandReason);
            }

            if (SuspiciousTlds.Any(t => host.EndsWith(t, StringComparison.OrdinalIgnoreCase)))
            {
                score += 20;
                reasons.Add($"suspicious TLD in {host}");
            }

            if (Shorteners.Any(s => host == s || host.EndsWith("." + s, StringComparison.OrdinalIgnoreCase)))
            {
                score += 20;
                reasons.Add($"URL shortener {host}");
            }

            if (ContainsQueryKey(query, RedirectQueryKeys) && !IsTrustedHost(host))
            {
                score += 20;
                reasons.Add("open-redirect style parameter");
            }

            if (ContainsQueryKey(query, CredentialQueryKeys))
            {
                score += 25;
                reasons.Add("credential-like query parameter");
            }

            if (!uri.IsDefaultPort)
            {
                score += 10;
                reasons.Add($"non-standard port {uri.Port}");
            }

            _ = path;
            _ = raw;
        }

        if (html && PasswordForm.IsMatch(text))
        {
            var httpAction = false;
            foreach (Match fm in FormAction.Matches(text))
            {
                var action = fm.Groups[1].Value.Trim();
                if (action.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) httpAction = true;
            }
            if (httpAction)
            {
                maxSignal = Math.Max(maxSignal, 45);
                score += 45;
                reasons.Add("password form submits over cleartext http://");
            }
        }

        var isPhishing = score >= ThresholdScore && maxSignal >= ThresholdTopSignal;
        if (!isPhishing) return Clean;
        return new PhishingVerdict(true, score, maxSignal, reasons[0], reasons);
    }

    private static readonly PhishingVerdict Clean = new(false, 0, 0, string.Empty, Array.Empty<string>());

    private static readonly Regex IPAddressLiteralRegex = new(
        @"^\d{1,3}(\.\d{1,3}){3}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static bool TryBrandImpersonation(string host, out string reason)
    {
        reason = string.Empty;
        var registrable = RegistrableDomain(host);
        foreach (var official in OfficialDomains)
        {
            if (registrable == official || registrable.EndsWith("." + official, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        foreach (var brand in Brands)
        {
            var padded = "." + host + ".";
            if (padded.Contains("." + brand, StringComparison.OrdinalIgnoreCase))
            {
                reason = $"brand token '{brand}' on non-official domain {host}";
                return true;
            }
        }
        return false;
    }

    private static bool IsTrustedHost(string host) =>
        OfficialDomains.Any(d => host == d || host.EndsWith("." + d, StringComparison.OrdinalIgnoreCase));

    private static string RegistrableDomain(string host)
    {
        var parts = host.Split('.');
        return parts.Length <= 2 ? host : string.Join('.', parts[^2..]);
    }

    private static bool ContainsQueryKey(string query, string[] keys)
    {
        if (query.Length < 2) return false;
        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var key = pair.Split('=')[0];
            if (keys.Any(k => key == k || key.EndsWith("_" + k, StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    private static string NormalizeScheme(string url) =>
        url.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? url : "http://" + url;

    private static string ExtractText(ReadOnlySpan<byte> bytes)
    {
        var sb = new StringBuilder(Math.Min(bytes.Length, 1 << 20) + 16);
        var run = new StringBuilder(64);
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            if (b >= 0x20 && b <= 0x7E) run.Append((char)b);
            else
            {
                if (run.Length >= 4) sb.Append(run).Append(' ');
                run.Clear();
            }
            if (sb.Length > (1 << 20)) break;
        }
        if (run.Length >= 4) sb.Append(run);
        return sb.ToString();
    }
}
