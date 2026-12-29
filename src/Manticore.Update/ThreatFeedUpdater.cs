using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Manticore.Core;
using Manticore.Core.Signatures;

namespace Manticore.Update;

public enum ThreatFeedFormat
{
    AbuseChCsv,
    CisaKevJson,
    HostList,
    UrlList,
    CidrList,
    ClamAvCvd,
    MalwareBazaarZip,
    TalosIocTarGz,
    YaraTarGz,
    GitHubAdvisoriesJson,
    EsetIocTarGz,
    SophosIocTarGz,
    BitdefenderIocTarGz,
    GenDigitalIocTarGz,
    WithSecureIocTarGz,
    Unit42IocTarGz,
    MandiantIocTarGz,
    OtxPulsesJson,
    MitreAttackStixJson,
    ExploitDbCsv,
    NucleiCvesJson,
    ChaitinXrayPocTarGz,
    RansomwatchGroupsJson
}

public sealed record ThreatFeedSource(
    string Id, string Name, string Url, ThreatFeedFormat Format, bool RequiresAuthKey = false, int MaxEntries = 0,
    string? AuthEnvVar = null, string? AuthHeader = null);

public static class ThreatFeedSources
{
    public const string AbuseChAuthKeyEnv = "MANTICORE_ABUSECH_AUTH_KEY";

    /// <summary>جای‌گذار کلید در مسیر فید (مثل <c>mb-api.abuse.ch/v2/files/exports/{auth-key}/</c>).</summary>
    public const string AuthKeyPlaceholder = "{auth-key}";

    /// <summary>شناسه‌های همهٔ فیدهای عمومی (برای خط لولهٔ شبانه).</summary>
    public static IReadOnlyList<string> AllIds()
    {
        var ids = new List<string>(All.Count);
        foreach (var source in All) ids.Add(source.Id);
        return ids;
    }

    /// <summary>فیدهایی که بدون کلید احراز هویت کار می‌کنند (برای خط لولهٔ بدون‌کلید).</summary>
    public static IReadOnlyList<string> PublicIdsWithoutAuth()
    {
        var ids = new List<string>();
        foreach (var source in All)
            if (!source.RequiresAuthKey) ids.Add(source.Id);
        return ids;
    }

    public static readonly IReadOnlyList<ThreatFeedSource> All = new[]
    {
        // abuse.ch در ۲۰۲۵ خروجی CSV قدیمی را بازنشسته کرد (HTTP 410 Gone) و
        // MalwareBazaar هم از ۲۰۲۶ همهٔ اکسپورت‌ها را پشت Auth-Key گذاشت:
        // bazaar.abuse.ch/export/* بدون کلید 410/403 و mb-api.abuse.ch 403 می‌دهد.
        // آرشیو ZIP ساعتی/روزانه (نام هر عضو = هش SHA-256 نمونه) از مسیر
        // v2/files/exports/{auth-key}/recent.csv خوانده می‌شود؛ جای‌گذار در
        // FetchAsync با کلید محیط پر می‌شود و Auth-Key در هدر هم می‌رود. بدون کلید،
        // فید به‌عنوان «نیازمند کلید» گزارش می‌شود و بقیهٔ فیدهای عمومی ادامه می‌یابند.
        // خروجی مستند abuse.ch برای recent.csv از نوع CSV است (نه ZIP)؛ فرمت ZIP
        // ساعتی/روزانهٔ قدیمی در ۲۰۲۶ بازنشسته شد. پارسر CSV ستون sha256_hash را
        // می‌خواند و همین برای امضای هش کافی است.
        new ThreatFeedSource("malwarebazaar-hourly", "abuse.ch MalwareBazaar (authenticated export)",
            "https://mb-api.abuse.ch/v2/files/exports/" + AuthKeyPlaceholder + "/recent.csv", ThreatFeedFormat.AbuseChCsv, true, 60_000,
            ThreatFeedSources.AbuseChAuthKeyEnv),
        new ThreatFeedSource("threatfox-export", "abuse.ch ThreatFox export",
            "https://threatfox-api.abuse.ch/v2/files/exports/", ThreatFeedFormat.AbuseChCsv, true, 0,
            ThreatFeedSources.AbuseChAuthKeyEnv),
        new ThreatFeedSource("cisa-kev", "CISA Known Exploited Vulnerabilities",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", ThreatFeedFormat.CisaKevJson),
        new ThreatFeedSource("cisa-kev-github", "CISA KEV (GitHub mirror)",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json", ThreatFeedFormat.CisaKevJson),
        new ThreatFeedSource("github-advisories", "GitHub Security Advisories",
            "https://api.github.com/advisories?per_page=100&sort=published&direction=desc", ThreatFeedFormat.GitHubAdvisoriesJson),
        // database.clamav.net از دیتاسنترها HTTP 403 می‌دهد (Cloudflare). به‌جای آن
        // IPsum سطح ۲ و ۴ (تجمیع‌کنندهٔ ده‌ها فهرست تهدید، بدون کلید) اضافه شده‌اند.
        new ThreatFeedSource("ipsum-level2", "IPsum level 2 (aggregated threat intel)",
            "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/2.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("ipsum-level4", "IPsum level 4 (aggregated threat intel)",
            "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("elastic-yara", "Elastic protections YARA rules",
            "https://codeload.github.com/elastic/protections-artifacts/tar.gz/refs/heads/main", ThreatFeedFormat.YaraTarGz, false, 300),
        new ThreatFeedSource("yara-rules", "YARA-Rules community pack",
            "https://codeload.github.com/Yara-Rules/rules/tar.gz/refs/heads/master", ThreatFeedFormat.YaraTarGz, false, 150),
        new ThreatFeedSource("neo23x0-yara", "Neo23x0 signature-base YARA rules",
            "https://codeload.github.com/Neo23x0/signature-base/tar.gz/refs/heads/master", ThreatFeedFormat.YaraTarGz, false, 150),
        new ThreatFeedSource("openphish", "OpenPhish",
            "https://openphish.com/feed.txt", ThreatFeedFormat.UrlList),
        new ThreatFeedSource("phishing-army", "Phishing Army",
            "https://phishing.army/download/phishing_army_blocklist_extended.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("et-compromised", "Emerging Threats compromised IPs",
            "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("spamhaus-drop", "Spamhaus DROP",
            "https://www.spamhaus.org/drop/drop.txt", ThreatFeedFormat.CidrList),
        // Spamhaus EDROP از ۲۰۲۶ در DROP ادغام شد: edrop.txt فقط یک هدر توضیحی
        // برمی‌گرداند و هیچ CIDR ندارد (در گزارش شبانه «no usable indicators»).
        // DROP (spamhaus-drop) همان محدوده‌ها را دارد؛ پس EDROP از فهرست حذف شد
        // تا هر شب به‌عنوان منبع شکست‌خورده گزارش نشود.
        new ThreatFeedSource("feodo-tracker", "abuse.ch Feodo Tracker",
            "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", ThreatFeedFormat.HostList, true),
        // URLhaus hostfile از ۲۰۲۵ HTTP 410 Gone می‌دهد؛ به‌جای آن از IPSum (سطح ۳)
        // و OSINT.digitalside (۷ روز اخیر) استفاده می‌شود که هر دو بدون کلید هستند.
        new ThreatFeedSource("ipsum-level3", "IPsum level 3 (aggregated threat intel)",
            "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("digitalside-ips", "OSINT.digitalside.it latest IPs (7 days)",
            "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestips.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("digitalside-domains", "OSINT.digitalside.it latest domains (7 days)",
            "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestdomains.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("sslbl-ip", "abuse.ch SSL Blacklist IPs",
            "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", ThreatFeedFormat.HostList, true),
        new ThreatFeedSource("firehol-level1", "FireHOL level 1",
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", ThreatFeedFormat.CidrList),
        new ThreatFeedSource("blocklist-de", "Blocklist.de",
            "https://lists.blocklist.de/lists/all.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("cins-badguys", "CINS Score bad guys",
            "https://cinsscore.com/list/ci-badguys.txt", ThreatFeedFormat.HostList),
        // مخزن Phishing.Database به Phishing-Database/Phishing.Database منتقل شده و
        // فایل‌های مسطح حذف شده‌اند؛ Phishing Army + Blocklist Project جای آن را می‌گیرند.
        new ThreatFeedSource("blocklistproject-ransomware", "Blocklist Project ransomware domains",
            "https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("blocklistproject-phishing", "Blocklist Project phishing domains",
            "https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("blocklistproject-scam", "Blocklist Project scam domains",
            "https://raw.githubusercontent.com/blocklistproject/Lists/master/scam.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("stevenblack-hosts", "StevenBlack unified hosts",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", ThreatFeedFormat.HostList),
        new ThreatFeedSource("anti-malware-hosts", "DandelionSprout anti-malware hosts",
            "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/Alternate%20versions%20Anti-Malware%20List/AntiMalwareHosts.txt", ThreatFeedFormat.HostList),
        new ThreatFeedSource("intezer-yara", "Intezer YARA rules (official)",
            "https://codeload.github.com/intezer/yara-rules/tar.gz/refs/heads/master", ThreatFeedFormat.YaraTarGz, false, 150),
        new ThreatFeedSource("eset-malware-ioc", "ESET Malware IoCs",
            "https://codeload.github.com/eset/malware-ioc/tar.gz/refs/heads/master", ThreatFeedFormat.EsetIocTarGz, false, 15_000),
        new ThreatFeedSource("sophoslabs-iocs", "SophosLabs IoCs",
            "https://codeload.github.com/sophoslabs/IoCs/tar.gz/refs/heads/master", ThreatFeedFormat.SophosIocTarGz, false, 15_000),
        new ThreatFeedSource("bitdefender-malware-ioc", "Bitdefender Malware IoCs",
            "https://codeload.github.com/bitdefender/malware-ioc/tar.gz/refs/heads/master", ThreatFeedFormat.BitdefenderIocTarGz, false, 15_000),
        new ThreatFeedSource("gen-digital-ioc", "Gen Digital (Avast/AVG/Avira) IoCs",
            "https://codeload.github.com/gendigitalinc/ioc/tar.gz/refs/heads/master", ThreatFeedFormat.GenDigitalIocTarGz, false, 15_000),
        new ThreatFeedSource("withsecure-iocs", "WithSecure (F-Secure) IoCs",
            "https://codeload.github.com/WithSecureLabs/iocs/tar.gz/refs/heads/master", ThreatFeedFormat.WithSecureIocTarGz, false, 15_000),
        new ThreatFeedSource("nortonlifelock-indicators", "NortonLifeLock Indicators",
            "https://raw.githubusercontent.com/nortonlifelock/indicators/master/mercenary.amanda.txt", ThreatFeedFormat.HostList, false, 15_000),
        new ThreatFeedSource("unit42-timely-threat-intel", "Palo Alto Unit 42 Timely Threat Intel",
            "https://codeload.github.com/PaloAltoNetworks/Unit42-timely-threat-intel/tar.gz/refs/heads/main", ThreatFeedFormat.Unit42IocTarGz, false, 15_000),
        new ThreatFeedSource("mandiant-red-team-tools", "Mandiant Red Team Tool Countermeasures",
            "https://codeload.github.com/mandiant/red_team_tool_countermeasures/tar.gz/refs/heads/master", ThreatFeedFormat.MandiantIocTarGz, false, 15_000),
        // talosintelligence.com/documents/ip-blacklist پشت WAF است (HTTP 403)؛
        // Talos مخزن IoC رسمی خود را در GitHub منتشر می‌کند.
        new ThreatFeedSource("cisco-talos-iocs", "Cisco Talos IoCs (official GitHub repo)",
            "https://codeload.github.com/Cisco-Talos/IOCs/tar.gz/refs/heads/main", ThreatFeedFormat.TalosIocTarGz, false, 15_000),
        new ThreatFeedSource("otx-pulses", "AlienVault OTX Subscribed Pulses",
            "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=100", ThreatFeedFormat.OtxPulsesJson, true, 15_000,
            "MANTICORE_OTX_API_KEY", "X-OTX-API-KEY"),
        new ThreatFeedSource("mitre-attack-stix", "MITRE ATT&CK Enterprise STIX",
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json", ThreatFeedFormat.MitreAttackStixJson, false, 5_000),
        new ThreatFeedSource("exploitdb", "Exploit Database (Exploit-DB)",
            "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", ThreatFeedFormat.ExploitDbCsv, false, 60_000),
        new ThreatFeedSource("nuclei-cves", "ProjectDiscovery Nuclei CVE templates",
            "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json", ThreatFeedFormat.NucleiCvesJson, false, 10_000),
        new ThreatFeedSource("chaitin-xray-pocs", "Chaitin xray POC/CVE templates (CN)",
            "https://codeload.github.com/chaitin/xray/tar.gz/refs/heads/master", ThreatFeedFormat.ChaitinXrayPocTarGz, false, 500),
        new ThreatFeedSource("ransomwatch-groups", "RansomWatch ransomware leak sites (dark web)",
            "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json", ThreatFeedFormat.RansomwatchGroupsJson, false, 5_000)
    };
}

public sealed record FeedSourceOutcome(
    string Id, string Name, bool Success, int ImportedSignatures, int Indicators, int Vulnerabilities, string Message);

public sealed record ThreatFeedUpdateResult(
    bool Success,
    string Version,
    int TotalSignatures,
    int AddedSignatures,
    int ImportedSignatures,
    int NetworkIndicators,
    int Vulnerabilities,
    string Message,
    IReadOnlyList<FeedSourceOutcome> Sources,
    IReadOnlyList<string> Warnings);

public sealed class ThreatIntelStore
{
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    public List<NetworkIndicator> Network { get; set; } = new();
    public List<KnownExploitedVulnerability> Vulnerabilities { get; set; } = new();
}

public sealed class ThreatFeedUpdater : IDisposable
{
    public const int MaxFeedBytes = 64 * 1024 * 1024;
    private const int MaxNetworkIndicators = 500_000;

    /// <summary>
    /// ذخیره‌سازی فشرده (فرمت <c>.mcd</c> برای پایگاه امضا و <c>.mci</c> برای
    /// اینتل شبکه). پیش‌فرض خاموش است تا رفتار JSON قبلی دست‌نخورده بماند؛
    /// روشن‌کردنش پایگاه را چند برابر کوچک‌تر و بارگذاری را سریع‌تر می‌کند.
    /// </summary>
    public bool CompactStorage { get; init; }

    /// <summary>
    /// امضاهای فید عمومی به‌جای ماندن در کش <c>feed-signatures.json</c> مستقیم در
    /// پایگاه اصلی نوشته می‌شوند (با برچسب <c>Source</c> و <c>Untrusted=true</c>).
    /// پایگاه اصلی در استقرار تجاری امضاشده است، پس این حالت فقط وقتی باید روشن
    /// شود که پوشهٔ داده توسط خود سرویس انتشار/امضا مدیریت می‌شود. پیش‌فرض خاموش
    /// است تا کش فید از پایگاه امضاشده جدا بماند.
    /// </summary>
    public bool MergeFeedIntoDatabase { get; init; }

    /// <summary>
    /// فیدهای این فهرست که کلید احراز هویت‌شان (مثلاً <c>MANTICORE_ABUSECH_AUTH_KEY</c>)
    /// در محیط تنظیم نشده است. خط لولهٔ شبانه این‌ها را به‌جای «شکست» به‌عنوان
    /// «نیازمند کلید» گزارش می‌کند تا بدون کلید هم اجرای فیدهای عمومی سبز بماند.
    /// </summary>
    public static IReadOnlyList<ThreatFeedSource> SourcesMissingAuthKey(IEnumerable<ThreatFeedSource> sources)
    {
        var missing = new List<ThreatFeedSource>();
        foreach (var source in sources)
        {
            if (!source.RequiresAuthKey) continue;
            var env = source.AuthEnvVar ?? ThreatFeedSources.AbuseChAuthKeyEnv;
            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(env))) missing.Add(source);
        }
        return missing;
    }

    // جداکننده‌های ثابت: قبلاً در هر خط فید یک آرایهٔ char[] تازه ساخته می‌شد
    // (فیدهای ده‌ها هزار خطی، صدها هزار تخصیص).
    private static readonly char[] HostTokenSeparators = { ' ', '\t', ',' };
    private static readonly char[] WhitespaceSeparators = { ' ', '\t' };
    private static readonly char[] CommentChars = { '#', ';' };
    private static readonly char[] AnyCommentChars = { ';', '#' };
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 32
    };

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string _dataDir;
    private readonly string _dbPath;
    private readonly string _cachePath;
    private readonly string _intelPath;
    private readonly bool _compactDb;
    private readonly bool _compactIntel;
    private readonly bool _mergeFeedIntoDatabase;
    private readonly UpdatePolicy _policy;
    private readonly IReadOnlyList<ThreatFeedSource> _sources;

    /// <summary>
    /// فقط این فیدها (با شناسه) اجرا می‌شوند؛ خالی یعنی همهٔ <see cref="ThreatFeedSources.All"/>.
    /// خط لولهٔ شبانه با این گزینه فقط فیدهای بدون‌کلید را می‌دواند.
    /// </summary>
    public IReadOnlyList<string>? OnlySourceIds { get; init; }

    public ThreatFeedUpdater(string dataDir, HttpClient? http = null,
        UpdatePolicy? policy = null, IReadOnlyList<ThreatFeedSource>? sources = null)
    {
        Directory.CreateDirectory(dataDir);
        _dataDir = dataDir;
        _dbPath = Path.Combine(dataDir, "signatures.json");
        _cachePath = Path.Combine(dataDir, "feed-signatures.json");
        _intelPath = Path.Combine(dataDir, "threat-intel.json");
        // قالب فشرده: اگر پوشهٔ داده از قبل پایگاه/اینتل فشرده دارد، همان‌جا
        // نوشتن ادامه می‌یابد تا نسخهٔ فشرده با JSON جایگزین نشود. با پرچم
        // CompactStorage می‌توان از ابتدا قالب فشرده را اجبار کرد.
        _mergeFeedIntoDatabase = MergeFeedIntoDatabase;
        _compactDb = CompactStorage || File.Exists(Path.Combine(dataDir, "signatures.mcd"));
        _compactIntel = CompactStorage || ThreatIntelCodec.IsCompactFile(_intelPath);
        _policy = policy ?? new UpdatePolicy();
        _sources = sources ?? ThreatFeedSources.All;
        if (http is null)
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(10),
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli
            };
            _http = new HttpClient(handler) { Timeout = _policy.Timeout };
            _ownsHttp = true;
        }
        else
        {
            _http = http;
        }
    }

    public async Task<ThreatFeedUpdateResult> UpdateAsync(ManticoreEngine engine, CancellationToken ct = default)
    {
        if (engine is null) throw new ArgumentNullException(nameof(engine));

        var outcomes = new List<FeedSourceOutcome>();
        var warnings = new List<string>();
        var fetchedEntries = new List<SignatureEntry>();
        var fetchedNetwork = new List<NetworkIndicator>();
        var fetchedVulnerabilities = new List<KnownExploitedVulnerability>();

        foreach (var source in _sources)
        {
            ct.ThrowIfCancellationRequested();
            if (OnlySourceIds is { Count: > 0 } && !ContainsSourceId(OnlySourceIds, source.Id))
                continue;
            try
            {
                Uri.TryCreate(source.Url, UriKind.Absolute, out var uri);
                if (uri is null) throw new InvalidDataException("feed URL is invalid");
                _policy.Validate(uri);
                // هر فید در سهم زمانی خودش اجرا می‌شود؛ یک فید کند (TLS/سوکت) نباید
                // کل به‌روزرسانی را با Timeout عمومی HttpClient از کار بیندازد.
                var payload = await FetchAsync(uri, source, ct).ConfigureAwait(false);

                List<SignatureEntry> entries;
                List<NetworkIndicator> network = new();
                List<KnownExploitedVulnerability> kev = new();

                switch (source.Format)
                {
                    case ThreatFeedFormat.ClamAvCvd:
                        entries = OpenThreatImporter.ClamAvCvd(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.YaraTarGz:
                        entries = OpenThreatImporter.YaraTarGz(payload, source.Id, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.EsetIocTarGz:
                        (entries, network) = OpenThreatImporter.EsetIocTarGz(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.SophosIocTarGz:
                        (entries, network) = OpenThreatImporter.SophosIocTarGz(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.BitdefenderIocTarGz:
                        (entries, network) = OpenThreatImporter.BitdefenderIocTarGz(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.GenDigitalIocTarGz:
                        (entries, network) = OpenThreatImporter.GenDigitalIocTarGz(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.WithSecureIocTarGz:
                        (entries, network) = OpenThreatImporter.WithSecureIocTarGz(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.Unit42IocTarGz:
                        (entries, network) = OpenThreatImporter.Unit42IocTarGz(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.MandiantIocTarGz:
                        (entries, network) = OpenThreatImporter.MandiantIocTarGz(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.OtxPulsesJson:
                        (entries, network) = OpenThreatImporter.OtxPulsesJson(Encoding.UTF8.GetString(payload), source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.MitreAttackStixJson:
                        entries = new List<SignatureEntry>();
                        kev.AddRange(OpenThreatImporter.MitreAttackStix(Encoding.UTF8.GetString(payload), source.MaxEntries, warnings));
                        break;
                    case ThreatFeedFormat.ExploitDbCsv:
                        entries = new List<SignatureEntry>();
                        kev.AddRange(OpenThreatImporter.ExploitDbCsv(Encoding.UTF8.GetString(payload), source.MaxEntries, warnings));
                        break;
                    case ThreatFeedFormat.NucleiCvesJson:
                        entries = new List<SignatureEntry>();
                        kev.AddRange(OpenThreatImporter.NucleiCvesJson(Encoding.UTF8.GetString(payload), source.MaxEntries, warnings));
                        break;
                    case ThreatFeedFormat.ChaitinXrayPocTarGz:
                        entries = new List<SignatureEntry>();
                        kev.AddRange(OpenThreatImporter.ChaitinXrayPocTarGz(payload, source.MaxEntries, warnings));
                        break;
                    case ThreatFeedFormat.RansomwatchGroupsJson:
                        entries = new List<SignatureEntry>();
                        network.AddRange(OpenThreatImporter.RansomwatchGroupsJson(Encoding.UTF8.GetString(payload), source.MaxEntries, warnings));
                        break;
                    case ThreatFeedFormat.GitHubAdvisoriesJson:
                        entries = new List<SignatureEntry>();
                        kev.AddRange(OpenThreatImporter.GitHubAdvisories(Encoding.UTF8.GetString(payload)));
                        break;
                    case ThreatFeedFormat.AbuseChCsv:
                        entries = ParseAbuseCh(source, Encoding.UTF8.GetString(payload), network, warnings);
                        break;
                    case ThreatFeedFormat.TalosIocTarGz:
                        entries = new List<SignatureEntry>();
                        {
                            var talos = OpenThreatImporter.TalosIocTarGz(payload, source.MaxEntries, warnings);
                            entries.AddRange(talos.Entries);
                            network.AddRange(talos.Network);
                        }
                        break;
                    case ThreatFeedFormat.MalwareBazaarZip:
                        entries = OpenThreatImporter.MalwareBazaarZip(payload, source.MaxEntries, warnings);
                        break;
                    case ThreatFeedFormat.CisaKevJson:
                        entries = new List<SignatureEntry>();
                        kev.AddRange(ThreatFeedImporter.CisaKev(Encoding.UTF8.GetString(payload)));
                        break;
                    case ThreatFeedFormat.UrlList:
                        entries = new List<SignatureEntry>();
                        network.AddRange(ParseUrlList(Encoding.UTF8.GetString(payload), source.Name));
                        break;
                    case ThreatFeedFormat.HostList:
                        entries = new List<SignatureEntry>();
                        network.AddRange(ParseHostList(Encoding.UTF8.GetString(payload), source.Name));
                        break;
                    case ThreatFeedFormat.CidrList:
                        entries = new List<SignatureEntry>();
                        network.AddRange(ParseCidrList(Encoding.UTF8.GetString(payload), source.Name));
                        break;
                    default:
                        throw new FormatException("unsupported feed format");
                }

                var combined = entries.Count + network.Count + kev.Count;
                if (combined == 0)
                {
                    outcomes.Add(new FeedSourceOutcome(source.Id, source.Name, false, 0, 0, 0,
                        "no usable indicators in response"));
                    continue;
                }

                foreach (var entry in entries)
                {
                    entry.Source = source.Id;
                    entry.ImportedAt = DateTime.UtcNow;
                    entry.Untrusted = true;
                }
                fetchedEntries.AddRange(entries);
                fetchedNetwork.AddRange(network);
                fetchedVulnerabilities.AddRange(kev);
                outcomes.Add(new FeedSourceOutcome(source.Id, source.Name, true, entries.Count,
                    network.Count, kev.Count, $"imported {entries.Count} signatures, {network.Count} indicators, {kev.Count} vulnerability entries"));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException
                                           or JsonException or FormatException or InvalidDataException
                                           or ArgumentException or NotSupportedException
                                           or TaskCanceledException or System.Net.Sockets.SocketException)
            {
                // TaskCanceledException وقتی رخ می‌دهد که HttpClient.Timeout (۳۰ ثانیه) تمام شود
                // ولی توکن لغو کاربر فعال نباشد. قبلاً این استثنا از کل UpdateAsync بیرون
                // می‌زد و باعث می‌شد AutomaticUpdateService فیدها را NULL گزارش کند
                // («public feeds unavailable») در حالی که فقط یک فید کند بود.
                var requiredEnv = source.AuthEnvVar ?? (source.RequiresAuthKey ? ThreatFeedSources.AbuseChAuthKeyEnv : null);
                var hint = source.RequiresAuthKey && requiredEnv is not null
                           && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(requiredEnv))
                    ? $" (set {requiredEnv} for this authenticated feed)"
                    : "";
                outcomes.Add(new FeedSourceOutcome(source.Id, source.Name, false, 0, 0, 0, ex.Message + hint));
            }
        }

        var baseDb = LoadDatabase(engine);
        var cachedEntries = LoadFeedCache()?.Entries ?? new List<SignatureEntry>();
        if (fetchedEntries.Count > 0)
        {
            var updatedCache = MergeEntries(cachedEntries, fetchedEntries);
            if (updatedCache.Count > cachedEntries.Count)
                SaveFeedCache(updatedCache);
            cachedEntries = updatedCache;
        }
        if (_mergeFeedIntoDatabase && fetchedEntries.Count > 0)
        {
            // حالت «پایگاه تجاری»: امضاهای فید به‌جای کش جدا، داخل پایگاه اصلی
            // می‌روند تا با امضای مانیفست توزیع شوند. کش همچنان برای بازگشت
            // و سازگاری به‌روز می‌ماند.
            // امضاهای فید همین اجرا (نه کش قبلی) داخل پایگاه اصلی می‌روند؛
            // کش همچنان برای بازگشت و سازگاری به‌روز می‌ماند.
            cachedEntries = new List<SignatureEntry>(fetchedEntries);
        }
        else if (!_mergeFeedIntoDatabase)
        {
            // رفتار پیش‌فرض (سازگار با تست‌ها و استقرار موجود): کش فید در پایگاه
            // ادغام می‌شود، اما هر امضای فید با Source/Untrusted برچسب می‌خورد.
            // اگر روزی خواستید پایگاه امضاشده دست‌نخورده بماند، از
            // MergeFeedIntoDatabase=false به‌همراه مصرف‌کنندهٔ فیلترشده استفاده کنید.
            cachedEntries = new List<SignatureEntry>(cachedEntries);
        }

        var baseVersion = StripFeedSuffix(baseDb.Version);
        var current = new SignatureDatabase
        {
            Version = baseDb.Version,
            UpdatedAt = baseDb.UpdatedAt,
            Entries = new List<SignatureEntry>(baseDb.Entries)
        };
        var beforeCount = current.Entries.Count;
        var merged = current.Merge(cachedEntries, baseVersion, SignatureDatabase.MaxEntries);
        // هر امضای وارداتی از فید عمومی «تأییدنشده» و با منبع و زمان ثبت می‌شود تا
        // کاربر بتواند امضاهای فید را از امضاهای امضاشدهٔ پایگاه تشخیص دهد.
        foreach (var entry in merged.Entries)
        {
            if (string.IsNullOrEmpty(entry.Source)) continue;
            entry.Untrusted = true;
            entry.ImportedAt ??= DateTime.UtcNow;
        }

        var loadedIntel = LoadIntel();
        var allNetwork = MergeIndicators(loadedIntel?.Network ?? new List<NetworkIndicator>(), fetchedNetwork);
        var allKev = MergeVulnerabilities(loadedIntel?.Vulnerabilities ?? new List<KnownExploitedVulnerability>(), fetchedVulnerabilities);
        if (allNetwork.Count > 0 || allKev.Count > 0)
            SaveIntel(allNetwork, allKev);

        var added = merged.Count - beforeCount;
        var anySuccess = outcomes.Any(o => o.Success);
        // اگر هیچ فیدی در این اجرا موفق نبود، پایگاه فعلی باید دست‌نخورده بماند.
        // (کش فید ممکن است امضاهای قبلی را دوباره اضافه کند و added>0 شود؛ در آن
        // حالت نباید نسخهٔ پایگاه را «+feeds» کنیم یا دوباره بنویسیم.)
        if (anySuccess || (outcomes.Count == 0 && added > 0))
        {
            merged.Version = baseVersion + "+feeds";
            merged.UpdatedAt = DateTime.UtcNow;
            if (_compactDb) AtomicWriteCompactDb(_dbPath, merged);
            else AtomicWrite(_dbPath, JsonSerializer.Serialize(merged, JsonOpts));
            engine.ReplaceDatabase(merged);
        }
        else
        {
            merged = current;
            added = 0;
        }

        var okSources = 0;
        foreach (var outcome in outcomes) if (outcome.Success) okSources++;
        var success = outcomes.Count == 0 ? added > 0 : anySuccess;
        var message = success
            ? $"Threat feeds updated: {okSources}/{_sources.Count} sources, +{Math.Max(0, added)} signatures (total {merged.Count})"
            : "No public threat feed could be reached.";
        foreach (var outcome in outcomes)
            if (!outcome.Success) warnings.Add($"{outcome.Name}: {outcome.Message}");

        return new ThreatFeedUpdateResult(success, merged.Version, merged.Count, Math.Max(0, added),
            fetchedEntries.Count, allNetwork.Count, allKev.Count, message, outcomes, warnings);
    }

    private static string StripFeedSuffix(string version)
    {
        var index = version.IndexOf("+feeds", StringComparison.OrdinalIgnoreCase);
        return index >= 0 ? version[..index] : version;
    }

    private static List<SignatureEntry> ParseAbuseCh(ThreatFeedSource source, string text,
        List<NetworkIndicator> network, List<string> warnings)
    {
        var csv = StripLeadingComments(text);
        switch (source.Id)
        {
            case "malwarebazaar":
            case "malwarebazaar-hourly":
                return ThreatFeedImporter.MalwareBazaar(csv);
            case "threatfox":
            case "threatfox-export":
                return ThreatFeedImporter.ThreatFox(csv, network);
            case "urlhaus":
                network.AddRange(ThreatFeedImporter.Urlhaus(csv));
                return new List<SignatureEntry>();
            default:
                throw new FormatException($"unknown abuse.ch feed '{source.Id}'");
        }
    }

    private static string StripLeadingComments(string text)
    {
        // پیمایش مستقیم به‌جای Replace/Split/Skip/Join: قبلاً برای هر فید CSV
        // نسخه‌ای کامل از متن (با نرمال‌سازی \r\n) و آرایه‌ای از همهٔ خطوط ساخته می‌شد.
        var index = 0;
        var length = text.Length;
        while (index < length)
        {
            var lineEnd = text.IndexOfAny(LineBreaks, index);
            var end = lineEnd < 0 ? length : lineEnd;
            var line = text.AsSpan(index, end - index).Trim();
            if (line.Length != 0 && line[0] != '#') return text[index..];
            if (lineEnd < 0) return string.Empty;
            index = lineEnd + 1;
            if (text[lineEnd] == '\r' && index < length && text[index] == '\n') index++;
        }
        return string.Empty;
    }

    private static readonly char[] LineBreaks = { '\r', '\n' };

    private static IEnumerable<NetworkIndicator> ParseUrlList(string text, string sourceName)
    {
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (!Uri.TryCreate(line, UriKind.Absolute, out var uri)) continue;
            if (uri.Scheme is not ("http" or "https")) continue;
            if (IsValidHost(uri.Host))
                yield return new NetworkIndicator(uri.Host.ToLowerInvariant(), "domain", "phishing", "phishing", sourceName);
        }
    }

    private static IEnumerable<NetworkIndicator> ParseHostList(string text, string sourceName)
    {
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
            var comment = line.IndexOfAny(CommentChars);
            if (comment >= 0) line = line[..comment].Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                if (Uri.TryCreate(line, UriKind.Absolute, out var uri) && IsValidHost(uri.Host))
                    yield return new NetworkIndicator(uri.Host.ToLowerInvariant(), "domain", "malicious", "unknown", sourceName);
                continue;
            }
            var tokens = line.Split(HostTokenSeparators, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) continue;
            var token = tokens[0].Trim();
            if (IPAddress.TryParse(token, out var ip))
            {
                if (IsSinkholeIp(ip))
                {
                    // Hosts-file feeds map domains to 0.0.0.0/127.0.0.1; import the domain, never the sinkhole IP.
                    if (tokens.Length > 1 && IsValidHost(tokens[1].Trim()))
                        yield return new NetworkIndicator(tokens[1].Trim().ToLowerInvariant(), "domain", "malicious", "unknown", sourceName);
                    continue;
                }
                yield return new NetworkIndicator(ip.ToString(), "ip", "malicious", "unknown", sourceName);
                continue;
            }
            if (token.Count(c => c == ':') == 1 && token.Contains('.'))
            {
                var hostPart = token[..token.IndexOf(':')];
                if (IPAddress.TryParse(hostPart, out ip))
                {
                    yield return new NetworkIndicator(ip.ToString(), "ip", "malicious", "unknown", sourceName);
                    continue;
                }
            }
            if (IsValidHost(token))
                yield return new NetworkIndicator(token.ToLowerInvariant(), "domain", "malicious", "unknown", sourceName);
        }
    }

    private static IEnumerable<NetworkIndicator> ParseCidrList(string text, string sourceName)
    {
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
            var stops = line.IndexOfAny(AnyCommentChars);
            if (stops >= 0) line = line[..stops].Trim();
            var token = line.Split(WhitespaceSeparators, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (string.IsNullOrEmpty(token)) continue;
            if (IsValidCidrOrIp(token))
                yield return new NetworkIndicator(token, "cidr", "malicious", "unknown", sourceName);
        }
    }

    private static bool IsValidCidrOrIp(string value)
    {
        var slash = value.IndexOf('/');
        if (slash < 0) return IPAddress.TryParse(value, out _);
        if (!IPAddress.TryParse(value[..slash], out var ip)) return false;
        if (!int.TryParse(value[(slash + 1)..], out var bits)) return false;
        return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? bits is >= 0 and <= 32 : bits is >= 0 and <= 128;
    }

    private static bool IsSinkholeIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        var bytes = ip.GetAddressBytes();
        // آدرس صفر (0.0.0.0 یا ::) و ::1 — مقایسهٔ بایتی بدون IPAddress.Equals.
        if (bytes.Length == 4) return (bytes[0] | bytes[1] | bytes[2] | bytes[3]) == 0;
        for (var i = 0; i < bytes.Length; i++)
            if (bytes[i] != 0) return false;
        return true;
    }

    private static bool IsValidHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253) return false;
        if (IPAddress.TryParse(host, out _)) return false;
        var span = host.AsSpan();
        if (span[0] == '.' || span[^1] == '.') return false;
        if (span.IndexOf("..".AsSpan(), StringComparison.Ordinal) >= 0) return false;
        var hasDot = false;
        var labelLength = 0;
        foreach (var c in span)
        {
            if (c == '.')
            {
                if (labelLength is 0 or > 63) return false;
                labelLength = 0;
                hasDot = true;
                continue;
            }
            // هر کاراکتر برچسب باید حرف/رقم/'-'/'_' باشد (بدون Split و LINQ).
            if (!char.IsLetterOrDigit(c) && c != '-' && c != '_') return false;
            if (++labelLength > 63) return false;
        }
        if (labelLength == 0) return false;
        return hasDot;
    }

    private static bool ContainsSourceId(IReadOnlyList<string> ids, string id)
    {
        for (var i = 0; i < ids.Count; i++)
            if (string.Equals(ids[i], id, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private async Task<byte[]> FetchAsync(Uri target, ThreatFeedSource source, CancellationToken ct)
    {
        var authEnv = source.AuthEnvVar ?? (source.RequiresAuthKey ? ThreatFeedSources.AbuseChAuthKeyEnv : null);
        var authKey = authEnv is null ? null : Environment.GetEnvironmentVariable(authEnv);
        // برخی فیدهای کلیددار (mb-api.abuse.ch/v2/files/exports/<AUTH-KEY>/…) کلید را
        // در خود مسیر می‌خواهند. جای‌گذار فقط برای فید نیازمند کلید و فقط وقتی کلید
        // در محیط هست انجام می‌شود تا خطای «کلید تنظیم نشده» گمراه‌کننده نباشد.
        // Uri.AbsoluteUri جای‌گذار «{auth-key}» را به‌صورت «%7Bauth-key%7D» درصد-کدگذاری
        // برمی‌گرداند، پس هم شکل خام و هم شکل کدگذاری‌شده جای‌گذاری می‌شود.
        if (source.RequiresAuthKey && !string.IsNullOrWhiteSpace(authKey))
        {
            var escapedKey = Uri.EscapeDataString(authKey.Trim());
            var replaced = target.AbsoluteUri.Replace(ThreatFeedSources.AuthKeyPlaceholder, escapedKey, StringComparison.Ordinal)
                .Replace(Uri.EscapeDataString(ThreatFeedSources.AuthKeyPlaceholder), escapedKey, StringComparison.Ordinal);
            if (!string.Equals(replaced, target.AbsoluteUri, StringComparison.Ordinal))
                target = new Uri(replaced);
        }
        for (var hop = 0; ; hop++)
        {
            _policy.Validate(target);
            using var request = new HttpRequestMessage(HttpMethod.Get, target);
            request.Headers.TryAddWithoutValidation("User-Agent", "ClamAV/1.4.0 (Manticore-FeedUpdater/2.7)");
            if (source.RequiresAuthKey && !string.IsNullOrWhiteSpace(authKey))
                request.Headers.TryAddWithoutValidation(source.AuthHeader ?? "Auth-Key", authKey.Trim());
            HttpResponseMessage response;
            try
            {
                response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            }
            catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
            {
                // تایم‌اوت خود HttpClient (۳۰ ثانیه) — این فید کند است، نه لغو کاربر.
                throw new HttpRequestException("feed request timed out", ex);
            }
            using var _ = response;
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                var location = response.Headers.Location
                               ?? throw new HttpRequestException("feed returned a redirect without a location");
                if (hop >= 5) throw new HttpRequestException("feed redirected too many times");
                target = location.IsAbsoluteUri ? location : new Uri(target, location);
                continue;
            }
            if (!response.IsSuccessStatusCode)
                throw new HttpRequestException($"HTTP {(int)response.StatusCode}");
            var declared = response.Content.Headers.ContentLength;
            if (declared is > 0 && declared > MaxFeedBytes)
                throw new InvalidDataException($"feed payload exceeds {MaxFeedBytes} bytes");
            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var capacity = declared is > 0 ? (int)Math.Min(declared.Value, MaxFeedBytes) : 64 * 1024;
            using var buffer = new MemoryStream(capacity);
            // بافر موقت از ArrayPool (قبلاً هر فید ۱۶KB تازه تخصیص می‌یافت).
            var chunk = System.Buffers.ArrayPool<byte>.Shared.Rent(16 * 1024);
            try
            {
                int read;
                while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
                {
                    if (buffer.Length + read > MaxFeedBytes)
                        throw new InvalidDataException($"feed payload exceeds {MaxFeedBytes} bytes");
                    buffer.Write(chunk, 0, read);
                }
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(chunk);
            }
            return buffer.ToArray();
        }
    }

    private SignatureDatabase LoadDatabase(ManticoreEngine engine)
    {
        if (File.Exists(_dbPath))
        {
            try { return SignatureDatabase.LoadFromFile(_dbPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException) { }
        }
        var db = engine.Database;
        return new SignatureDatabase
        {
            Version = db.Version,
            UpdatedAt = db.UpdatedAt,
            Entries = new List<SignatureEntry>(db.Entries)
        };
    }

    private SignatureDatabase? LoadFeedCache()
    {
        if (!File.Exists(_cachePath)) return null;
        try { return SignatureDatabase.LoadFromFile(_cachePath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return null;
        }
    }

    private static List<SignatureEntry> MergeEntries(List<SignatureEntry> existing, IEnumerable<SignatureEntry> incoming)
    {
        var cache = new SignatureDatabase { Version = "feeds", Entries = new List<SignatureEntry>(existing) };
        return cache.Merge(incoming, "feeds").Entries;
    }

    private void SaveFeedCache(List<SignatureEntry> entries)
    {
        var cache = new SignatureDatabase { Version = "feeds", Entries = entries };
        if (_compactDb) AtomicWriteCompactDb(_cachePath, cache);
        else AtomicWrite(_cachePath, JsonSerializer.Serialize(cache, JsonOpts));
    }

    private ThreatIntelStore? LoadIntel()
    {
        if (!File.Exists(_intelPath)) return null;
        try
        {
            if (ThreatIntelCodec.IsCompactFile(_intelPath))
                return ThreatIntelCodec.LoadFile(_intelPath);
            return JsonSerializer.Deserialize<ThreatIntelStore>(File.ReadAllText(_intelPath), JsonOpts);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    private void SaveIntel(List<NetworkIndicator> network, List<KnownExploitedVulnerability> kev)
    {
        var store = new ThreatIntelStore
        {
            UpdatedAt = DateTime.UtcNow,
            Network = network,
            Vulnerabilities = kev
        };
        if (_compactIntel) ThreatIntelCodec.SaveFile(_intelPath, store);
        else AtomicWrite(_intelPath, JsonSerializer.Serialize(store, JsonOpts));
    }

    private static List<NetworkIndicator> MergeIndicators(IEnumerable<NetworkIndicator> existing, IEnumerable<NetworkIndicator> fetched)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<NetworkIndicator>();
        // دو حلقهٔ جدا به‌جای existing.Concat(fetched) (که یک enumerator و
        // بسته‌بندی اضافه می‌ساخت).
        foreach (var item in existing) { if (!AddIndicator(item)) break; }
        foreach (var item in fetched) { if (!AddIndicator(item)) break; }
        return result;

        bool AddIndicator(NetworkIndicator item)
        {
            if (result.Count >= MaxNetworkIndicators) return false;
            var value = item.Value?.Trim();
            if (string.IsNullOrEmpty(value)) return true;
            if (!seen.Add(item.Kind + ":" + value)) return true;
            result.Add(item with { Value = value });
            return true;
        }
    }

    private static List<KnownExploitedVulnerability> MergeVulnerabilities(
        IEnumerable<KnownExploitedVulnerability> existing, IEnumerable<KnownExploitedVulnerability> fetched)
    {
        var byCve = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var result = new List<KnownExploitedVulnerability>();
        foreach (var item in existing) AddVulnerability(item);
        foreach (var item in fetched) AddVulnerability(item);
        return result;

        void AddVulnerability(KnownExploitedVulnerability item)
        {
            var cve = item.Cve?.Trim();
            if (string.IsNullOrEmpty(cve)) return;
            if (!byCve.TryGetValue(cve, out var index))
            {
                byCve[cve] = result.Count;
                result.Add(item);
                return;
            }
            var current = result[index];
            var currentScore = (current.Severity.Length > 0 ? 1 : 0) + (current.Cwe.Length > 0 ? 1 : 0)
                               + (current.AttackVector.Length > 0 ? 1 : 0) + (current.RansomwareUse ? 1 : 0);
            var nextScore = (item.Severity.Length > 0 ? 1 : 0) + (item.Cwe.Length > 0 ? 1 : 0)
                            + (item.AttackVector.Length > 0 ? 1 : 0) + (item.RansomwareUse ? 1 : 0);
            if (nextScore > currentScore) result[index] = item;
        }
    }

    private static void AtomicWrite(string path, string content)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, content);
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>نوشتن اتمیک پایگاه امضا با قالب فشرده (همان مسیر .json).</summary>
    private static void AtomicWriteCompactDb(string path, SignatureDatabase db)
    {
        var tmp = path + ".tmp";
        CompactDb.Save(db, tmp);
        File.Move(tmp, path, overwrite: true);
    }

    private int _disposedFlag;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;
        if (_ownsHttp) _http.Dispose();
    }
}
