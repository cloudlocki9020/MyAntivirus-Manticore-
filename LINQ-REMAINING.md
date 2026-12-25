# نقاط LINQ باقی‌مانده در مخزن (اسکن واقعی)

روش اسکن: پیمایش تمام `*.cs` زیر `src/` (بدون `bin`/`obj`)، الگوی
`.(Select|Where|Any|All|ToList|ToDictionary|ToLookup|OrderBy|OrderByDescending|ThenBy|ThenByDescending|First|FirstOrDefault|Last|LastOrDefault|Single|SingleOrDefault|Cast|OfType|Distinct|Take|TakeWhile|Skip|SkipWhile|GroupBy|Aggregate|Union|Intersect|Except|Zip|Reverse|SequenceEqual|LongCount|ElementAt|DefaultIfEmpty|AsEnumerable|Prepend|Chunk)(`
و حذف خطوط کامنت. `string.Concat(...)` (که LINQ نیست) و `StringBuilder.Append` هم حذف شدند.

**جمع: ۱۲۱ نقطه در ۴۴ فایل** (پیش از این دور: ۱۶۵ نقطه در Core/Realtime/Firewall فقط).

| عملگر | تعداد |
|---|---|
| `.Any()` | ۲۹ |
| `.Select()` | ۱۸ |
| `.ToList()` | ۱۸ |
| `.SequenceEqual()` | ۱۳ |
| `.Where()` | ۱۲ |
| `.All()` | ۱۰ |
| `.Take()` | ۹ |
| `.Skip()` | ۵ |
| `.FirstOrDefault()` | ۳ |
| `.Distinct()` | ۳ |
| `.OrderByDescending()` / `.OrderBy()` / `.ThenByDescending()` | ۲ / ۱ / ۱ |
| `.ToDictionary()` / `.First()` | ۱ / ۱ |

## فهرست کامل (فایل → خطوط)

| # | فایل | تعداد | خطوط |
|---|---|---|---|
| ۱ | `src/Manticore.Update/OpenThreatImporter.cs` | ۹ | ۳۹۴، ۷۰۲، ۷۹۳، ۹۵۵(×۲)، ۱۲۴۹، ۱۳۰۳، ۱۳۶۰، ۱۴۱۳، ۱۷۸۴ |
| ۲ | `src/Manticore.Core/Settings/ManticoreSettings.cs` | ۸ | ۱۰۲–۱۰۵، ۱۰۸–۱۱۱ |
| ۳ | `src/Manticore.Core/Signatures/YaraLite.cs` | ۷ | ۷۱، ۸۰، ۲۳۶، ۳۰۶، ۵۹۱، ۵۹۹، ۷۳۸ |
| ۴ | `src/Manticore.App/MainWindow.Quarantine.cs` | ۶ | ۱۲۳، ۱۳۰، ۱۳۳، ۱۵۹، ۲۰۶، ۲۷۵ |
| ۵ | `src/Manticore.Core/Diagnostics/StartupDfa.cs` | ۶ | ۵۰، ۵۸، ۵۹، ۷۷، ۷۸، ۸۰ |
| ۶ | `src/Manticore.Core/Engines/Consensus.cs` | ۶ | ۶۸، ۷۶، ۸۲، ۹۰، ۹۳، ۹۶ |
| ۷ | `src/Manticore.Core/Detection/DocumentAnalyzer.cs` | ۵ | ۳۶۱، ۳۶۵، ۳۶۷، ۳۷۵، ۳۸۰ |
| ۸ | `src/Manticore.Core/Detection/StaticDeepAnalyzer.cs` | ۵ | ۷۴، ۱۲۱، ۱۵۱، ۱۹۴، ۲۷۶ |
| ۹ | `src/Manticore.Core/Quarantine/QuarantineManager.cs` | ۵ | ۱۸۹، ۲۲۹، ۳۰۹، ۳۸۴، ۴۰۰ |
| ۱۰ | `src/Manticore.Core/Signatures/PeAnalyzer.cs` | ۵ | ۱۰۹، 113، ۱۷۴، ۱۷۶، ۲۰۳ |
| ۱۱ | `src/Manticore.Core/Signatures/SignatureDatabase.cs` | ۵ | ۳۴۱–۳۴۳، ۶۳۵، ۶۵۰ |
| ۱۲ | `src/Manticore.Core/Detection/PhishingDetector.cs` | ۴ | ۱۴۶، ۱۵۲، ۲۲۹، ۲۴۳ |
| ۱۳ | `src/Manticore.App/MainWindow.Firewall.cs` | ۳ | ۵۲، ۵۸، ۶۷ |
| ۱۴ | `src/Manticore.Core/Detection/ScriptDeobfuscator.cs` | ۳ | ۹۷، ۱۰۰، ۱۴۴ |
| ۱۵ | `src/Manticore.Core/Engines/VirusTotalEngine.cs` | ۳ | ۱۱۱، ۱۴۹، ۱۷۹ |
| ۱۶ | `src/Manticore.Firewall/StatefulPacketFilter.cs` | ۳ | ۶۰، ۶۱، ۶۵ |
| ۱۷ | `src/Manticore.App/MainWindow.StateFormatting.cs` | ۲ | ۴۷، ۵۲ |
| ۱۸ | `src/Manticore.Core/Detection/WormHeuristics.cs` | ۲ | ۶۳، ۶۶ |
| ۱۹ | `src/Manticore.Core/Signatures/CompactDb.cs` | ۲ | ۳۷، ۱۳۰ |
| ۲۰ | `src/Manticore.Core/Signatures/FuzzyHash.cs` | ۲ | ۴۱، ۷۷ |
| ۲۱ | `src/Manticore.Core/ThreatManagement/NetworkDoctorService.cs` | ۲ | ۱۲۱، ۳۶۴ |
| ۲۲ | `src/Manticore.Core/ThreatManagement/ThreatManager.cs` | ۲ | ۳۴، ۳۳۵ |
| ۲۳ | `src/Manticore.Firewall/SmartFirewall.cs` | ۲ | ۲۸۴، ۳۳۲ |
| ۲۴ | `src/Manticore.Realtime/AdvancedProtectionHost.cs` | ۲ | ۱۹۸، ۳۳۰ |
| ۲۵ | `src/Manticore.Update/SignatureUpdateService.cs` | ۲ | ۱۳۲، ۳۱۱ |
| ۲۶ | `src/Manticore.Update/ThreatFeedUpdater.cs` | ۲ | ۴۲۲، ۵۶۵ |
| ۲۷ | `src/Manticore.App/MainWindow.DeepCheck.cs` | ۱ | ۲۲۰ |
| ۲۸ | `src/Manticore.App/MainWindow.Threats.cs` | ۱ | ۲۵۲ |
| ۲۹ | `src/Manticore.App/MainWindow.Updates.cs` | ۱ | ۹۵ |
| ۳۰ | `src/Manticore.Cli/Program.cs` | ۱ | ۳۰۶ |
| ۳۱ | `src/Manticore.Core/Detection/CveExploitScanner.cs` | ۱ | ۹۹ |
| ۳۲ | `src/Manticore.Core/Detection/HeuristicClassifier.cs` | ۱ | ۷۱ |
| ۳۳ | `src/Manticore.Core/Detection/MemoryAnalyzer.cs` | ۱ | ۱۳۶ |
| ۳۴ | `src/Manticore.Core/Detection/PenetrationSelfTest.cs` | ۱ | ۴۴ |
| ۳۵ | `src/Manticore.Core/Detection/ProcessSuspicion.cs` | ۱ | ۴۰ |
| ۳۶ | `src/Manticore.Core/Detection/QuarantineSignatureMemory.cs` | ۱ | ۴۴ |
| ۳۷ | `src/Manticore.Core/ManticoreEngine.cs` | ۱ | ۵۷۴ |
| ۳۸ | `src/Manticore.Core/Signatures/PeKeylogger.cs` | ۱ | ۳۵ |
| ۳۹ | `src/Manticore.Core/ThreatManagement/VulnerabilityPostureAnalyzer.cs` | ۱ | ۴۲۳ |
| ۴۰ | `src/Manticore.Firewall/Packets/DeepPacketInspector.cs` | ۱ | ۱۴۲ |
| ۴۱ | `src/Manticore.Firewall/WinDivert/WinDivertFilterBuilder.cs` | ۱ | ۵۱ |
| ۴۲ | `src/Manticore.Realtime/EdrSelfDefense.cs` | ۱ | ۴۸ |
| ۴۳ | `src/Manticore.Realtime/Etw/EtwSession.cs` | ۱ | ۴۰ |
| ۴۴ | `src/Manticore.Realtime/ThreatResponseExecutor.cs` | ۱ | ۴۳ |

## دسته‌بندی از نظر اهمیت

**گرم (مسیر داغ اسکن/فایروال — اولویت بعدی):**
- `SignatureDatabase.cs` ۳۴۱–۳۴۳: `OrderByDescending(...).ThenByDescending(...).ToList()` در مرتب‌سازی
  نتایج قواعد — هر اسکن آلوده اجرا می‌شود.
- `YaraLite.cs` ۷۱/۸۰/۵۹۱/۵۹۹/۷۳۸: `SequenceEqual` روی `ReadOnlySpan` — این‌ها LINQ نیستند
  (`MemoryExtensions.SequenceEqual`) و باید از فهرست حذف شوند؛ فقط ۲۳۶ و ۳۰۶ واقعاً LINQ هستند.
- `StatefulPacketFilter.cs` ۶۰–۶۵: سه getter که هر بار `ToList()` می‌سازند (در تیک‌های UI).
- `ThreatManager.cs` ۳۴: `_responses.ToList()` در هر خواندن property.

**متوسط:** `Consensus.cs`، `DocumentAnalyzer.cs`، `StaticDeepAnalyzer.cs`، `PeAnalyzer.cs`،
`PhishingDetector.cs`، `MainWindow.Quarantine.cs`، `MainWindow.StateFormatting.cs`.

**کم‌اهمیت:** بقیه (مسیرهای راه‌اندازی، ایمپورترها، فایل‌های یک‌بارمصرف).

## نکتهٔ دقت

`SequenceEqual` روی `Span`/`ReadOnlySpan` متد نمونه‌ی `MemoryExtensions` است نه LINQ؛ اگر فقط
LINQ واقعی را بشماریم تعداد به **۱۱۸ نقطه در ۴۴ فایل** کاهش می‌یابد. همچنین
`string.Concat(...)` در `CveExploitScanner.cs:107`، `WfpRuleBuilder.cs:116`،
`NetworkConnectionBehaviorMonitor.cs:74` و `ThreatFeedUpdater.cs:742` هم LINQ نیست.
