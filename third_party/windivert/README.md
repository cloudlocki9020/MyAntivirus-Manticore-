# WinDivert (بسته‌بندی‌شده برای لایهٔ فیلتر بسته‌ای)

فایل‌های این پوشه نسخهٔ رسمی **WinDivert 2.2.2 (x64)** هستند که از بستهٔ
`WinDivert-2.2.2-A.zip` (منبع رسمی: <https://reqrypt.org/windivert.html> /
<https://github.com/basil00/WinDivert/releases/tag/v2.2.2>) برداشته شده‌اند و
کنار `Manticore.exe` در بستهٔ نصب و پوشهٔ انتشار کپی می‌شوند.

| فایل | اندازه (بایت) | SHA-256 |
| --- | --- | --- |
| `WinDivert.dll` | 47616 | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `WinDivert64.sys` | 94144 | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |

**چرا این‌جا هستند:** `WinDivertSensor.Start` با
`DllImport("WinDivert.dll")` کار می‌کند و `WinDivertOpen` درایور
`WinDivert64.sys` را از کنار همان DLL بارگذاری می‌کند. پیش از این هیچ‌کدام از
این دو فایل در مخزن یا بستهٔ نصب نبودند، پس لایهٔ WinDivert همیشه با
`WinDivertOpen failed (is WinDivert.dll/WinDivert64.sys installed?)` خاموش
می‌ماند و فیلتر بسته‌ای (مسدودسازی دامنه/آدرس) عملاً کار نمی‌کرد.

**مجوز:** WinDivert دوگانه‌مجوز است: LGPL v3 یا GPL v2 (به انتخاب شما).
متن کامل مجوز در `LICENSE` همین پوشه است. فایل‌ها بدون تغییر توزیع می‌شوند.

**امضا:** `WinDivert64.sys` از بستهٔ رسمی WinDivert برداشته شده و امضای
دیجیتال منتشرکننده را دارد؛ بارگذاری درایور روی ویندوز به دسترسی Administrator
نیاز دارد (برنامه با `app.manifest` و `requireAdministrator` اجرا می‌شود).
