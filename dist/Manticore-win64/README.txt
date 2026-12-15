Manticore Security Suite 1.0 — Windows x64
==========================================

نصب (فارسی)
------------
۱. کل پوشه را از ZIP خارج کنید (اگر ZIP را از اینترنت گرفته‌اید، راست‌کلیک → Properties → Unblock).
۲. روی Install.cmd دوبار کلیک کنید. برنامه در
   %LOCALAPPDATA%\Programs\Manticore نصب می‌شود و میان‌بر روی Desktop و Start Menu ساخته می‌شود.
۳. یا بدون نصب، مستقیم Manticore.exe را اجرا کنید (نسخهٔ Portable).

نکته‌ها:
- به .NET نیازی نیست؛ همهٔ فایل‌های لازم داخل بسته هستند.
- فایل اجرایی امضای دیجیتال ندارد؛ در اولین اجرا Windows SmartScreen ممکن است هشدار بدهد:
  More info → Run anyway.
- ویندوز ۱۰ یا ۱۱ (۶۴ بیتی) لازم است. برای ویندوز ۷/۸ پشتیبانی وجود ندارد.
- داده امضاها در پوشهٔ data کنار Manticore.exe قرار دارد؛ آن را جابه‌جا نکنید.
- اگر برنامه اجرا نشد: Diagnostics.cmd را دوبار کلیک کنید؛ فایل
  Manticore-diagnostics.txt روی Desktop ساخته می‌شود، آن را برای پشتیبانی بفرستید.

خط فرمان (CLI)
--------------
پوشهٔ cli را باز کنید یا از cmd اجرا کنید:
  cli\manticore.exe scan C:\Users\you\Downloads
  cli\manticore.exe scan C:\path --full --quarantine
  cli\manticore.exe monitor
  cli\manticore.exe quarantine list
  cli\manticore.exe update <folder-or-url>
  cli\manticore.exe firewall on

English
-------
1. Extract the whole folder (right-click the ZIP → Properties → Unblock first).
2. Double-click Install.cmd — it installs to
   %LOCALAPPDATA%\Programs\Manticore and creates Desktop + Start Menu shortcuts.
3. Or run Manticore.exe directly (portable, no install needed).

Notes:
- No .NET installation required; the runtime is bundled.
- The executable is unsigned, so SmartScreen may warn on first run:
  More info → Run anyway.
- Windows 10/11 x64 only.
- Signature data lives in the data folder next to Manticore.exe; keep it in place.
- If the app will not start: double-click Diagnostics.cmd; it writes
  Manticore-diagnostics.txt to your Desktop — send that file for support.

CLI:
  cli\manticore.exe scan <path> [--quick|--full] [--quarantine]
  cli\manticore.exe monitor
  cli\manticore.exe quarantine list | restore <id> | delete <id>
  cli\manticore.exe update <source-folder-or-url>
  cli\manticore.exe firewall status|on|off|secure|block <exe>

Uninstall: delete %LOCALAPPDATA%\Programs\Manticore and the two shortcuts.
