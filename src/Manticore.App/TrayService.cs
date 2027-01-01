using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Reflection;
using System.Windows.Forms;

namespace Manticore.App;

/// <summary>
/// Notification-area presence: the Manticore mark beside the clock, a dark
/// readable menu with a status header, and a balloon the first time it appears
/// so people know the app is still watching after they close the window.
/// </summary>
public sealed class TrayService : IDisposable
{
    private readonly NotifyIcon _notify;
    private readonly ContextMenuStrip _menu;
    private readonly TrayStatusHeader _header;
    private readonly ToolStripMenuItem _protectionItem;
    private readonly ToolStripMenuItem _openItem;
    private readonly ToolStripMenuItem _quickItem;
    private readonly ToolStripMenuItem _fullItem;
    private readonly ToolStripMenuItem _quarantineItem;
    private readonly ToolStripMenuItem _updateItem;
    private readonly ToolStripMenuItem _settingsItem;
    private readonly ToolStripMenuItem _aboutItem;
    private readonly ToolStripMenuItem _exitItem;
    private readonly Font _baseFont = new("Segoe UI", 10.25f);
    private readonly Font _boldFont = new("Segoe UI Semibold", 10.25f);
    private bool _protectionOn = true;
    private bool _announced;
    private bool _disposed;

    public event Action? OpenRequested;
    public event Action? QuickScanRequested;
    public event Action? FullScanRequested;
    public event Action? ToggleProtectionRequested;
    public event Action? QuarantineRequested;
    public event Action? UpdateRequested;
    public event Action? SettingsRequested;
    public event Action? ExitRequested;

    public TrayService()
    {
        _header = new TrayStatusHeader
        {
            TitleText = "Manticore Security",
            VersionText = "v" + ReadVersion(),
        };
        _header.Click += (_, _) => OpenRequested?.Invoke();

        _protectionItem = Item(string.Empty, TrayGlyph.Pause(), () => ToggleProtectionRequested?.Invoke(), bold: true);
        _openItem = Item(string.Empty, TrayGlyph.Shield(), () => OpenRequested?.Invoke(), bold: true);
        _quickItem = Item(string.Empty, TrayGlyph.Search(), () => QuickScanRequested?.Invoke());
        _fullItem = Item(string.Empty, TrayGlyph.Rings(), () => FullScanRequested?.Invoke());
        _quarantineItem = Item(string.Empty, TrayGlyph.Box(), () => QuarantineRequested?.Invoke());
        _updateItem = Item(string.Empty, TrayGlyph.Update(), () => UpdateRequested?.Invoke());
        _settingsItem = Item(string.Empty, TrayGlyph.Settings(), () => SettingsRequested?.Invoke());
        _aboutItem = Item(string.Empty, TrayGlyph.Info(), ShowAbout);
        _exitItem = Item(string.Empty, TrayGlyph.Power(), () => ExitRequested?.Invoke());

        _menu = new ContextMenuStrip
        {
            Renderer = new DarkMenuRenderer(),
            ShowImageMargin = true,
            ShowCheckMargin = false,
            Font = _baseFont,
            ImageScalingSize = new Size(18, 18),
            Padding = new Padding(4, 4, 4, 6),
            MinimumSize = new Size(304, 0),
            DropShadowEnabled = true,
            AutoClose = true,
        };
        _menu.Opening += (_, _) =>
        {
            var width = Math.Max(288, _menu.Width - _menu.Padding.Horizontal);
            if (_header.Width != width) _header.Width = width;
        };
        _menu.Items.AddRange(new ToolStripItem[]
        {
            _header,
            new ToolStripSeparator(),
            _openItem,
            _quickItem,
            _fullItem,
            new ToolStripSeparator(),
            _protectionItem,
            _quarantineItem,
            _updateItem,
            _settingsItem,
            new ToolStripSeparator(),
            _aboutItem,
            _exitItem,
        });

        _notify = new NotifyIcon
        {
            Icon = BrandIcon.Load(),
            ContextMenuStrip = _menu,
            Visible = true,
        };
        ApplyLanguage();
        _notify.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left) OpenRequested?.Invoke();
        };
        _notify.DoubleClick += (_, _) => OpenRequested?.Invoke();
    }

    private ToolStripMenuItem Item(string text, Image image, Action action, bool bold = false)
    {
        var item = new ToolStripMenuItem(text, image)
        {
            Font = bold ? _boldFont : _baseFont,
            Padding = new Padding(6, 8, 6, 8),
            ImageScaling = ToolStripItemImageScaling.None,
        };
        item.Click += (_, _) => action();
        return item;
    }

    private static string ReadVersion()
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version;
        return version is null ? "1.0.0" : $"{version.Major}.{version.Minor}.{Math.Max(0, version.Build)}";
    }

    public void ApplyLanguage()
    {
        var rtl = !Loc.IsEnglish;
        _menu.RightToLeft = rtl ? RightToLeft.Yes : RightToLeft.No;
        _header.Rtl = rtl;
        _openItem.Text = Loc.T("باز کردن Manticore", "Open Manticore");
        _quickItem.Text = Loc.T("اسکن سریع", "Quick scan");
        _fullItem.Text = Loc.T("اسکن کامل", "Full scan");
        _quarantineItem.Text = Loc.T("قرنطینه", "Quarantine");
        _updateItem.Text = Loc.T("به‌روزرسانی امضاها", "Update signatures");
        _settingsItem.Text = Loc.T("تنظیمات", "Settings");
        _aboutItem.Text = Loc.T("دربارهٔ Manticore", "About Manticore");
        _exitItem.Text = Loc.T("خروج از Manticore", "Exit Manticore");
        SetProtection(_protectionOn);
    }

    public void SetProtection(bool on)
    {
        _protectionOn = on;
        _protectionItem.Text = on
            ? Loc.T("توقف محافظت لحظه‌ای", "Pause real-time protection")
            : Loc.T("ازسرگیری محافظت لحظه‌ای", "Resume real-time protection");
        _protectionItem.Image = on ? TrayGlyph.Pause() : TrayGlyph.Play();
        _header.Protected = on;
        _header.StatusText = on
            ? Loc.T("محافظت‌شده · محافظت لحظه‌ای روشن", "Protected · Real-time protection on")
            : Loc.T("در خطر · محافظت لحظه‌ای خاموش", "At risk · Real-time protection off");
        _notify.Text = on
            ? Loc.T("Manticore — محافظت روشن", "Manticore — protection on")
            : Loc.T("Manticore — محافظت خاموش", "Manticore — protection off");
        _header.Invalidate();
    }

    /// <summary>First-run balloon: says what the icon is and what it can do.</summary>
    public void Announce()
    {
        if (_announced) return;
        _announced = true;
        _notify.BalloonTipTitle = Loc.T("Manticore از این رایانه محافظت می‌کند", "Manticore is protecting this PC");
        _notify.BalloonTipText = Loc.T("برای اسکن سریع، قرنطینه یا توقف محافظت روی سپر راست‌کلیک کنید.",
            "Right-click the shield to quick scan, open quarantine or pause protection.");
        _notify.BalloonTipIcon = ToolTipIcon.None;
        _notify.ShowBalloonTip(5000);
    }

    /// <summary>
    /// هشدار خطای یک لایهٔ حفاظتی (مثلاً WinDivert یا بازرسی TLS بالا نیامد).
    /// بالن خطا نمایش داده می‌شود تا کاربر بدون باز کردن پنجره بفهمد بخشی از
    /// محافظت غیرفعال است. متن طولانی کوتاه می‌شود چون بالن جای کمی دارد.
    /// </summary>
    public void ShowLayerWarning(string message)
    {
        if (_disposed || string.IsNullOrWhiteSpace(message)) return;
        var text = message.Trim();
        if (text.Length > 200) text = text.Substring(0, 197) + "…";
        _notify.BalloonTipTitle = Loc.T("یک لایهٔ حفاظتی غیرفعال است", "A protection layer is not active");
        _notify.BalloonTipText = text;
        _notify.BalloonTipIcon = ToolTipIcon.Warning;
        _notify.ShowBalloonTip(6000);
    }

    /// <summary>Shown the first time the window is closed, so it does not look like an exit.</summary>
    public void AnnounceMinimisedToTray()
    {
        _notify.BalloonTipTitle = Loc.T("هنوز در نوار اعلان‌ها در حال اجراست", "Still running in the notification area");
        _notify.BalloonTipText = Loc.T("Manticore همچنان مراقب است. برای باز کردن یا خروج روی سپر راست‌کلیک کنید.",
            "Manticore is still watching. Right-click the shield to reopen or exit.");
        _notify.BalloonTipIcon = ToolTipIcon.None;
        _notify.ShowBalloonTip(4000);
    }

    private void ShowAbout()
    {
        var app = System.Windows.Application.Current;
        if (app is null) return;
        app.Dispatcher.BeginInvoke(new Action(() =>
        {
            var about = new AboutWindow(_protectionOn, openUpdates: () => UpdateRequested?.Invoke());
            // بدون LINQ: نخستین پنجرهٔ قابل‌مشاهده (به‌جز پنجرهٔ About) مالک می‌شود.
            System.Windows.Window? owner = null;
            foreach (System.Windows.Window window in app.Windows)
            {
                if (ReferenceEquals(window, about) || !window.IsVisible) continue;
                owner = window;
                break;
            }
            if (owner is not null) about.Owner = owner;
            about.ShowDialog();
        }));
    }

    public void Dispose()
    {
        // Dispose ممکن است از دو مسیر (منوی خروج و رویداد OnExit) صدا زده شود؛
        // بار دوم نباید روی اشیای آزادشده دوباره Dispose کند.
        if (_disposed) return;
        _disposed = true;
        _notify.Visible = false;
        _notify.Dispose();
        _menu.Dispose();
        _baseFont.Dispose();
        _boldFont.Dispose();
    }
}

/// <summary>Status card at the top of the tray menu, painted by hand for full control.</summary>
internal sealed class TrayStatusHeader : ToolStripMenuItem
{
    private static readonly Color CardFill = Color.FromArgb(0x1A, 0x26, 0x32);
    private static readonly Color CardEdge = Color.FromArgb(0x2C, 0x3D, 0x4E);
    private static readonly Color TitleInk = Color.FromArgb(0xF3, 0xF7, 0xFA);
    private static readonly Color VersionInk = Color.FromArgb(0x9F, 0xB3, 0xC6);
    private static readonly Color OnInk = Color.FromArgb(0xBD, 0xF0, 0xDC);
    private static readonly Color OffInk = Color.FromArgb(0xFF, 0xB8, 0xB8);
    private static readonly Color OnDot = Color.FromArgb(0x3C, 0xCF, 0xA3);
    private static readonly Color OffDot = Color.FromArgb(0xFF, 0x6B, 0x6B);

    // قلم‌های سرصفحه یک بار ساخته می‌شوند: OnPaint در هر بازشدن منو و هر تغییر وضعیت
    // سه شیء Font تازه می‌ساخت و آن‌ها را دور می‌ریخت (GDI handle churn).
    private static readonly Font TitleFont = new("Segoe UI Semibold", 11.5f);
    private static readonly Font VersionFont = new("Segoe UI", 8.5f);
    private static readonly Font StatusFont = new("Segoe UI", 9f);

    public bool Protected { get; set; } = true;
    public string TitleText { get; set; } = "Manticore Security";
    public string StatusText { get; set; } = string.Empty;
    public string VersionText { get; set; } = string.Empty;
    public bool Rtl { get; set; }

    public TrayStatusHeader()
    {
        AutoSize = false;
        Height = 80;
        Width = 296;
        Margin = Padding.Empty;
        Padding = Padding.Empty;
        DisplayStyle = ToolStripItemDisplayStyle.None;
        Text = string.Empty;
        ToolTipText = string.Empty;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        var card = new Rectangle(8, 6, Math.Max(10, Width - 16), Math.Max(10, Height - 12));
        using (var path = TrayGlyph.RoundedRect(card.X, card.Y, card.Width, card.Height, 10))
        {
            using var fill = new SolidBrush(CardFill);
            g.FillPath(fill, path);
            using var edge = new Pen(CardEdge, 1f);
            g.DrawPath(edge, path);
        }

        const int pad = 14;
        const int iconSize = 22;
        var iconX = Rtl ? card.Right - pad - iconSize : card.Left + pad;
        var iconY = card.Top + 13;
        using (var shield = TrayGlyph.Shield())
            g.DrawImage(shield, iconX, iconY, iconSize, iconSize);

        var textLeft = Rtl ? card.Left + pad : iconX + iconSize + 10;
        var textRight = Rtl ? iconX - 10 : card.Right - pad;
        const int versionWidth = 54;
        var titleLeft = Rtl ? textLeft + versionWidth : textLeft;
        var titleRight = Rtl ? textRight : textRight - versionWidth;
        var titleRect = new Rectangle(titleLeft, card.Top + 10, Math.Max(10, titleRight - titleLeft), 24);
        var titleFlags = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding |
                         (Rtl ? TextFormatFlags.Right : TextFormatFlags.Left);
        TextRenderer.DrawText(g, TitleText, TitleFont, titleRect, TitleInk, titleFlags);

        var versionRect = new Rectangle(
            Rtl ? card.Left + pad : card.Right - pad - versionWidth,
            card.Top + 13,
            versionWidth,
            20);
        var versionFlags = TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding |
                           (Rtl ? TextFormatFlags.Left : TextFormatFlags.Right);
        TextRenderer.DrawText(g, VersionText, VersionFont, versionRect, VersionInk, versionFlags);

        const int dotSize = 8;
        var dotX = Rtl ? textRight - dotSize : textLeft;
        var dotY = card.Top + 45;
        using (var dot = new SolidBrush(Protected ? OnDot : OffDot))
            g.FillEllipse(dot, dotX, dotY, dotSize, dotSize);

        var statusRect = Rtl
            ? new Rectangle(textLeft, card.Top + 38, Math.Max(10, textRight - textLeft - dotSize - 6), 22)
            : new Rectangle(textLeft + dotSize + 6, card.Top + 38, Math.Max(10, textRight - textLeft - dotSize - 6), 22);
        TextRenderer.DrawText(g, StatusText, StatusFont, statusRect,
            Protected ? OnInk : OffInk, titleFlags);
    }
}

/// <summary>Small hand-drawn 18px marks so the menu needs no icon font or image files.</summary>
internal static class TrayGlyph
{
    private const int S = 18;
    private static readonly Color Accent = Color.FromArgb(0x3C, 0xCF, 0xA3);
    private static readonly Color Muted = Color.FromArgb(0xD5, 0xDE, 0xE8);

    private static Bitmap Make(Color color, Action<Graphics, Pen, SolidBrush> draw)
    {
        var bmp = new Bitmap(S, S, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);
        using var pen = new Pen(color, 1.5f)
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round,
        };
        using var brush = new SolidBrush(color);
        draw(g, pen, brush);
        return bmp;
    }

    // آیکون‌های منو فقط یک بار رندر می‌شوند؛ قبلاً هر Item() و هر SetProtection()
    // یک Bitmap تازه (با Graphics و Pen) می‌ساخت و آن‌ها هرگز آزاد نمی‌شدند.
    private static readonly Lazy<Bitmap> ShieldIcon = new(() => ShieldCore());
    private static readonly Lazy<Bitmap> SearchIcon = new(() => SearchCore());
    private static readonly Lazy<Bitmap> RingsIcon = new(() => RingsCore());
    private static readonly Lazy<Bitmap> BoxIcon = new(() => BoxCore());
    private static readonly Lazy<Bitmap> UpdateIcon = new(() => UpdateCore());
    private static readonly Lazy<Bitmap> SettingsIcon = new(() => SettingsCore());
    private static readonly Lazy<Bitmap> InfoIcon = new(() => InfoCore());
    private static readonly Lazy<Bitmap> PowerIcon = new(() => PowerCore());
    private static readonly Lazy<Bitmap> PauseIcon = new(() => PauseCore());
    private static readonly Lazy<Bitmap> PlayIcon = new(() => PlayCore());

    public static Bitmap Shield() => ShieldIcon.Value;
    public static Bitmap Search() => SearchIcon.Value;
    public static Bitmap Rings() => RingsIcon.Value;
    public static Bitmap Box() => BoxIcon.Value;
    public static Bitmap Update() => UpdateIcon.Value;
    public static Bitmap Settings() => SettingsIcon.Value;
    public static Bitmap Info() => InfoIcon.Value;
    public static Bitmap Power() => PowerIcon.Value;
    public static Bitmap Pause() => PauseIcon.Value;
    public static Bitmap Play() => PlayIcon.Value;

    private static Bitmap ShieldCore() => Make(Accent, (g, pen, brush) =>
    {
        using var path = new GraphicsPath();
        path.AddPolygon(new[]
        {
            new PointF(9, 2), new PointF(15, 4.4f), new PointF(15, 8.6f),
            new PointF(9, 16), new PointF(3, 8.6f), new PointF(3, 4.4f),
        });
        g.DrawPath(pen, path);
        g.DrawLines(pen, new[]
        {
            new PointF(6.3f, 8.6f), new PointF(8.2f, 10.8f), new PointF(11.9f, 6.4f),
        });
    });

    private static Bitmap SearchCore() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawEllipse(pen, 2.8f, 2.8f, 8.6f, 8.6f);
        g.DrawLine(pen, 11.4f, 11.4f, 15.4f, 15.4f);
    });

    private static Bitmap RingsCore() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawEllipse(pen, 2.2f, 2.2f, 13.6f, 13.6f);
        g.DrawEllipse(pen, 6.2f, 6.2f, 5.6f, 5.6f);
        g.FillEllipse(brush, 7.9f, 7.9f, 2.2f, 2.2f);
    });

    private static Bitmap BoxCore() => Make(Muted, (g, pen, brush) =>
    {
        using var path = RoundedRect(2.6f, 4.6f, 12.8f, 10.8f, 2.4f);
        g.DrawPath(pen, path);
        g.DrawLine(pen, 2.6f, 8f, 15.4f, 8f);
        g.DrawLine(pen, 7.6f, 10.6f, 10.4f, 10.6f);
    });

    private static Bitmap UpdateCore() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawArc(pen, 2.4f, 2.4f, 13.2f, 13.2f, -60f, 285f);
        g.DrawLines(pen, new[]
        {
            new PointF(11.6f, 2.2f), new PointF(14.6f, 5.4f), new PointF(10.4f, 6.6f),
        });
    });

    private static Bitmap SettingsCore() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawLine(pen, 2.4f, 4.8f, 15.6f, 4.8f);
        g.DrawLine(pen, 2.4f, 9f, 15.6f, 9f);
        g.DrawLine(pen, 2.4f, 13.2f, 15.6f, 13.2f);
        g.FillEllipse(brush, 5.1f, 2.7f, 4.2f, 4.2f);
        g.FillEllipse(brush, 9.3f, 6.9f, 4.2f, 4.2f);
        g.FillEllipse(brush, 4.4f, 11.1f, 4.2f, 4.2f);
    });

    private static Bitmap InfoCore() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawEllipse(pen, 2.2f, 2.2f, 13.6f, 13.6f);
        g.DrawLine(pen, 9f, 8.2f, 9f, 12.6f);
        g.FillEllipse(brush, 7.9f, 5f, 2.2f, 2.2f);
    });

    private static Bitmap PowerCore() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawArc(pen, 3.4f, 3.6f, 11.2f, 11.2f, -55f, 290f);
        g.DrawLine(pen, 9f, 1.8f, 9f, 8.2f);
    });

    private static Bitmap PauseCore() => Make(Accent, (g, pen, brush) =>
    {
        g.FillRectangle(brush, 5.2f, 3.4f, 2.8f, 11.2f);
        g.FillRectangle(brush, 10f, 3.4f, 2.8f, 11.2f);
    });

    private static Bitmap PlayCore() => Make(Accent, (g, pen, brush) =>
        g.FillPolygon(brush, new[]
        {
            new PointF(5.6f, 3f), new PointF(14.4f, 9f), new PointF(5.6f, 15f),
        }));

    internal static GraphicsPath RoundedRect(float x, float y, float w, float h, float r)
    {
        var path = new GraphicsPath();
        path.AddArc(x, y, r * 2, r * 2, 180, 90);
        path.AddArc(x + w - r * 2, y, r * 2, r * 2, 270, 90);
        path.AddArc(x + w - r * 2, y + h - r * 2, r * 2, r * 2, 0, 90);
        path.AddArc(x, y + h - r * 2, r * 2, r * 2, 90, 90);
        path.CloseFigure();
        return path;
    }
}

/// <summary>Dark dropdown with high-contrast text, rounded hover and clear separators.</summary>
internal sealed class DarkMenuRenderer : ToolStripProfessionalRenderer
{
    private static readonly Color Surface = Color.FromArgb(0x12, 0x19, 0x22);
    private static readonly Color Border = Color.FromArgb(0x2B, 0x38, 0x48);
    private static readonly Color Hover = Color.FromArgb(0x22, 0x32, 0x44);
    private static readonly Color HoverEdge = Color.FromArgb(0x33, 0x47, 0x5B);
    private static readonly Color Accent = Color.FromArgb(0x3C, 0xCF, 0xA3);
    private static readonly Color Text = Color.FromArgb(0xEC, 0xF1, 0xF6);
    private static readonly Color DisabledText = Color.FromArgb(0xA6, 0xB6, 0xC6);
    private static readonly Color Separator = Color.FromArgb(0x26, 0x32, 0x40);

    public DarkMenuRenderer() : base(new DarkColors()) => RoundedEdges = false;

    // قلم‌ها و براش‌های ثابت: هر بازشدن منو و هر hover ده‌ها SolidBrush/Pen تازه
    // می‌ساخت و آن‌ها را دور می‌ریخت؛ با کش کردن، رسم منو بی‌تخصیص است.
    private static readonly SolidBrush SurfaceBrush = new(Surface);
    private static readonly SolidBrush HoverBrush = new(Hover);
    private static readonly SolidBrush AccentBrush = new(Accent);
    private static readonly Pen BorderPen = new(Border);
    private static readonly Pen HoverEdgePen = new(HoverEdge);
    private static readonly Pen SeparatorPen = new(Separator);

    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
    {
        e.Graphics.FillRectangle(SurfaceBrush, e.AffectedBounds);
    }

    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    {
        var bounds = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
        e.Graphics.DrawRectangle(BorderPen, bounds);
    }

    protected override void OnRenderImageMargin(ToolStripRenderEventArgs e)
    {
        e.Graphics.FillRectangle(SurfaceBrush, e.AffectedBounds);
    }

    protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
    {
        if (e.Item is TrayStatusHeader) return;
        if (!e.Item.Selected || !e.Item.Enabled) return;
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var rect = new Rectangle(5, 1, Math.Max(4, e.Item.Width - 10), Math.Max(4, e.Item.Height - 2));
        using var path = TrayGlyph.RoundedRect(rect.X, rect.Y, rect.Width, rect.Height, 7);
        g.FillPath(HoverBrush, path);
        g.DrawPath(HoverEdgePen, path);
        var rtl = e.ToolStrip?.RightToLeft == RightToLeft.Yes;
        var bar = new Rectangle(rtl ? rect.Right - 4 : rect.Left + 1, rect.Top + 6, 3, rect.Height - 12);
        g.FillRectangle(AccentBrush, bar);
    }

    protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
    {
        e.Graphics.FillRectangle(SurfaceBrush, e.Item.ContentRectangle);
        var y = e.Item.Height / 2;
        e.Graphics.DrawLine(SeparatorPen, 12, y, e.Item.Width - 12, y);
    }

    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        if (e.Item is TrayStatusHeader) return;
        e.TextColor = !e.Item.Enabled
            ? DisabledText
            : e.Item.Selected ? Color.White : Text;
        base.OnRenderItemText(e);
    }
}

internal sealed class DarkColors : ProfessionalColorTable
{
    private static readonly Color Surface = Color.FromArgb(0x12, 0x19, 0x22);

    public override Color ToolStripDropDownBackground => Surface;
    public override Color ImageMarginGradientBegin => Surface;
    public override Color ImageMarginGradientMiddle => Surface;
    public override Color ImageMarginGradientEnd => Surface;
    public override Color MenuItemSelected => Color.FromArgb(0x22, 0x32, 0x44);
    public override Color MenuItemSelectedGradientBegin => Color.FromArgb(0x22, 0x32, 0x44);
    public override Color MenuItemSelectedGradientEnd => Color.FromArgb(0x22, 0x32, 0x44);
    public override Color MenuItemBorder => Color.FromArgb(0x33, 0x47, 0x5B);
    public override Color MenuBorder => Color.FromArgb(0x2B, 0x38, 0x48);
    public override Color SeparatorDark => Color.FromArgb(0x26, 0x32, 0x40);
    public override Color SeparatorLight => Surface;
}
