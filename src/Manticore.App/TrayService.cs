using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Reflection;
using System.Windows.Forms;

namespace Manticore.App;

/// <summary>
/// Notification-area presence: the Manticore mark beside the clock, a dark
/// icon-led menu, and a balloon the first time it appears so people know the
/// app is still watching after they close the window.
/// </summary>
public sealed class TrayService : IDisposable
{
    private readonly NotifyIcon _notify;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _protectionItem;
    private readonly ToolStripMenuItem _openItem;
    private readonly ToolStripMenuItem _quickItem;
    private readonly ToolStripMenuItem _fullItem;
    private readonly ToolStripMenuItem _quarantineItem;
    private readonly ToolStripMenuItem _aboutItem;
    private readonly ToolStripMenuItem _exitItem;
    private bool _protectionOn = true;
    private bool _announced;

    public event Action? OpenRequested;
    public event Action? QuickScanRequested;
    public event Action? FullScanRequested;
    public event Action? ToggleProtectionRequested;
    public event Action? QuarantineRequested;
    public event Action? ExitRequested;

    public TrayService()
    {
        _statusItem = new ToolStripMenuItem { Enabled = false };
        _protectionItem = new ToolStripMenuItem { Font = new Font("Segoe UI Semibold", 9.5f) };
        _protectionItem.Click += (_, _) => ToggleProtectionRequested?.Invoke();
        _openItem = Item(string.Empty, TrayGlyph.Shield(), () => OpenRequested?.Invoke(), bold: true);
        _quickItem = Item(string.Empty, TrayGlyph.Search(), () => QuickScanRequested?.Invoke());
        _fullItem = Item(string.Empty, TrayGlyph.Rings(), () => FullScanRequested?.Invoke());
        _quarantineItem = Item(string.Empty, TrayGlyph.Box(), () => QuarantineRequested?.Invoke());
        _aboutItem = Item(string.Empty, TrayGlyph.Info(), ShowAbout);
        _exitItem = Item(string.Empty, TrayGlyph.Power(), () => ExitRequested?.Invoke());

        var menu = new ContextMenuStrip
        {
            Renderer = new DarkMenuRenderer(),
            ShowImageMargin = true,
            Font = new Font("Segoe UI", 9.5f),
            Padding = new Padding(0, 6, 0, 6),
        };
        menu.Items.AddRange(new ToolStripItem[]
        {
            _statusItem,
            new ToolStripSeparator(),
            _openItem,
            _quickItem,
            _fullItem,
            new ToolStripSeparator(),
            _protectionItem,
            _quarantineItem,
            new ToolStripSeparator(),
            _aboutItem,
            _exitItem,
        });

        _notify = new NotifyIcon
        {
            Icon = BrandIcon.Load(),
            ContextMenuStrip = menu,
            Visible = true,
        };
        ApplyLanguage();
        _notify.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left) OpenRequested?.Invoke();
        };
        _notify.DoubleClick += (_, _) => OpenRequested?.Invoke();
    }

    private static ToolStripMenuItem Item(string text, Image image, Action action, bool bold = false)
    {
        var item = new ToolStripMenuItem(text, image);
        if (bold) item.Font = new Font("Segoe UI Semibold", 9.5f);
        item.Click += (_, _) => action();
        return item;
    }

    public void ApplyLanguage()
    {
        _openItem.Text = Loc.T("باز کردن Manticore", "Open Manticore");
        _quickItem.Text = Loc.T("اسکن سریع", "Quick scan");
        _fullItem.Text = Loc.T("اسکن کامل", "Full scan");
        _quarantineItem.Text = Loc.T("قرنطینه", "Quarantine");
        _aboutItem.Text = Loc.T("دربارهٔ Manticore", "About Manticore");
        _exitItem.Text = Loc.T("خروج", "Exit");
        SetProtection(_protectionOn);
    }

    public void SetProtection(bool on)
    {
        _protectionOn = on;
        _protectionItem.Text = on
            ? Loc.T("توقف محافظت لحظه‌ای", "Pause real-time protection")
            : Loc.T("ازسرگیری محافظت لحظه‌ای", "Resume real-time protection");
        _protectionItem.Image = on ? TrayGlyph.Pause() : TrayGlyph.Play();
        _statusItem.Text = on
            ? Loc.T("محافظت‌شده · محافظت لحظه‌ای روشن", "Protected · Real-time protection on")
            : Loc.T("در خطر · محافظت لحظه‌ای خاموش", "At risk · Real-time protection off");
        _notify.Text = on
            ? Loc.T("Manticore — محافظت روشن", "Manticore — protection on")
            : Loc.T("Manticore — محافظت خاموش", "Manticore — protection off");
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
        var version = Assembly.GetExecutingAssembly().GetName().Version;
        var label = version is null ? "1.0.0" : $"{version.Major}.{version.Minor}.{Math.Max(0, version.Build)}";
        var body = Loc.IsEnglish
            ? $"Real-time protection, signature and heuristic detection,\nquarantine and smart firewall — all in one window.\n\nProtection status: {(_protectionOn ? "On" : "Paused")}."
            : $"محافظت لحظه‌ای، تشخیص امضا و هیوریستیک،\nقرنطینه و فایروال هوشمند — همه در یک پنجره.\n\nوضعیت محافظت: {(_protectionOn ? "روشن" : "متوقف")}.";
        MessageBox.Show(
            $"Manticore Security Suite {label}\n\n{body}",
            Loc.T("دربارهٔ Manticore", "About Manticore"),
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    public void Dispose()
    {
        _notify.Visible = false;
        _notify.Dispose();
    }
}

/// <summary>Small hand-drawn 18px marks so the menu needs no icon font or image files.</summary>
internal static class TrayGlyph
{
    private const int S = 18;
    private static readonly Color Accent = Color.FromArgb(0x3C, 0xCF, 0xA3);
    private static readonly Color Muted = Color.FromArgb(0xBE, 0xBE, 0xD4);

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

    public static Bitmap Shield() => Make(Accent, (g, pen, brush) =>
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

    public static Bitmap Search() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawEllipse(pen, 2.8f, 2.8f, 8.6f, 8.6f);
        g.DrawLine(pen, 11.4f, 11.4f, 15.4f, 15.4f);
    });

    public static Bitmap Rings() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawEllipse(pen, 2.2f, 2.2f, 13.6f, 13.6f);
        g.DrawEllipse(pen, 6.2f, 6.2f, 5.6f, 5.6f);
        g.FillEllipse(brush, 7.9f, 7.9f, 2.2f, 2.2f);
    });

    public static Bitmap Box() => Make(Muted, (g, pen, brush) =>
    {
        using var path = RoundedRect(2.6f, 4.6f, 12.8f, 10.8f, 2.4f);
        g.DrawPath(pen, path);
        g.DrawLine(pen, 2.6f, 8f, 15.4f, 8f);
        g.DrawLine(pen, 7.6f, 10.6f, 10.4f, 10.6f);
    });

    public static Bitmap Info() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawEllipse(pen, 2.2f, 2.2f, 13.6f, 13.6f);
        g.DrawLine(pen, 9f, 8.2f, 9f, 12.6f);
        g.FillEllipse(brush, 7.9f, 5f, 2.2f, 2.2f);
    });

    public static Bitmap Power() => Make(Muted, (g, pen, brush) =>
    {
        g.DrawArc(pen, 3.4f, 3.6f, 11.2f, 11.2f, -55f, 290f);
        g.DrawLine(pen, 9f, 1.8f, 9f, 8.2f);
    });

    public static Bitmap Pause() => Make(Accent, (g, pen, brush) =>
    {
        g.FillRectangle(brush, 5.2f, 3.4f, 2.8f, 11.2f);
        g.FillRectangle(brush, 10f, 3.4f, 2.8f, 11.2f);
    });

    public static Bitmap Play() => Make(Accent, (g, pen, brush) =>
        g.FillPolygon(brush, new[]
        {
            new PointF(5.6f, 3f), new PointF(14.4f, 9f), new PointF(5.6f, 15f),
        }));

    private static GraphicsPath RoundedRect(float x, float y, float w, float h, float r)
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

/// <summary>Dark dropdown that matches the window instead of the light system default.</summary>
internal sealed class DarkMenuRenderer : ToolStripProfessionalRenderer
{
    public DarkMenuRenderer() : base(new DarkColors()) => RoundedEdges = false;

    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
    {
        using var brush = new SolidBrush(Color.FromArgb(0x16, 0x16, 0x21));
        e.Graphics.FillRectangle(brush, e.AffectedBounds);
    }

    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    {
        using var pen = new Pen(Color.FromArgb(0x33, 0x33, 0x48));
        var bounds = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
        e.Graphics.DrawRectangle(pen, bounds);
    }

    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        e.TextColor = e.Item.Enabled ? Color.FromArgb(0xE8, 0xE8, 0xF2) : Color.FromArgb(0x7A, 0x7A, 0x96);
        base.OnRenderItemText(e);
    }
}

internal sealed class DarkColors : ProfessionalColorTable
{
    private static readonly Color Surface = Color.FromArgb(0x16, 0x16, 0x21);
    private static readonly Color Hover = Color.FromArgb(0x23, 0x23, 0x33);
    private static readonly Color Edge = Color.FromArgb(0x2B, 0x2B, 0x3A);

    public override Color ToolStripDropDownBackground => Surface;
    public override Color ImageMarginGradientBegin => Surface;
    public override Color ImageMarginGradientMiddle => Surface;
    public override Color ImageMarginGradientEnd => Surface;
    public override Color MenuItemSelected => Hover;
    public override Color MenuItemSelectedGradientBegin => Hover;
    public override Color MenuItemSelectedGradientEnd => Hover;
    public override Color MenuItemBorder => Color.FromArgb(0x3C, 0xCF, 0xA3);
    public override Color MenuBorder => Edge;
    public override Color SeparatorDark => Edge;
    public override Color SeparatorLight => Surface;
}
