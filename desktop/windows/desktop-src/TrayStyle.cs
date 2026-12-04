using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SgfgDesktop
{
    // SGFG palette shared by the notification icon and its context menu.
    // Mint green and sakura pink, matching the Vue GUI (frontend/src/style.css).
    internal static class Palette
    {
        internal static Color Ink, Muted, Faint, Surface, Line, Border, Brand, BrandDeep, BrandSoft, BrandHover,
            Sakura, SakuraSoft, Amber, AmberSoft, Danger, Idle, IdleSoft;
        internal static bool Dark { get; private set; }

        // The tray mark keeps one look on light and dark taskbars.
        internal static readonly Color IconBrand = Color.FromArgb(58, 157, 114);
        internal static readonly Color IconOn = Color.FromArgb(46, 204, 136);
        internal static readonly Color IconAmber = Color.FromArgb(206, 150, 54);
        internal static readonly Color IconDanger = Color.FromArgb(200, 82, 108);
        internal static readonly Color IconIdle = Color.FromArgb(132, 150, 140);

        static Palette() { Use(false); }

        // Light follows the original SGFG mint/sakura; dark keeps the same hues on a deep green-grey.
        internal static void Use(bool dark)
        {
            Dark = dark;
            if (!dark)
            {
                Ink = Color.FromArgb(40, 55, 46); Muted = Color.FromArgb(125, 137, 129); Faint = Color.FromArgb(176, 186, 180);
                Surface = Color.FromArgb(252, 254, 252); Line = Color.FromArgb(222, 236, 227); Border = Color.FromArgb(205, 226, 212);
                Brand = Color.FromArgb(58, 157, 114); BrandDeep = Color.FromArgb(35, 122, 85);
                BrandSoft = Color.FromArgb(227, 244, 234); BrandHover = Color.FromArgb(214, 239, 224);
                Sakura = Color.FromArgb(192, 119, 154); SakuraSoft = Color.FromArgb(248, 233, 240);
                Amber = Color.FromArgb(206, 150, 54); AmberSoft = Color.FromArgb(250, 241, 220);
                Danger = Color.FromArgb(200, 82, 108); Idle = Color.FromArgb(132, 150, 140); IdleSoft = Color.FromArgb(240, 244, 241);
            }
            else
            {
                Ink = Color.FromArgb(227, 236, 230); Muted = Color.FromArgb(150, 166, 157); Faint = Color.FromArgb(98, 112, 104);
                Surface = Color.FromArgb(32, 39, 35); Line = Color.FromArgb(50, 60, 54); Border = Color.FromArgb(62, 76, 68);
                Brand = Color.FromArgb(96, 196, 150); BrandDeep = Color.FromArgb(160, 230, 196);
                BrandSoft = Color.FromArgb(36, 62, 49); BrandHover = Color.FromArgb(44, 76, 60);
                Sakura = Color.FromArgb(222, 150, 186); SakuraSoft = Color.FromArgb(66, 40, 52);
                Amber = Color.FromArgb(230, 176, 82); AmberSoft = Color.FromArgb(62, 50, 28);
                Danger = Color.FromArgb(226, 112, 138); Idle = Color.FromArgb(140, 158, 148); IdleSoft = Color.FromArgb(42, 50, 46);
            }
        }

        // Taskbar and tray menus follow the system theme, not the app theme.
        internal static bool SystemDark()
        {
            try
            {
                object v = Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "SystemUsesLightTheme", 1);
                return v is int && (int)v == 0;
            }
            catch (Exception) { return false; }
        }
    }

    internal enum Glyph { None, Window, Manage, Plug, Shield, Stop, Lifebuoy, Nodes, Gear, Info, Exit, Dot }

    internal static class Art
    {
        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr icon);
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        internal static float Scale()
        {
            try
            {
                using (var g = Graphics.FromHwnd(IntPtr.Zero))
                    return Math.Max(1f, g.DpiX / 96f);
            }
            catch (Exception) { return 1f; }
        }

        internal static GraphicsPath Round(RectangleF r, float radius)
        {
            var p = new GraphicsPath();
            float d = Math.Min(radius * 2, Math.Min(r.Width, r.Height));
            if (d <= 0.5f) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        // Windows 11 rounds popup corners only when asked. Older builds ignore it.
        internal static void RoundCorners(System.Windows.Forms.Control c)
        {
            try
            {
                int pref = 3; // DWMWCP_ROUNDSMALL
                DwmSetWindowAttribute(c.Handle, 33, ref pref, sizeof(int));
                int dark = Palette.Dark ? 1 : 0; // DWMWA_USE_IMMERSIVE_DARK_MODE, dark border and shadow
                DwmSetWindowAttribute(c.Handle, 20, ref dark, sizeof(int));
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        static Color Mix(Color a, Color b, float t)
        {
            return Color.FromArgb(255, (int)(a.R + (b.R - a.R) * t), (int)(a.G + (b.G - a.G) * t), (int)(a.B + (b.B - a.B) * t));
        }

        // The tray mark: a rounded hexagonal turtle shell with plate lines.
        // badge: status colour in the lower right; sweep: -1 for none, otherwise
        // the start angle of a rotating arc drawn round the badge (busy frames).
        internal static Icon TrayIcon(Color shell, Color badge, bool hasBadge, int sweep, int size)
        {
            using (var b = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            using (var g = Graphics.FromImage(b))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);
                float s = size / 32f;
                g.ScaleTransform(s, s);
                var hex = new GraphicsPath();
                hex.AddPolygon(new[] {
                    new PointF(16, 2.2f), new PointF(28.4f, 9.1f), new PointF(28.4f, 22.9f),
                    new PointF(16, 29.8f), new PointF(3.6f, 22.9f), new PointF(3.6f, 9.1f) });
                using (hex)
                using (var fill = new LinearGradientBrush(new RectangleF(0, 0, 32, 32), Mix(shell, Color.White, 0.18f), Mix(shell, Color.Black, 0.12f), 70f))
                using (var rim = new Pen(Mix(shell, Color.Black, 0.25f), 1.6f))
                using (var plate = new Pen(Color.FromArgb(215, 255, 255, 255), 2.1f))
                {
                    rim.LineJoin = LineJoin.Round;
                    g.FillPath(fill, hex);
                    g.DrawPath(rim, hex);
                    plate.LineJoin = LineJoin.Round;
                    plate.StartCap = plate.EndCap = LineCap.Round;
                    var center = new[] { new PointF(16, 10.2f), new PointF(21.2f, 13.1f), new PointF(21.2f, 18.9f), new PointF(16, 21.8f), new PointF(10.8f, 18.9f), new PointF(10.8f, 13.1f) };
                    g.DrawPolygon(plate, center);
                    g.DrawLine(plate, 16, 10.2f, 16, 4.8f);
                    g.DrawLine(plate, 21.2f, 18.9f, 25.8f, 21.5f);
                    g.DrawLine(plate, 10.8f, 18.9f, 6.2f, 21.5f);
                }
                if (hasBadge)
                {
                    var r = new RectangleF(19.5f, 19.5f, 11.5f, 11.5f);
                    using (var halo = new SolidBrush(Color.White))
                        g.FillEllipse(halo, RectangleF.Inflate(r, 1.8f, 1.8f));
                    using (var dot = new SolidBrush(badge))
                        g.FillEllipse(dot, r);
                    if (sweep >= 0)
                    {
                        using (var arc = new Pen(Color.White, 2.2f))
                        {
                            arc.StartCap = arc.EndCap = LineCap.Round;
                            g.DrawArc(arc, RectangleF.Inflate(r, -2.6f, -2.6f), sweep, 220);
                        }
                    }
                }
                IntPtr h = b.GetHicon();
                try
                {
                    using (var temp = Icon.FromHandle(h))
                        return (Icon)temp.Clone();
                }
                finally { DestroyIcon(h); }
            }
        }

        // Small line glyphs for menu items, drawn at the current DPI.
        internal static Bitmap Draw(Glyph kind, Color color, int size)
        {
            var b = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(b))
            using (var pen = new Pen(color, 1.55f))
            using (var brush = new SolidBrush(color))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);
                float s = size / 16f;
                g.ScaleTransform(s, s);
                pen.StartCap = pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                switch (kind)
                {
                    case Glyph.Window:
                        using (var p = Round(new RectangleF(2, 3, 12, 10), 2.4f)) g.DrawPath(pen, p);
                        g.DrawLine(pen, 2.5f, 6, 13.5f, 6);
                        break;
                    case Glyph.Manage:
                        g.DrawLine(pen, 2.5f, 4.5f, 13.5f, 4.5f);
                        g.DrawLine(pen, 2.5f, 11.5f, 13.5f, 11.5f);
                        g.FillEllipse(brush, 4, 2.5f, 4, 4);
                        g.FillEllipse(brush, 8.5f, 9.5f, 4, 4);
                        break;
                    case Glyph.Plug:
                        g.DrawLine(pen, 8, 2, 8, 7.5f);
                        g.DrawArc(pen, 3, 3.5f, 10, 10, -55, 290);
                        break;
                    case Glyph.Shield:
                        using (var p = new GraphicsPath())
                        {
                            p.AddBezier(8, 1.8f, 10, 3.2f, 12, 3.6f, 13.5f, 3.6f);
                            p.AddBezier(13.5f, 3.6f, 13.5f, 9.5f, 11.5f, 12.4f, 8, 14.3f);
                            p.AddBezier(8, 14.3f, 4.5f, 12.4f, 2.5f, 9.5f, 2.5f, 3.6f);
                            p.AddBezier(2.5f, 3.6f, 4, 3.6f, 6, 3.2f, 8, 1.8f);
                            g.DrawPath(pen, p);
                        }
                        g.DrawLines(pen, new[] { new PointF(5.4f, 8.2f), new PointF(7.3f, 10), new PointF(10.7f, 6.4f) });
                        break;
                    case Glyph.Stop:
                        using (var p = Round(new RectangleF(3.5f, 3.5f, 9, 9), 2.2f)) g.FillPath(brush, p);
                        break;
                    case Glyph.Lifebuoy:
                        g.DrawEllipse(pen, 2, 2, 12, 12);
                        g.DrawEllipse(pen, 5.2f, 5.2f, 5.6f, 5.6f);
                        g.DrawLine(pen, 3.8f, 3.8f, 6, 6); g.DrawLine(pen, 12.2f, 3.8f, 10, 6);
                        g.DrawLine(pen, 3.8f, 12.2f, 6, 10); g.DrawLine(pen, 12.2f, 12.2f, 10, 10);
                        break;
                    case Glyph.Nodes:
                        g.FillEllipse(brush, 1.8f, 6, 4, 4);
                        g.FillEllipse(brush, 10.2f, 1.8f, 4, 4);
                        g.FillEllipse(brush, 10.2f, 10.2f, 4, 4);
                        g.DrawLine(pen, 5, 7.2f, 10.8f, 4.6f);
                        g.DrawLine(pen, 5, 8.8f, 10.8f, 11.4f);
                        break;
                    case Glyph.Gear:
                        for (int i = 0; i < 8; i++)
                        {
                            double a = i * Math.PI / 4;
                            g.DrawLine(pen, (float)(8 + Math.Cos(a) * 4.6), (float)(8 + Math.Sin(a) * 4.6), (float)(8 + Math.Cos(a) * 6.3), (float)(8 + Math.Sin(a) * 6.3));
                        }
                        g.DrawEllipse(pen, 3.6f, 3.6f, 8.8f, 8.8f);
                        g.DrawEllipse(pen, 6.3f, 6.3f, 3.4f, 3.4f);
                        break;
                    case Glyph.Info:
                        g.DrawEllipse(pen, 2, 2, 12, 12);
                        g.DrawLine(pen, 8, 7.3f, 8, 11);
                        g.FillEllipse(brush, 7.1f, 4.2f, 1.8f, 1.8f);
                        break;
                    case Glyph.Exit:
                        g.DrawLines(pen, new[] { new PointF(9.5f, 3), new PointF(3, 3), new PointF(3, 13), new PointF(9.5f, 13) });
                        g.DrawLine(pen, 6.5f, 8, 14, 8);
                        g.DrawLines(pen, new[] { new PointF(11.3f, 5.3f), new PointF(14, 8), new PointF(11.3f, 10.7f) });
                        break;
                    case Glyph.Dot:
                        using (var halo = new SolidBrush(Color.FromArgb(60, color)))
                            g.FillEllipse(halo, 2.5f, 2.5f, 11, 11);
                        g.FillEllipse(brush, 5, 5, 6, 6);
                        break;
                }
            }
            return b;
        }
    }

    internal sealed class SgfgColors : ProfessionalColorTable
    {
        public override Color ToolStripDropDownBackground { get { return Palette.Surface; } }
        public override Color ImageMarginGradientBegin { get { return Palette.Surface; } }
        public override Color ImageMarginGradientMiddle { get { return Palette.Surface; } }
        public override Color ImageMarginGradientEnd { get { return Palette.Surface; } }
        public override Color MenuBorder { get { return Palette.Border; } }
        public override Color MenuItemBorder { get { return Palette.BrandHover; } }
        public override Color MenuItemSelected { get { return Palette.BrandSoft; } }
        public override Color MenuItemSelectedGradientBegin { get { return Palette.BrandSoft; } }
        public override Color MenuItemSelectedGradientEnd { get { return Palette.BrandSoft; } }
        public override Color SeparatorDark { get { return Palette.Line; } }
        public override Color SeparatorLight { get { return Palette.Surface; } }
        public override Color CheckBackground { get { return Palette.BrandSoft; } }
        public override Color CheckSelectedBackground { get { return Palette.BrandHover; } }
        public override Color CheckPressedBackground { get { return Palette.BrandHover; } }
    }

    // Soft, rounded menu in SGFG colours: mint hover pills, a status header,
    // a green tick for chosen nodes and switches, hairline separators.
    internal sealed class SgfgRenderer : ToolStripProfessionalRenderer
    {
        internal readonly HashSet<ToolStripItem> Headers = new HashSet<ToolStripItem>();
        internal Color HeaderTint = Palette.BrandSoft;

        internal SgfgRenderer() : base(new SgfgColors()) { RoundedEdges = false; }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
        {
            using (var b = new SolidBrush(Palette.Surface))
                e.Graphics.FillRectangle(b, e.AffectedBounds);
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            var r = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
            using (var p = new Pen(Palette.Border))
                e.Graphics.DrawRectangle(p, r);
        }

        protected override void OnRenderImageMargin(ToolStripRenderEventArgs e) { }

        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var r = new RectangleF(4, 1, e.Item.Width - 8, e.Item.Height - 2);
            if (Headers.Contains(e.Item))
            {
                using (var p = Art.Round(new RectangleF(4, 2, e.Item.Width - 8, e.Item.Height - 3), 7))
                using (var b = new SolidBrush(HeaderTint))
                    g.FillPath(b, p);
                return;
            }
            if (!e.Item.Selected || !e.Item.Enabled)
                return;
            using (var p = Art.Round(r, 6))
            using (var b = new SolidBrush(e.Item.Pressed ? Palette.BrandHover : Palette.BrandSoft))
                g.FillPath(b, p);
        }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.Graphics.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            if (Headers.Contains(e.Item))
                e.TextColor = Palette.Ink;
            else
                e.TextColor = e.Item.Enabled ? (e.Item.Selected ? Palette.BrandDeep : Palette.Ink) : Palette.Faint;
            base.OnRenderItemText(e);
        }

        protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var r = e.ImageRectangle;
            float d = Math.Min(r.Width, r.Height);
            var c = new RectangleF(r.X + (r.Width - d) / 2f + 0.5f, r.Y + (r.Height - d) / 2f + 0.5f, d - 1, d - 1);
            using (var b = new SolidBrush(e.Item.Enabled ? Palette.Brand : Palette.Faint))
                g.FillEllipse(b, c);
            using (var p = new Pen(Palette.Dark ? Palette.Surface : Color.White, Math.Max(1.4f, d / 9f)))
            {
                p.StartCap = p.EndCap = LineCap.Round;
                p.LineJoin = LineJoin.Round;
                g.DrawLines(p, new[] {
                    new PointF(c.X + c.Width * 0.28f, c.Y + c.Height * 0.52f),
                    new PointF(c.X + c.Width * 0.44f, c.Y + c.Height * 0.68f),
                    new PointF(c.X + c.Width * 0.73f, c.Y + c.Height * 0.36f) });
            }
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            int y = e.Item.Height / 2;
            using (var p = new Pen(Palette.Line))
                e.Graphics.DrawLine(p, 12, y, e.Item.Width - 12, y);
        }

        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = e.Item != null && e.Item.Enabled ? Palette.Muted : Palette.Faint;
            base.OnRenderArrow(e);
        }
    }
}
