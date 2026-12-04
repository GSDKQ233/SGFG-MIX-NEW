using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: AssemblyTitle("SGFG Desktop")]
[assembly: AssemblyDescription("SGFG tray and TUN guard")]
[assembly: AssemblyVersion("1.3.0.0")]

namespace SgfgDesktop
{
    internal static class Desktop
    {
        internal static readonly string Home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"SGFG\Desktop");
        internal static readonly string Exe = Path.Combine(Home, "SGFG-Desktop.exe");
        internal static readonly string UserData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"SGFG\sing-box-omhy-1.4");
        internal static readonly string Shared = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SGFGDesktop");
        internal const string Pref = @"Software\SGFGDesktop", RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run", RunName = "SGFG Desktop";
        internal static readonly string Name = @"Local\SGFG.Desktop." + WindowsIdentity.GetCurrent().User.Value;
        internal static string Q(string s)
        {
            if (s.IndexOf('"') >= 0)
                throw new ArgumentException("invalid quotation mark");
            return "\"" + s + "\"";
        }
        internal static void Trusted()
        {
            if (!String.Equals(Process.GetCurrentProcess().MainModule.FileName, Exe, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Please use the installed copy in Program Files.");
        }
        internal static void Save(string key, object value)
        {
            using (var reg = Registry.CurrentUser.CreateSubKey(Pref))
                reg.SetValue(key, value);
        }
        internal static string Value(string key, string fallback)
        {
            return Convert.ToString(Registry.GetValue(@"HKEY_CURRENT_USER\" + Pref, key, fallback));
        }
        internal static bool AtLogon()
        {
            return String.Equals(Convert.ToString(Registry.GetValue(@"HKEY_CURRENT_USER\" + RunKey, RunName, "")), Q(Exe) + " tray --logon", StringComparison.OrdinalIgnoreCase);
        }
        internal static void AtLogon(bool enabled)
        {
            using (var k = Registry.CurrentUser.CreateSubKey(RunKey))
            {
                if (enabled)
                    k.SetValue(RunName, Q(Exe) + " tray --logon");
                else
                    k.DeleteValue(RunName, false);
            }
        }
        internal static string Node(string n)
        {
            if (n == null || !System.Text.RegularExpressions.Regex.IsMatch(n, @"\A[A-Z0-9][A-Z0-9_-]{0,23}\z"))
                throw new ArgumentException("invalid node");
            return n;
        }
        internal static string Python(params string[] args)
        {
            return RunPython(null, args);
        }
        internal static Dictionary<string,object> Managed(string action, object data)
        {
            var json = new JavaScriptSerializer { MaxJsonLength=2000000 };
            return json.Deserialize<Dictionary<string,object>>(RunPython(json.Serialize(data ?? new object()), "manage", action));
        }
        static string RunPython(string input, params string[] args)
        {
            Trusted();
            var si = new ProcessStartInfo(Path.Combine(Home, @"python\python.exe"),
                "-I -B -S " + Q(Path.Combine(Home, "sgfg.py")) + " " + String.Join(" ", args.Select(Q).ToArray()));
            si.WorkingDirectory = Home;
            si.UseShellExecute = false;
            si.CreateNoWindow = true;
            si.RedirectStandardOutput = true;
            si.RedirectStandardError = true;
            si.RedirectStandardInput = input != null;
            si.StandardOutputEncoding = Encoding.UTF8;
            si.StandardErrorEncoding = Encoding.UTF8;
            si.EnvironmentVariables["PYTHONUTF8"] = "1";
            using (var p = Process.Start(si))
            {
                var ok = p.StandardOutput.ReadToEndAsync();
                var err = p.StandardError.ReadToEndAsync();
                if (input != null)
                {
                    var bytes=Encoding.UTF8.GetBytes(input);
                    p.StandardInput.BaseStream.Write(bytes,0,bytes.Length);
                    p.StandardInput.BaseStream.Close();
                }
                if (!p.WaitForExit(input == null ? 115000 : 245000))
                {
                    try
                    {
                        p.Kill();
                    }
                    catch { }
                    throw new System.TimeoutException("控制命令超时，请查看当前状态。");
                }
                var result = ok.Result.Trim();
                var error = err.Result.Trim();
                if (p.ExitCode != 0)
                    throw new InvalidOperationException(error.Length > 0 ? error : result);
                return result;
            }
        }
        internal static int Elevate(string action, string node)
        {
            Trusted();
            if (action != "recover" && action != "stop-tun" && action != "start-tun" && action != "sync-protected")
                throw new ArgumentException();
            if (Control.Elevated())
            {
                if (action == "sync-protected")
                    Python("sync-protected");
                else if (action == "recover")
                {
                    if (Control.ServicePid() == 0)
                    {
                        using (var s = new ServiceController(Control.Service))
                        {
                            if (s.Status == ServiceControllerStatus.Stopped)
                                s.Start();
                            s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15));
                        }
                    }
                    string state = Control.Ask("RECOVER");
                    if (state != "IDLE")
                        throw new InvalidOperationException("Guard remains " + state);
                }
                else if (action == "start-tun")
                    Python("start", "--tun", "--node", Node(node));
                else
                    Python("stop");
                return 0;
            }
            if (action == "start-tun" && Link.ClashOwnsRoute())
                throw new InvalidOperationException("Clash TUN owns a default route.");
            var info = new ProcessStartInfo(Exe, action + (action == "start-tun" ? " " + Node(node) : String.Empty))
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Home,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (var p = Process.Start(info))
            {
                p.WaitForExit();
                return p.ExitCode;
            }
        }
        internal static Dictionary<string, object> State(string guard)
        {
            bool machine = guard == "LOCKED" || guard == "ACTIVE" || guard == "ARMING" || guard == "STOPPING";
            var f = Path.Combine(machine ? Shared : UserData, machine ? "tun-status.json" : "status.json");
            try
            {
                var file = new FileInfo(f);
                if (!file.Exists || file.Length > 65536)
                    return new Dictionary<string, object>();
                return new JavaScriptSerializer { MaxJsonLength = 65536 }.Deserialize<Dictionary<string, object>>(File.ReadAllText(f, Encoding.UTF8));
            }
            catch (Exception) { return new Dictionary<string, object>(); }
        }
        internal static string SessionEventName()
        {
            string s = UserData.ToLowerInvariant();
            byte[] digest;
            using (var sha = System.Security.Cryptography.SHA256.Create())
                digest = sha.ComputeHash(Encoding.UTF8.GetBytes(s));
            return @"Local\SGFG-SingBox-" + BitConverter.ToString(digest, 0, 12).Replace("-", "").ToLowerInvariant();
        }

        internal static bool UserSession()
        {
            string key = SessionEventName();
            try
            {
                using (var e = EventWaitHandle.OpenExisting(key, System.Security.AccessControl.EventWaitHandleRights.Synchronize))
                    return true;
            }
            catch (WaitHandleCannotBeOpenedException) { return false; }
            catch (UnauthorizedAccessException) { return true; }
        }
        internal static string S(Dictionary<string, object> state, string key)
        {
            object v;
            return state.TryGetValue(key, out v) ? Convert.ToString(v) : "";
        }
        internal static string Guard()
        {
            try
            {
                return Control.ServicePid() == 0 ? "OFFLINE" : Control.Ask("STATUS");
            }
            catch { return "UNAVAILABLE"; }
        }
        internal static void SendTray(string suffix)
        {
            using (var e = EventWaitHandle.OpenExisting(Name + suffix))
                e.Set();
        }
        internal static int InspectTray()
        {
            using (var ack = EventWaitHandle.OpenExisting(Name + ".ack"))
            {
                ack.Reset();
                SendTray(".probe");
                if (!ack.WaitOne(5000))
                    throw new System.TimeoutException("Tray did not respond.");
                return Int32.Parse(Value("ShellIconResult", "-1")) == 0 ? 0 : 2;
            }
        }
        [STAThread]
        internal static int RunDesktop(string[] args)
        {
            string op = args.Length == 0 ? (String.Equals(Process.GetCurrentProcess().MainModule.FileName,Exe,StringComparison.OrdinalIgnoreCase) ? "gui" : "install") : args[0];
            try
            {
                if(op=="kernel-plan-and-canary"){Trusted();return Diagnostics.Run(false, args.Length == 2 ? args[1] : null);}
                if(op=="machine")return Setup.Machine(args);
                if(op=="install"||op=="uninstall"||op=="validate")return Setup.User(op,!args.Contains("--manual"));

                if (op == "guard-info")
                {
                    Trusted();
                    string g = Control.Ask("STATUS");
                    Console.WriteLine(g);
                    return 0;
                }
                if (op == "selftest")
                {
                    Trusted();
                    return Diagnostics.Run(true, args.Length == 2 ? args[1] : null);
                }
                if (op == "canary-lease" && args.Length == 3)
                {
                    Trusted();
                    return Diagnostics.Lease(Int32.Parse(args[1]), Int32.Parse(args[2]));
                }
                if (op == "recover" || op == "start-tun" || op == "stop-tun" || op == "sync-protected")
                    return Elevate(op, args.Length >= 2 ? Node(args[1]) : "B");
                if (op == "setup-user" && args.Length == 3)
                {
                    Trusted();
                    if (Control.Elevated())
                        throw new InvalidOperationException("Configure the tray from the ordinary interactive user account.");
                    string dir = Path.GetFullPath(args[1]);
                    if (!File.Exists(Path.Combine(dir, "sing-box.json")))
                        throw new InvalidDataException("Missing user routing configuration.");
                    Save("ProfileDirectory", dir);
                    if (args[2] != "keep") {
                        Save("AutoConnect", args[2] == "on" ? "1" : "0");
                        AtLogon(true);
                    }
                    return 0;
                }
                if (op == "forget-user")
                {
                    Trusted();
                    AtLogon(false);
                    try
                    {
                        SendTray(".quit");
                    }
                    catch (WaitHandleCannotBeOpenedException) { }
                    return 0;
                }
                if (op == "quit-tray")
                {
                    try
                    {
                        SendTray(".quit");
                    }
                    catch (WaitHandleCannotBeOpenedException) { }
                    return 0;
                }
                if (op == "inspect-tray")
                    return InspectTray();
                if (op != "tray" && op != "gui")
                    throw new ArgumentException("Unknown SGFG Desktop operation.");
                Trusted();
                if (Control.Elevated())
                    throw new InvalidOperationException("Start the notification icon as the interactive, unelevated user.");
                bool first;
                using (var m = new Mutex(true, Name + ".instance", out first))
                {
                    if (!first) {
                        if (op == "gui") {
                            for (int i=0;;i++) {
                                try { SendTray(".show"); break; }
                                catch(WaitHandleCannotBeOpenedException) { if(i==40)throw; Thread.Sleep(50); }
                            }
                        }
                        return 0;
                    }
                    try
                    {
                        Application.EnableVisualStyles();
                        Application.SetCompatibleTextRenderingDefault(false);
                        using (var context = new Tray(args.Contains("--logon"), op == "gui"))
                            Application.Run(context);
                    }
                    finally { m.ReleaseMutex(); }
                }
                return 0;
            }
            catch (Exception e)
            {
                try
                {
                    Console.Error.WriteLine(e.Message);
                    if (op == "start-tun" || op == "recover" || op == "stop-tun" || op == "sync-protected")
                        MessageBox.Show(e.Message, "SGFG", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                catch { }
                return 1;
            }
        }
    }
    internal sealed class Tray : ApplicationContext
    {
        readonly NotifyIcon icon = new NotifyIcon();
        readonly ContextMenuStrip menu = new ContextMenuStrip();
        readonly ToolStripMenuItem headline, local, tun, stop, recover, autoLogin, autoConnect;
        readonly Dictionary<string, ToolStripMenuItem> nodes = new Dictionary<string, ToolStripMenuItem>();
        readonly EventWaitHandle quit, probe, ack, show;
        readonly ToolStripMenuItem picker;
        DateTime nextGeo = DateTime.UtcNow.AddSeconds(12);
        bool geoBusy;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Control events = new System.Windows.Forms.Control();
        readonly Dictionary<string, Icon> icons = new Dictionary<string, Icon>();
        bool busy, logonPending; int attempts; string selected = "B";
        [StructLayout(LayoutKind.Sequential)]
        struct IconId
        {
            internal uint cbSize; internal IntPtr hwnd; internal uint id; internal Guid guid;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Rect
        {
            internal int a, b, c, d;
        }
        [DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref IconId id, out Rect rect);
        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr icon);
        internal Tray(bool logon, bool open)
        {
            selected = Desktop.Value("NextNode", "B");
            show = new EventWaitHandle(false, EventResetMode.AutoReset, Desktop.Name + ".show");
            quit = new EventWaitHandle(false, EventResetMode.AutoReset, Desktop.Name + ".quit");
            probe = new EventWaitHandle(false, EventResetMode.AutoReset, Desktop.Name + ".probe");
            ack = new EventWaitHandle(false, EventResetMode.ManualReset, Desktop.Name + ".ack");
            events.CreateControl();
            var force = events.Handle;
            headline = Item(menu.Items, "正在读取状态", null);
            headline.Enabled = false;
            Item(menu.Items, "打开管理窗口", ShowManager);
            menu.Items.Add(new ToolStripSeparator());
            local = Item(menu.Items, "连接回环代理", delegate
            {
                Run(delegate
                {
                    Desktop.Python("start", "--node", selected);
                }, "回环代理已连接");
            });
            tun = Item(menu.Items, "启动受保护 TUN…", delegate
            {
                Run(delegate
                {
                    Check(Desktop.Elevate("start-tun", selected));
                }, "TUN 已连接");
            });
            stop = Item(menu.Items, "断开连接", delegate
            {
                Run(delegate
                {
                    var g = Desktop.Guard();
                    if (g == "ACTIVE" || g == "ARMING" || g == "STOPPING")
                        Check(Desktop.Elevate("stop-tun", null));
                    else
                        Desktop.Python("stop");
                }, "连接已停止");
            });
            recover = Item(menu.Items, "恢复网络（解除 SGFG 阻断）…", delegate
            {
                Run(delegate
                {
                    Check(Desktop.Elevate("recover", null));
                }, "SGFG 阻断已解除");
            });
            picker = Item(menu.Items, "切换节点", null);
            SetNodes(Desktop.Value("KnownNodes","A,B,C").Split(','));
            menu.Items.Add(new ToolStripSeparator());
            autoLogin = Item(menu.Items, "登录时显示托盘", delegate
            {
                Desktop.AtLogon(!Desktop.AtLogon());
                Refresh();
            });
            autoConnect = Item(menu.Items, "登录时自动连接（回环）", delegate
            {
                bool enable = Desktop.Value("AutoConnect", "1") != "1";
                Desktop.Save("AutoConnect", enable ? "1" : "0");
                if (enable)
                    Desktop.AtLogon(true);
                Refresh();
            });
            Item(menu.Items, "查看状态", delegate
            {
                Run(delegate
                {
                    string raw = Desktop.Python("status");
                    events.BeginInvoke((Action)delegate
                    {
                        var state = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(raw);
                        MessageBox.Show("守护服务  " + GuardText(Desktop.S(state, "guard")) + "\n连接状态  " + Desktop.S(state, "phase") + "\n节点  " + Desktop.S(state, "node") + "\n应用代理  127.0.0.1:17888", "SGFG 状态", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    });
                }, null);
            });
            Item(menu.Items, "退出托盘", delegate
            {
                ExitThread();
            });
            icons["idle"] = Draw(Color.FromArgb(97, 113, 129));
            icons["on"] = Draw(Color.FromArgb(18, 139, 91));
            icons["locked"] = Draw(Color.FromArgb(185, 48, 50));
            icons["pending"] = Draw(Color.FromArgb(187, 127, 18));
            icon.Icon = icons["idle"];
            icon.Text = "SGFG";
            icon.ContextMenuStrip = menu;
            icon.Visible = true;
            icon.DoubleClick += delegate
            {
                ShowManager();
            };
            menu.Opening += delegate
            {
                Refresh();
            };
            logonPending = logon && Desktop.Value("AutoConnect", "1") == "1";
            timer.Interval = 1350;
            timer.Tick += delegate
            {
                Tick();
            };
            timer.Start();
            Refresh();
            if (open) ShowManager();
            Task.Factory.StartNew(delegate {
                try {
                    var value=Desktop.Managed("nodes",null);
                    var list=((System.Collections.IEnumerable)value["items"]).Cast<Dictionary<string,object>>().Select(x=>Convert.ToString(x["id"])).ToArray();
                    events.BeginInvoke((Action)delegate{SetNodes(list);});
                } catch(Exception) { }
            });
        }
        internal void SetNodes(IEnumerable<string> values)
        {
            string[] ids=values.Select(Desktop.Node).Distinct().ToArray();
            if (ids.Length==0 || nodes.Keys.SequenceEqual(ids)) return;
            nodes.Clear();
            while (picker.DropDownItems.Count>0) picker.DropDownItems[0].Dispose();
            foreach (var value in ids) {
                string n=value;
                nodes[n]=Item(picker.DropDownItems,n,delegate{SelectNode(n);});
            }
            Desktop.Save("KnownNodes",String.Join(",",ids));
        }
        internal void SelectNode(string n)
        {
            Desktop.Node(n);
            if(!Desktop.UserSession()) { Desktop.Save("NextNode",n); Refresh(); return; }
            Run(delegate { Desktop.Python("switch","--node",n); Desktop.Save("NextNode",n); }, "当前节点为 "+n);
        }
        void ShowManager()
        {
            string original=Path.Combine(Path.GetDirectoryName(Desktop.Home),@"SGFG-NG\sgfg-ng.exe");
            string exe=File.Exists(original) ? original : Path.Combine(Desktop.Home,"SGFG-Vue.exe");
            using(var child=Process.Start(new ProcessStartInfo(exe,"--manage"){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(exe)})){}
        }
        internal void ConnectionAction(string action)
        {
            var item=action=="connect"?local:action=="tun"?tun:action=="recover"?recover:stop;
            if(item.Enabled)item.PerformClick();
        }
        static ToolStripMenuItem Item(ToolStripItemCollection group, string label, Action click)
        {
            var x = new ToolStripMenuItem(label);
            if (click != null)
                x.Click += delegate
                {
                    click();
                };
            group.Add(x);
            return x;
        }
        static Icon Draw(Color c)
        {
            using (var b = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(b))
            using (var fill = new SolidBrush(c))
            using (var line = new Pen(Color.White, 2.5f))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                Point[] shape = { new Point(16, 1), new Point(29, 7), new Point(27, 20), new Point(21, 27), new Point(16, 31), new Point(8, 25), new Point(4, 18), new Point(3, 7) };
                g.FillPolygon(fill, shape);
                g.DrawLines(line, new[] { new Point(9, 16), new Point(14, 21), new Point(24, 10) });
                IntPtr h = b.GetHicon();
                try
                {
                    using (var temp = Icon.FromHandle(h))
                        return (Icon)temp.Clone();
                }
                finally { DestroyIcon(h); }
            }
        }
        static string GuardText(string g)
        {
            switch (g)
            {
                case "IDLE":
                    return "就绪";
                case "ACTIVE":
                    return "TUN 保护中";
                case "LOCKED":
                    return "故障阻断中";
                case "ARMING":
                    return "正在启用保护";
                case "STOPPING":
                    return "正在断开";
                case "OFFLINE":
                    return "服务未运行";
                default:
                    return "服务无响应";
            }
        }
        static void Check(int rc)
        {
            if (rc != 0)
                throw new InvalidOperationException("操作未完成。请查看状态。");
        }
        void Refresh()
        {
            string guard = Desktop.Guard();
            var state = Desktop.State(guard);
            bool active = Desktop.UserSession();
            bool blocked = guard == "LOCKED";
            bool available = guard == "IDLE";
            string phase = Desktop.S(state, "phase");
            var text = blocked ? "故障阻断中 · 请明确恢复网络" : busy ? "正在处理" : active ? (phase == "running" ? (Desktop.S(state, "mode") == "tun" ? "TUN" : "回环代理") + " · 节点 " + Desktop.S(state, "node") : "正在连接") :
                        (available ? "已断开 · 守护服务就绪" : GuardText(guard));
            if (!blocked && phase == "switching")
                text = "正在切换至节点 " + Desktop.S(state, "switch_target");
            headline.Text = text;
            icon.Text = "SGFG · " + text;
            icon.Icon = icons[blocked ? "locked" : busy ? "pending" : active ? "on" : "idle"];
            local.Enabled = !busy && !active && available;
            tun.Enabled = local.Enabled;
            stop.Enabled = !busy && active;
            recover.Enabled = !busy && (blocked || guard == "OFFLINE" || guard == "UNAVAILABLE");
            autoLogin.Checked = Desktop.AtLogon();
            autoConnect.Checked = Desktop.Value("AutoConnect", "1") == "1";
            string preference = Desktop.Value("NextNode", "B");
            selected = nodes.ContainsKey(preference) ? preference : nodes.Keys.FirstOrDefault() ?? "B";
            string current = active ? Desktop.S(state, "node") : selected;
            if(active && phase=="running" && !String.IsNullOrEmpty(current) && Desktop.Value("LastNode","")!=current)
                Desktop.Save("LastNode",current);
            var known=Desktop.Value("KnownNodes","A,B,C").Split(',');
            if(!nodes.Keys.SequenceEqual(known)) {
                try {SetNodes(known);}catch(ArgumentException) { }
            }
            foreach (var kv in nodes)
            {
                kv.Value.Checked = kv.Key == current;
                kv.Value.Enabled = !busy && (!active || phase == "running");
            }
        }
        void Tick()
        {
            if(show.WaitOne(0)) ShowManager();
            if (quit.WaitOne(0))
            {
                ExitThread();
                return;
            }
            if (probe.WaitOne(0))
            {
                int hr = ShellResult();
                Desktop.Save("ShellIconResult", hr);
                Desktop.Save("TrayPid", Process.GetCurrentProcess().Id);
                ack.Set();
            }
            if (logonPending && !busy)
            {
                string g = Desktop.Guard();
                if (Desktop.UserSession() || g == "LOCKED" || ++attempts > 45)
                    logonPending = false;
                else if (g == "IDLE")
                {
                    logonPending = false;
                    string n=Desktop.Value("LoginNode","B");
                    if(n=="@last")n=Desktop.Value("LastNode",selected);
                    if(!nodes.ContainsKey(n))n=selected;
                    Run(delegate
                    {
                        Desktop.Python("start", "--node", n);
                    }, "已自动连接 "+n+" 的回环代理");
                }
            }
            if (!busy)
                Refresh();
            if(!geoBusy && DateTime.UtcNow>=nextGeo) {
                geoBusy=true; nextGeo=DateTime.UtcNow.AddMinutes(5);
                Task.Factory.StartNew(delegate {
                    try {Desktop.Managed("geo-tick",null);} catch(Exception) { }
                    try {events.BeginInvoke((Action)delegate{geoBusy=false;});} catch(InvalidOperationException) { }
                });
            }
        }
        int ShellResult()
        {
            try
            {
                var fields = typeof(NotifyIcon).GetFields(BindingFlags.Instance | BindingFlags.NonPublic);
                var f = fields.First(x => typeof(NativeWindow).IsAssignableFrom(x.FieldType));
                var id = fields.First(x => x.FieldType == typeof(int) && x.Name.TrimStart('_').Equals("id", StringComparison.OrdinalIgnoreCase));
                var key = new IconId { cbSize = (uint)Marshal.SizeOf(typeof(IconId)), hwnd = ((NativeWindow)f.GetValue(icon)).Handle, id = Convert.ToUInt32(id.GetValue(icon)) };
                Rect rect;
                return Shell_NotifyIconGetRect(ref key, out rect);
            }
            catch { return -1; }
        }
        void Run(Action action, string success)
        {
            if (busy)
                return;
            busy = true;
            Refresh();
            Task.Factory.StartNew(delegate
            {
                string error = null;
                try
                {
                    action();
                }
                catch (Exception ex) { error = ex.Message; }
                try
                {
                    events.BeginInvoke((Action)delegate
                    {
                        busy = false;
                        Refresh();
                        var msg = error ?? success;
                        if (!String.IsNullOrEmpty(msg))
                            icon.ShowBalloonTip(3500, "SGFG", msg.Length > 230 ? msg.Substring(0, 230) : msg, error == null ? ToolTipIcon.Info : ToolTipIcon.Warning);
                    });
                }
                catch (InvalidOperationException) { }
            });
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                timer.Stop();
                timer.Dispose();
                icon.Visible = false;
                icon.Dispose();
                menu.Dispose();
                foreach (var kv in icons)
                    kv.Value.Dispose();
                events.Dispose();
                quit.Dispose();
                probe.Dispose();
                ack.Dispose();
                show.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
