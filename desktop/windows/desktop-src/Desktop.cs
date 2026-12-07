using System;
using System.Collections.Generic;
using System.ComponentModel;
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
    internal sealed class ProtectedStopTarget
    {
        internal readonly string Session, Generation;
        internal static string Field(Dictionary<string,object> state,string key)
        {
            object value;
            return state!=null&&state.TryGetValue(key,out value)?value as string:null;
        }
        internal static bool Valid(string value)
        {
            return value != null && System.Text.RegularExpressions.Regex.IsMatch(value, @"\A[0-9a-f]{32}\z");
        }
        internal ProtectedStopTarget(string session, string generation)
        {
            if(!Valid(session)||!Valid(generation))throw new ArgumentException("Invalid protected Stop identity.");
            Session=session; Generation=generation;
        }
        internal static ProtectedStopTarget Parse(string[] args,int count)
        {
            if(count==1)return null; // Existing explicit stop-tun: capture the current protected generation.
            if(count!=3)throw new ArgumentException("Use stop-tun [session generation].");
            return new ProtectedStopTarget(args[1],args[2]);
        }
        internal static bool IsLiveGuard(string guard)
        {
            return guard=="ACTIVE"||guard=="ARMING"||guard=="STOPPING";
        }
        internal static bool IsLivePhase(string phase)
        {
            return phase=="starting"||phase=="running"||phase=="switching"||phase=="reloading"||phase=="stopping";
        }
        internal static ProtectedStopTarget RequireLive(string guard,Dictionary<string,object> state,ProtectedStopTarget expected)
        {
            if(!IsLiveGuard(guard))
                throw new InvalidOperationException("The requested protected TUN session is no longer active. No Stop was sent.");
            if(Field(state,"mode")!="tun"||!IsLivePhase(Field(state,"phase")))
                throw new InvalidOperationException("The current protected TUN identity is unavailable. Refresh status before Stop.");
            string sid=Field(state,"session"),gen=Field(state,"generation");
            if(!Valid(sid)||!Valid(gen))
                throw new InvalidOperationException("The protected TUN generation is not ready. Refresh status before Stop.");
            var current=new ProtectedStopTarget(sid,gen);
            if(expected!=null&&(!String.Equals(current.Session,expected.Session,StringComparison.Ordinal)||
                !String.Equals(current.Generation,expected.Generation,StringComparison.Ordinal)))
                throw new InvalidOperationException("The protected TUN session changed. No Stop was sent.");
            return current;
        }
    }
    // Pure tray policy: a cached file is not proof of a live connection. The
    // Stop scope is immutable and survives the worker queue and possible UAC.
    internal sealed class TraySessionView
    {
        internal readonly string Mode, Phase, LocalSession;
        internal readonly bool Active, Available, Blocked, KnownGuard, Connected, Pending;
        internal readonly ProtectedStopTarget Protected;
        internal bool CanStop { get { return Protected!=null||LocalSession!=null; } }
        internal TraySessionView(string guard,bool active,Dictionary<string,object> state,bool proxyScopeOpen)
        {
            Mode=ProtectedStopTarget.Field(state,"mode");
            Phase=ProtectedStopTarget.Field(state,"phase");
            Active=active; Available=guard=="IDLE"; Blocked=guard=="LOCKED";
            bool protectedGuard=ProtectedStopTarget.IsLiveGuard(guard);
            KnownGuard=Available||Blocked||protectedGuard;
            string session=ProtectedStopTarget.Field(state,"session");
            string generation=ProtectedStopTarget.Field(state,"generation");
            bool livePhase=ProtectedStopTarget.IsLivePhase(Phase);
            if(active&&ProtectedStopTarget.Valid(session))
            {
                if(protectedGuard&&Mode=="tun"&&livePhase&&ProtectedStopTarget.Valid(generation))
                    Protected=new ProtectedStopTarget(session,generation);
                else if(Available&&Mode=="proxy"&&proxyScopeOpen&&(livePhase||Phase=="error"))
                    LocalSession=session;
            }
            object authentication;
            bool authenticated=state!=null&&state.TryGetValue("authenticated",out authentication)&&
                authentication is bool&&(bool)authentication;
            Connected=Phase=="running"&&authenticated&&((guard=="ACTIVE"&&Protected!=null)||LocalSession!=null);
            Pending=guard=="ARMING"||guard=="STOPPING"||
                (active&&livePhase&&Phase!="running"&&((Available&&Mode=="proxy")||(protectedGuard&&Mode=="tun")));
        }
        internal void Stop(Action<ProtectedStopTarget> stopProtected,Action<string> stopLocal)
        {
            if(Protected!=null) stopProtected(Protected);
            else if(LocalSession!=null) stopLocal(LocalSession);
            else throw new InvalidOperationException("无法确认要停止的会话，请刷新状态后重试。");
        }
    }

    internal static class Desktop
    {
        [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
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
                    throw new System.TimeoutException("服务没有及时响应，请稍后在「查看状态」里确认结果。");
                }
                var result = ok.Result.Trim();
                var error = err.Result.Trim();
                if (p.ExitCode != 0)
                    throw new InvalidOperationException(error.Length > 0 ? error : result);
                return result;
            }
        }
        internal const int ElevationCancelled = 1223; // Win32 ERROR_CANCELLED, not access denied.
        const string CallerUiArgument = "--caller-ui";
        static bool ProtectedAction(string op)
        {
            return op == "start-tun" || op == "stop-tun" || op == "recover" || op == "sync-protected";
        }
        internal static int Elevate(string action, string node, bool callerUi = true, ProtectedStopTarget stopTarget = null)
        {
            Trusted();
            if (!ProtectedAction(action))
                throw new ArgumentException();
            if(action=="stop-tun")
            {
                // Capture before runas, check again in the elevated instance.
                // Client IDs can narrow the operation, never authorize it.
                string observed=Guard();
                stopTarget=ProtectedStopTarget.RequireLive(observed,State(observed),stopTarget);
            }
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
                    Python("stop", "--tun", "--stop-identity", stopTarget.Session, stopTarget.Generation);
                return 0;
            }
            if (action == "start-tun" && Link.ClashOwnsRoute())
                throw new InvalidOperationException("Clash TUN owns a default route.");
            // ShellExecute cannot redirect stderr across elevation. Only an allowlisted
            // operation, a validated node or two fixed hex IDs, and a presentation flag.
            string targetArgs=action=="start-tun"?" "+Node(node):
                action=="stop-tun"?" "+stopTarget.Session+" "+stopTarget.Generation:String.Empty;
            var info = new ProcessStartInfo(Exe, action + targetArgs + (callerUi ? " " + CallerUiArgument : String.Empty))
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Home,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            Process child;
            try { child = Process.Start(info); }
            catch (Win32Exception e)
            {
                // A dismissed consent prompt is a completed interaction, not a second modal.
                if (e.NativeErrorCode == ElevationCancelled) return ElevationCancelled;
                throw;
            }
            using (var p = child)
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
                return new JavaScriptSerializer { MaxJsonLength = 65536 }.Deserialize<Dictionary<string, object>>(File.ReadAllText(f, Encoding.UTF8))
                    ?? new Dictionary<string,object>();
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
        internal static bool UserProxySession(string session)
        {
            if(!ProtectedStopTarget.Valid(session)) return false;
            try
            {
                using(var e=EventWaitHandle.OpenExisting(SessionEventName()+"-ProxyStop-"+session,
                    System.Security.AccessControl.EventWaitHandleRights.Synchronize))
                    return true;
            }
            catch(WaitHandleCannotBeOpenedException) { return false; }
            catch(UnauthorizedAccessException) { return false; }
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
            // The environment marker also reaches the helper via sgfg.py stop. The
            // fixed argument carries the same display preference across runas.
            bool uiArg = args.Length > 1 && args[args.Length - 1] == CallerUiArgument;
            bool callerUi = uiArg || Environment.GetEnvironmentVariable("SGFG_DESKTOP_CALLER_UI") == "1";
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
                int actionArgs=args.Length-(uiArg?1:0);
                if(op=="stop-tun")
                    return Elevate(op,null,callerUi,ProtectedStopTarget.Parse(args,actionArgs));
                if (ProtectedAction(op))
                    return Elevate(op, actionArgs >= 2 ? Node(args[1]) : "B", callerUi);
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
                        // Draw the tray icon and menu at the real system DPI instead of letting Windows stretch a 96 DPI bitmap.
                        try { SetProcessDPIAware(); } catch (EntryPointNotFoundException) { }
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
                    // WinExe does not always have a console. Write the redirected
                    // stderr handle directly, independent of the current OEM code page.
                    byte[] bytes = Encoding.UTF8.GetBytes(e.Message + Environment.NewLine);
                    var stderr = Console.OpenStandardError();
                    stderr.Write(bytes, 0, bytes.Length);
                    stderr.Flush();
                }
                catch { }
                try
                {
                    if (ProtectedAction(op) && !callerUi)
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
        readonly SgfgRenderer renderer = new SgfgRenderer();
        readonly ToolStripMenuItem headline, local, tun, stop, recover, autoLogin, autoConnect, settings;
        readonly Dictionary<string, ToolStripMenuItem> nodes = new Dictionary<string, ToolStripMenuItem>();
        readonly EventWaitHandle quit, probe, ack, show;
        readonly ToolStripMenuItem picker;
        DateTime nextGeo = DateTime.UtcNow.AddSeconds(12);
        DateTime lastOpen = DateTime.MinValue;
        string lastOpenArgument;
        bool geoBusy;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Timer spinner = new System.Windows.Forms.Timer();
        readonly System.Windows.Forms.Control events = new System.Windows.Forms.Control();
        readonly Dictionary<string, Icon> icons = new Dictionary<string, Icon>();
        readonly List<Icon> busyFrames = new List<Icon>();
        readonly Dictionary<string, Bitmap> dots = new Dictionary<string, Bitmap>();
        readonly Dictionary<ToolStripMenuItem, Glyph> glyphs = new Dictionary<ToolStripMenuItem, Glyph>();
        readonly List<Bitmap> art = new List<Bitmap>();
        Snapshot last;
        int statusVersion;
        bool polling, pollAgain;
        int artSize;
        bool artDark;
        readonly Font menuFont, headFont;
        bool busy, logonPending; int attempts, frame; string selected = "B", look = "";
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
        internal Tray(bool logon, bool open)
        {
            selected = Desktop.Value("NextNode", "B");
            show = new EventWaitHandle(false, EventResetMode.AutoReset, Desktop.Name + ".show");
            quit = new EventWaitHandle(false, EventResetMode.AutoReset, Desktop.Name + ".quit");
            probe = new EventWaitHandle(false, EventResetMode.AutoReset, Desktop.Name + ".probe");
            ack = new EventWaitHandle(false, EventResetMode.ManualReset, Desktop.Name + ".ack");
            events.CreateControl();
            var force = events.Handle;
            menuFont = new Font("Microsoft YaHei UI", 9f);
            headFont = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
            menu.Renderer = renderer;
            menu.Font = menuFont;
            menu.ShowImageMargin = true;
            menu.ShowCheckMargin = false;
            menu.Padding = Scaled(2, 5, 2, 5);
            menu.DropShadowEnabled = true;

            headline = Item(menu.Items, "正在读取状态", null, Glyph.None);
            headline.Font = headFont;
            headline.Padding = Scaled(2, 7, 8, 7);
            renderer.Headers.Add(headline);
            headline.Click += delegate { ShowMain(); };
            menu.Items.Add(new ToolStripSeparator());
            Item(menu.Items, "打开主界面", ShowMain, Glyph.Window);
            Item(menu.Items, "桌面管理", ShowManager, Glyph.Manage);
            menu.Items.Add(new ToolStripSeparator());
            local = Item(menu.Items, "连接本机代理", delegate
            {
                Run(delegate
                {
                    Desktop.Python("start", "--node", selected);
                }, "本机代理已连接");
            }, Glyph.Plug);
            tun = Item(menu.Items, "启动受保护 TUN…", delegate
            {
                Run(delegate
                {
                    Check(Desktop.Elevate("start-tun", selected));
                }, "TUN 已连接");
            }, Glyph.Shield);
            stop = Item(menu.Items, "断开连接", delegate
            {
                var scope=last==null?null:last.View;
                if(scope==null||!scope.CanStop) { Refresh(); return; }
                Run(delegate
                {
                    scope.Stop(target=>Check(Desktop.Elevate("stop-tun",null,true,target)),
                        session=>Desktop.Python("stop","--local-session",session));
                }, "连接已停止", true);
            }, Glyph.Stop);
            picker = Item(menu.Items, "切换节点", null, Glyph.Nodes);
            picker.DropDown.Renderer = renderer;
            picker.DropDown.Font = menuFont;
            picker.DropDown.Padding = Scaled(2, 5, 2, 5);
            ((ToolStripDropDownMenu)picker.DropDown).ShowImageMargin = false;
            ((ToolStripDropDownMenu)picker.DropDown).ShowCheckMargin = true;
            SetNodes(Desktop.Value("KnownNodes","A,B,C").Split(','));
            recover = Item(menu.Items, "恢复网络…", delegate
            {
                Run(delegate
                {
                    Check(Desktop.Elevate("recover", null));
                }, "网络已恢复");
            }, Glyph.Lifebuoy);
            menu.Items.Add(new ToolStripSeparator());
            settings = Item(menu.Items, "登录行为", null, Glyph.Gear);
            settings.DropDown.Renderer = renderer;
            settings.DropDown.Font = menuFont;
            settings.DropDown.Padding = Scaled(2, 5, 2, 5);
            ((ToolStripDropDownMenu)settings.DropDown).ShowImageMargin = false;
            ((ToolStripDropDownMenu)settings.DropDown).ShowCheckMargin = true;
            autoLogin = Item(settings.DropDownItems, "登录时显示托盘", delegate
            {
                Desktop.AtLogon(!Desktop.AtLogon());
                Refresh();
            }, Glyph.None);
            autoConnect = Item(settings.DropDownItems, "登录时自动连接本机代理", delegate
            {
                bool enable = Desktop.Value("AutoConnect", "1") != "1";
                Desktop.Save("AutoConnect", enable ? "1" : "0");
                if (enable)
                    Desktop.AtLogon(true);
                Refresh();
            }, Glyph.None);
            Item(menu.Items, "查看状态", delegate
            {
                Run(delegate
                {
                    string raw = Desktop.Python("status");
                    events.BeginInvoke((Action)delegate
                    {
                        var state = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(raw);
                        MessageBox.Show("守护服务　" + GuardText(Desktop.S(state, "guard")) + "\n连接状态　" + PhaseText(Desktop.S(state, "phase")) + "\n当前节点　" + Blank(Desktop.S(state, "node")) + "\n应用代理　127.0.0.1:17888", "SGFG 状态", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    });
                }, null);
            }, Glyph.Info);
            menu.Items.Add(new ToolStripSeparator());
            Item(menu.Items, "退出托盘", delegate
            {
                ExitThread();
            }, Glyph.Exit);

            Palette.Use(Palette.SystemDark());
            BuildArt();
            SystemEvents.UserPreferenceChanged += OnSystemChange;
            SystemEvents.DisplaySettingsChanged += OnSystemChange;

            icon.Icon = icons["idle"];
            look = "idle";
            icon.Text = "SGFG";
            icon.ContextMenuStrip = menu;
            icon.Visible = true;
            // A single left click opens the main window; right click keeps the menu.
            icon.MouseClick += delegate(object sender, MouseEventArgs e)
            {
                if (e.Button == MouseButtons.Left)
                    ShowMain();
            };
            icon.BalloonTipClicked += delegate { ShowMain(); };
            menu.Opening += delegate
            {
                Refresh();
            };
            menu.Opened += delegate { Art.RoundCorners(menu); };
            picker.DropDown.Opened += delegate { Art.RoundCorners(picker.DropDown); };
            settings.DropDown.Opened += delegate { Art.RoundCorners(settings.DropDown); };
            logonPending = logon && Desktop.Value("AutoConnect", "1") == "1";
            timer.Interval = 1350;
            timer.Tick += delegate
            {
                Tick();
            };
            timer.Start();
            spinner.Interval = 110;
            spinner.Tick += delegate
            {
                frame = (frame + 1) % busyFrames.Count;
                icon.Icon = busyFrames[frame];
            };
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
                nodes[n]=Item(picker.DropDownItems,"节点 "+n,delegate{SelectNode(n);},Glyph.None);
            }
            Desktop.Save("KnownNodes",String.Join(",",ids));
        }
        internal void SelectNode(string n)
        {
            Desktop.Node(n);
            if(!Desktop.UserSession()) { Desktop.Save("NextNode",n); Refresh(); return; }
            Run(delegate { Desktop.Python("switch","--node",n); Desktop.Save("NextNode",n); }, "当前节点为 "+n);
        }
        void Launch(string argument)
        {
            var now = DateTime.UtcNow;
            if (argument == lastOpenArgument && (now - lastOpen).TotalMilliseconds < 700) return;
            lastOpen = now;
            lastOpenArgument = argument;
            string original=Path.Combine(Path.GetDirectoryName(Desktop.Home),@"SGFG-NG\sgfg-ng.exe");
            string exe=File.Exists(original) ? original : Path.Combine(Desktop.Home,"SGFG-Vue.exe");
            try {
                using(var child=Process.Start(new ProcessStartInfo(exe,argument){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(exe)})){}
            } catch(Exception e) {
                icon.ShowBalloonTip(3500, "SGFG", "无法打开界面：" + e.Message, ToolTipIcon.Warning);
            }
        }
        void ShowManager() { Launch("--manage"); }
        void ShowMain() { Launch("--home"); }
        internal void ConnectionAction(string action)
        {
            var item=action=="connect"?local:action=="tun"?tun:action=="recover"?recover:stop;
            if(item.Enabled)item.PerformClick();
        }
        ToolStripMenuItem Item(ToolStripItemCollection group, string label, Action click, Glyph glyph)
        {
            var x = new ToolStripMenuItem(label);
            x.Padding = Scaled(2, 5, 8, 5);
            if (glyph != Glyph.None)
            {
                glyphs[x] = glyph;
                x.ImageScaling = ToolStripItemImageScaling.None;
                if (artSize > 0)
                    x.Image = Glyphed(glyph);
            }
            if (click != null)
                x.Click += delegate
                {
                    click();
                };
            group.Add(x);
            return x;
        }
        static string Blank(string s) { return String.IsNullOrEmpty(s) ? "—" : s; }
        static string PhaseText(string p)
        {
            switch (p)
            {
                case "running": return "运行中";
                case "switching": return "正在切换节点";
                case "starting": return "正在连接";
                case "stopping": return "正在断开";
                case "reloading": return "正在重载规则";
                case "stopped": return "已停止";
                case "error": return "出错";
                case "": case null: return "未连接";
                default: return p;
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
                    return "网络已隔离";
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
            if (rc == Desktop.ElevationCancelled)
                throw new OperationCanceledException("已取消 Windows 授权，本次操作未执行。");
            if (rc != 0)
                throw new InvalidOperationException("操作没有完成，请在「查看状态」里确认后再试。");
        }
        // Second tooltip line while connected: how long, and where traffic went.
        static string Detail(Dictionary<string, object> state)
        {
            var parts = new List<string>();
            double since;
            if (Double.TryParse(Desktop.S(state, "since"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out since) && since > 0)
            {
                var span = DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(since);
                if (span.TotalSeconds >= 0)
                    parts.Add(span.TotalHours >= 1 ? "已连接 " + (int)span.TotalHours + " 小时 " + span.Minutes + " 分" : "已连接 " + Math.Max(1, (int)span.TotalMinutes) + " 分钟");
            }
            object raw;
            var flows = state.TryGetValue("flows", out raw) ? raw as Dictionary<string, object> : null;
            if (flows != null)
            {
                long proxy = 0, direct = 0;
                foreach (var kv in flows)
                {
                    long n;
                    if (!Int64.TryParse(Convert.ToString(kv.Value), out n)) continue;
                    // node-physical carries the tunnel itself. Only count application outbounds.
                    if (kv.Key.StartsWith("omhy_", StringComparison.Ordinal))
                        proxy += n;
                    else if (kv.Key.StartsWith("direct_", StringComparison.Ordinal))
                        direct += n;
                }
                if (proxy + direct > 0)
                    parts.Add("代理 " + Count(proxy) + " · 直连 " + Count(direct));
            }
            return parts.Count == 0 ? "" : "\n" + String.Join(" · ", parts);
        }
        static string Count(long n) { return n >= 10000 ? (n / 1000) + "k" : n.ToString(); }
        static Padding Scaled(int l, int t, int r, int b)
        {
            float k = Art.Scale();
            return new Padding((int)Math.Round(l * k), (int)Math.Round(t * k), (int)Math.Round(r * k), (int)Math.Round(b * k));
        }
        Bitmap Glyphed(Glyph g)
        {
            var b = Art.Draw(g, Palette.Brand, artSize);
            art.Add(b);
            return b;
        }
        // Icons and glyphs are drawn for the current DPI and theme, and redrawn when either changes.
        void BuildArt()
        {
            int size = Math.Max(16, SystemInformation.SmallIconSize.Width);
            bool dark = Palette.Dark;
            if (size == artSize && dark == artDark && icons.Count > 0) return;
            bool iconsChanged = size != artSize || icons.Count == 0;
            artSize = size; artDark = dark;
            var oldIcons = new List<Icon>();
            if (iconsChanged)
            {
                oldIcons.AddRange(icons.Values); oldIcons.AddRange(busyFrames);
                icons.Clear(); busyFrames.Clear();
                icons["idle"] = Art.TrayIcon(Palette.IconIdle, Palette.IconIdle, false, -1, size);
                icons["on"] = Art.TrayIcon(Palette.IconBrand, Palette.IconOn, true, -1, size);
                icons["locked"] = Art.TrayIcon(Palette.IconDanger, Palette.IconDanger, true, -1, size);
                for (int i = 0; i < 8; i++)
                    busyFrames.Add(Art.TrayIcon(Palette.IconBrand, Palette.IconAmber, true, i * 45, size));
            }
            var oldArt = new List<Bitmap>(art);
            art.Clear();
            dots["idle"] = Glyphed(Glyph.Dot, Palette.Idle);
            dots["on"] = Glyphed(Glyph.Dot, Palette.Brand);
            dots["locked"] = Glyphed(Glyph.Dot, Palette.Danger);
            dots["pending"] = Glyphed(Glyph.Dot, Palette.Amber);
            foreach (var kv in glyphs)
                kv.Key.Image = Glyphed(kv.Value);
            if (look != "")
            {
                headline.Image = dots[look];
                if (look == "pending") icon.Icon = busyFrames[frame % busyFrames.Count];
                else icon.Icon = icons[look];
            }
            else headline.Image = dots["idle"];
            foreach (var b in oldArt) b.Dispose();
            foreach (var i in oldIcons) i.Dispose();
        }
        Bitmap Glyphed(Glyph g, Color c)
        {
            var b = Art.Draw(g, c, artSize);
            art.Add(b);
            return b;
        }
        void OnSystemChange(object sender, EventArgs e)
        {
            try
            {
                events.BeginInvoke((Action)delegate
                {
                    Palette.Use(Palette.SystemDark());
                    BuildArt();
                    menu.Invalidate(true);
                });
            }
            catch (InvalidOperationException) { }
        }
        void Show(string state)
        {
            headline.Image = dots[state];
            renderer.HeaderTint = state == "locked" ? Palette.SakuraSoft : state == "pending" ? Palette.AmberSoft : state == "on" ? Palette.BrandSoft : Palette.IdleSoft;
            if (state == "pending")
            {
                if (!spinner.Enabled) { frame = 0; icon.Icon = busyFrames[0]; spinner.Start(); }
            }
            else
            {
                spinner.Stop();
                if (look != state) icon.Icon = icons[state];
            }
            look = state;
        }
        // Reading the guard service can block for seconds (pipe connect 2.2 s, reply 6.5 s),
        // so it runs off the UI thread; the menu always paints from the latest snapshot.
        sealed class Snapshot
        {
            internal string Guard, AutoConnect, NextNode, KnownNodes;
            internal Dictionary<string, object> State;
            internal TraySessionView View;
            internal bool Active, AtLogon;
            internal static Snapshot Read()
            {
                var x = new Snapshot();
                x.Guard = Desktop.Guard();
                x.State = Desktop.State(x.Guard);
                x.Active = Desktop.UserSession();
                bool scopedProxy=x.Active&&x.Guard=="IDLE"&&Desktop.S(x.State,"mode")=="proxy"&&
                    Desktop.UserProxySession(Desktop.S(x.State,"session"));
                x.View=new TraySessionView(x.Guard,x.Active,x.State,scopedProxy);
                x.AtLogon = Desktop.AtLogon();
                x.AutoConnect = Desktop.Value("AutoConnect", "1");
                x.NextNode = Desktop.Value("NextNode", "B");
                x.KnownNodes = Desktop.Value("KnownNodes", "A,B,C");
                return x;
            }
        }
        void Refresh()
        {
            if (last != null)
                Apply(last);
            Poll();
        }
        void ClearStatus(string message,string style)
        {
            last=null;
            headline.Text=message;
            icon.Text="SGFG · "+message;
            Show(style);
            local.Enabled=tun.Enabled=stop.Enabled=recover.Enabled=picker.Enabled=false;
        }
        void Poll()
        {
            if (polling) { pollAgain = true; return; }
            polling = true;
            int version=statusVersion;
            Task.Factory.StartNew(delegate
            {
                Snapshot snap = null;
                try { snap = Snapshot.Read(); }
                catch (Exception) { }
                try
                {
                    events.BeginInvoke((Action)delegate
                    {
                        polling = false;
                        if(version==statusVersion)
                        {
                            if(snap==null) ClearStatus("暂时无法确认连接状态","idle");
                            else { last=snap; Apply(snap); }
                        }
                        if (pollAgain) { pollAgain = false; Poll(); }
                    });
                }
                catch (InvalidOperationException) { }
            });
        }
        void Apply(Snapshot snap)
        {
            string guard = snap.Guard;
            var state = snap.State;
            var view=snap.View;
            string text;
            if(view.Blocked) text="网络已隔离 · 右键选择「恢复网络」";
            else if(!view.KnownGuard) text=GuardText(guard);
            else if(busy) text="正在处理…";
            else if(view.Connected)
                text=(view.Mode=="tun"?"受保护 TUN":"本机代理")+" · 节点 "+Desktop.S(state,"node");
            else if(view.Pending)
                text=view.Phase=="switching"?"正在切换至节点 "+Desktop.S(state,"switch_target"):
                    view.Phase=="reloading"?"正在重载规则":
                    guard=="ARMING"||guard=="STOPPING"?GuardText(guard):PhaseText(view.Phase);
            else if(!view.Active&&view.Available) text="未连接 · 守护服务就绪";
            else if(guard=="ACTIVE") text="TUN 保护中 · 连接来源未确认";
            else text="未确认当前连接 · 请查看状态";
            headline.Text = text;
            var tip="SGFG · "+text+(view.Connected&&!busy?Detail(state):String.Empty);
            icon.Text=tip.Length>63?tip.Substring(0,63):tip;
            Show(view.Blocked?"locked":!view.KnownGuard?"idle":busy||view.Pending?"pending":view.Connected?"on":"idle");
            local.Enabled=!busy&&!view.Active&&view.Available;
            tun.Enabled=local.Enabled;
            stop.Enabled=!busy&&view.CanStop;
            recover.Enabled=!busy&&(view.Blocked||!view.KnownGuard);
            autoLogin.Checked = snap.AtLogon;
            autoConnect.Checked = snap.AutoConnect == "1";
            string preference = snap.NextNode;
            selected = nodes.ContainsKey(preference) ? preference : nodes.Keys.FirstOrDefault() ?? "B";
            string current=view.Connected?Desktop.S(state,"node"):selected;
            if(view.Connected&&!String.IsNullOrEmpty(current)&&Desktop.Value("LastNode","")!=current)
                Desktop.Save("LastNode",current);
            var known=snap.KnownNodes.Split(',');
            if(!nodes.Keys.SequenceEqual(known)) {
                try {SetNodes(known);}catch(ArgumentException) { }
            }
            picker.Text = String.IsNullOrEmpty(current) ? "切换节点" : "切换节点（当前 " + current + "）";
            picker.Enabled=!busy&&(view.Connected||!view.Active&&view.Available);
            foreach(var kv in nodes)
            {
                kv.Value.Checked=kv.Key==current;
                kv.Value.Enabled=picker.Enabled;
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
            if (logonPending && !busy && last != null)
            {
                string g = last.Guard;
                if (last.Active || g == "LOCKED" || ++attempts > 45)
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
                    }, "已自动连接 "+n+" 的本机代理");
                }
            }
            if (!busy)
                Poll();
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
        void Run(Action action, string success, bool resample=false)
        {
            if (busy)
                return;
            busy = true;
            Refresh();
            Task.Factory.StartNew(delegate
            {
                string error = null;
                bool cancelled = false;
                try
                {
                    action();
                }
                catch (OperationCanceledException ex) { error = ex.Message; cancelled = true; }
                catch (Exception ex) { error = ex.Message; }
                try
                {
                    events.BeginInvoke((Action)delegate
                    {
                        busy = false;
                        if(resample)
                        {
                            ++statusVersion; // Ignore a poll started before this Stop finished.
                            ClearStatus("正在重新确认连接状态…","pending");
                        }
                        Refresh();
                        var msg = error ?? success;
                        if (!String.IsNullOrEmpty(msg))
                            icon.ShowBalloonTip(3500, error == null || cancelled ? "SGFG" : "SGFG · 操作没有完成", msg.Length > 230 ? msg.Substring(0, 230) : msg, error == null || cancelled ? ToolTipIcon.Info : ToolTipIcon.Warning);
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
                spinner.Stop();
                spinner.Dispose();
                icon.Visible = false;
                icon.Dispose();
                menu.Dispose();
                foreach (var kv in icons)
                    kv.Value.Dispose();
                foreach (var f in busyFrames)
                    f.Dispose();
                SystemEvents.UserPreferenceChanged -= OnSystemChange;
                SystemEvents.DisplaySettingsChanged -= OnSystemChange;
                foreach (var b in art)
                    b.Dispose();
                menuFont.Dispose();
                headFont.Dispose();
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
