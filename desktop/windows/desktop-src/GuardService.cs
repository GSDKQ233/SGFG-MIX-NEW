using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace SgfgDesktop
{
    internal static class ServiceEntry
    {
        internal static void Trace(string text)
        {
            try {
                string dir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"SGFGDesktop");
                File.AppendAllText(Path.Combine(dir,"service-start.log"),DateTimeOffset.Now.ToString("o")+" "+text+Environment.NewLine,Encoding.UTF8);
            } catch(Exception) { }
        }
        [STAThread] public static int Main(string[] args)
        {
            if(args.Length!=1 || args[0]!="service")return Desktop.RunDesktop(args);
            // Enter the service dispatcher before touching any desktop/profile or WFP objects.
            try { Trace("enter SCM dispatcher"); ServiceBase.Run(new GuardService()); return 0; }
            catch(Exception e){Trace("SCM dispatcher failed: "+e); return 1;}
        }
    }
    internal sealed class GuardPolicy : IDisposable
    {
        readonly object gate = new object();
        string phase;
        long lease;
        Link wan, tun;
        Wfp live;
        Process backend;
        FileStream imageLock;
        DateTime lastPing;
        readonly Timer clock;
        internal GuardPolicy()
        {
            using (var w = new Wfp(false, false))
                phase = w.Present() ? "LOCKED" : "IDLE";
            clock = new Timer(Tick, null, 1000, 1000);
        }
        internal static void Audit(string message)
        {
            try
            {
                EventLog.WriteEntry(Control.Service, message, EventLogEntryType.Information);
            }
            catch (Exception) { }
        }
        void Set(string state)
        {
            phase = state;
            Audit("TUN guard: " + state);
        }
        void CloseLive()
        {
            if (live != null)
            {
                try
                {
                    live.Dispose();
                    live = null;
                }
                catch (Exception e) { Environment.FailFast("Failed to revoke SGFG dynamic WFP exceptions.", e); }
            }
        }
        void ForgetBackend()
        {
            // Detach first. A failed handle close must not leave a disposed
            // Process for a later explicit recovery to inspect.
            var oldProcess = backend;
            var oldLock = imageLock;
            backend = null;
            imageLock = null;
            try { if (oldProcess != null) oldProcess.Dispose(); }
            finally { if (oldLock != null) oldLock.Dispose(); }
        }
        void Seal(string why)
        {
            if (phase == "IDLE" || phase == "LOCKED")
                return;
            try
            {
                CloseLive();
            }
            finally { Set("LOCKED"); Audit("Active TUN permits withdrawn: " + why); }
        }
        void Tick(object unused)
        {
            lock (gate)
            {
                try
                {
                    if (phase == "ACTIVE")
                    {
                        if (backend == null || backend.HasExited)
                        {
                            Seal("backend exit");
                            return;
                        }
                        if ((DateTime.UtcNow - lastPing).TotalSeconds > 18)
                        {
                            Seal("controller heartbeat lost");
                            return;
                        }
                        if (Link.ClashOwnsRoute())
                        {
                            Seal("competing Mihomo route");
                            return;
                        }
                        RequireSoleBackend(backend.Id);
                        var now = Link.Tun();
                        var currentWan = Link.Physical(wan.Index);
                        if (now.Luid != tun.Luid || !Link.DefaultRoutes().Contains(now.Index) || currentWan.Luid != wan.Luid ||
                           !new HashSet<IPAddress>(currentWan.Addresses).SetEquals(wan.Addresses))
                            Seal("network or TUN interface changed");
                    }
                    else if (phase == "ARMING" && (DateTime.UtcNow - lastPing).TotalSeconds > 45)
                        Seal("backend startup timeout");
                    else if (phase == "STOPPING" && (DateTime.UtcNow - lastPing).TotalSeconds > 40)
                        Seal("incomplete shutdown");
                }
                catch (Exception ex) { try { Seal("network inspection failed"); } catch (Exception) { } Audit("Guard monitor: " + ex.Message); }
            }
        }
        internal string Status()
        {
            lock (gate)
            {
                return phase;
            }
        }
        static void RequireSoleBackend(int allowed)
        {
            foreach (var process in Process.GetProcessesByName("sing-box"))
            {
                using (process)
                {
                    if (process.Id == allowed || process.HasExited)
                        continue;
                    string path;
                    try
                    {
                        path = process.MainModule.FileName;
                    }
                    catch (System.ComponentModel.Win32Exception) { if (process.HasExited) continue; throw; }
                    if (String.Equals(path, Wfp.Backend, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Another instance of the pinned sing-box is active.");
                }
            }
        }
        internal void Arm(long id, uint index)
        {
            lock (gate)
            {
                if (phase != "IDLE" || lease != 0)
                    throw new InvalidOperationException("guard is " + phase + "; use explicit recovery if locked");
                if (Link.ClashOwnsRoute())
                    throw new InvalidOperationException("Mihomo owns a default route");
                if (Link.HasTun())
                    throw new InvalidOperationException("SGFG adapter already exists");
                RequireSoleBackend(0);
                wan = Link.Physical(index);
                if (Wfp.HashFile(Wfp.Backend) != Wfp.BackendSha)
                    throw new InvalidOperationException("untrusted sing-box image");
                using (var w = new Wfp(false, false))
                {
                    if (w.Present())
                    {
                        Set("LOCKED");
                        throw new InvalidOperationException("previous SGFG quarantine requires recovery");
                    }
                    w.Transaction(delegate
                    {
                        w.AddObjects();
                        w.AddBarrier();
                    }, true);
                }
                lease = id;
                lastPing = DateTime.UtcNow;
                Set("ARMING");
            }
        }
        void Owner(long id)
        {
            if (id == 0 || id != lease)
                throw new InvalidOperationException("not this TUN control session");
        }
        static Link WaitForTun(Process process)
        {
            var clock = Stopwatch.StartNew();
            InvalidOperationException pending = null;
            do
            {
                if (process.HasExited)
                    throw new InvalidOperationException("sing-box exited before SGFG TUN became ready");
                if (Link.ClashOwnsRoute())
                    throw new InvalidOperationException("Mihomo owns a default route");
                try
                {
                    var link = Link.Tun();
                    if (!Link.DefaultRoutes().Contains(link.Index))
                        throw new InvalidOperationException("SGFG default route is missing");
                    return link;
                }
                catch (InvalidOperationException ex)
                {
                    pending = ex;
                }
                Thread.Sleep(100);
            } while (clock.Elapsed < TimeSpan.FromSeconds(5));
            throw new InvalidOperationException("SGFG TUN readiness timed out: " + pending.Message, pending);
        }

        // Framework Process.Exited can run while holding the Process monitor.
        // Never take the guard gate under that monitor: RELEASE/Dispose holds the
        // gate while it queries or disposes the same Process. Recheck the captured
        // instance and phase on a separate work item; Tick still polls independently.
        internal static void QueueBackendExit(object gate, Func<bool> remainsActive, Action withdraw)
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                lock (gate)
                {
                    if (remainsActive()) withdraw();
                }
            });
        }

        internal void Ready(long id, int supervisor, int pid)
        {
            lock (gate)
            {
                Owner(id);
                if (phase != "ARMING")
                    throw new InvalidOperationException("not arming");
                try
                {
                    if (Link.ClashOwnsRoute())
                        throw new InvalidOperationException("Mihomo owns a default route");
                    imageLock = File.Open(Wfp.Backend, FileMode.Open, FileAccess.Read, FileShare.Read);
                    if (Wfp.HashFile(Wfp.Backend) != Wfp.BackendSha)
                        throw new InvalidOperationException("sing-box image changed");
                    backend = Process.GetProcessById(pid);
                    if (!String.Equals(backend.MainModule.FileName, Wfp.Backend, StringComparison.OrdinalIgnoreCase) ||
                       Control.ParentId(backend) != supervisor || backend.HasExited)
                        throw new InvalidOperationException("unrelated backend process");
                    RequireSoleBackend(pid);
                    // The loopback listener can appear before Windows finishes creating and
                    // configuring Wintun. Keep the persistent barrier in place while waiting.
                    tun = WaitForTun(backend);
                    if (Link.Physical(wan.Index).Luid != wan.Luid)
                        throw new InvalidOperationException("physical uplink changed during TUN setup");
                    var watched = backend;
                    watched.Exited += delegate
                    {
                        QueueBackendExit(gate, () => Object.ReferenceEquals(backend, watched) && phase == "ACTIVE",
                                         () => Seal("backend terminated"));
                    };
                    watched.EnableRaisingEvents = true;
                    live = new Wfp(true, false);
                    live.Transaction(delegate
                    {
                        live.AddLive(wan, tun);
                    }, true);
                    if (backend.HasExited)
                        throw new InvalidOperationException("backend ended during guard setup");
                    lastPing = DateTime.UtcNow;
                    Set("ACTIVE");
                }
                catch { Seal("incomplete activation"); throw; }
            }
        }
        internal void Ping(long id)
        {
            lock (gate)
            {
                Owner(id);
                if (phase != "ACTIVE")
                    throw new InvalidOperationException("guard is " + phase);
                lastPing = DateTime.UtcNow;
            }
        }
        internal void Hold(long id)
        {
            lock (gate)
            {
                Owner(id);
                if (phase != "ACTIVE" || backend == null || backend.HasExited)
                {
                    Seal("abnormal stop");
                    throw new InvalidOperationException("guard remains locked");
                }
                CloseLive();
                lastPing = DateTime.UtcNow;
                Set("STOPPING");
            }
        }
        private void RequireRetired()
        {
            for (int i = 0; phase == "STOPPING" && i < 35 && Link.HasTun(); i++)
                Thread.Sleep(100);
            if (phase != "STOPPING" || backend == null || !backend.HasExited || Link.HasTun())
                throw new InvalidOperationException("backend or SGFG adapter is still present");
        }

        // A switch keeps the original authenticated lease and the persistent
        // WFP barrier. Only an explicit Release or Recover can remove it.
        internal void Next(long id)
        {
            lock (gate)
            {
                Owner(id);
                RequireRetired();
                if (Link.ClashOwnsRoute() || Link.Physical(wan.Index).Luid != wan.Luid)
                    throw new InvalidOperationException("uplink changed or Mihomo owns a default route");
                using (var w = new Wfp(false, false))
                    if (!w.Present()) throw new InvalidOperationException("persistent TUN protection is missing");
                ForgetBackend();
                lastPing = DateTime.UtcNow;
                Set("ARMING");
            }
        }

        internal static void CommitRemoval(Action remove, Action reportIdle, Action closeSession, Action<bool> auditCloseFailure)
        {
            bool committed = false;
            try
            {
                // Wfp.Remove returns only after its removal transaction commits.
                remove();
                committed = true;
                reportIdle();
            }
            finally
            {
                try { closeSession(); }
                catch (Exception) { auditCloseFailure(committed); }
            }
        }
        void RemoveBarrierAndReportIdle()
        {
            var w = new Wfp(false, false);
            CommitRemoval(w.Remove, delegate { lease = 0; Set("IDLE"); }, w.Dispose,
                committed => Audit(committed
                    ? "TUN guard: closing the WFP session failed after committed removal; Guard remains IDLE."
                    : "TUN guard: closing the WFP session also failed before removal committed."));
        }
        internal void Release(long id)
        {
            lock (gate)
            {
                Owner(id);
                RequireRetired();
                ForgetBackend();
                RemoveBarrierAndReportIdle();
            }
        }
        internal void Gone(long id)
        {
            lock (gate)
            {
                if (id != 0 && lease == id)
                {
                    try
                    {
                        Seal("controller disconnected");
                    }
                    finally { lease = 0; }
                }
            }
        }
        internal void Recover()
        {
            lock (gate)
            {
                if (phase == "IDLE")
                    return;
                if (lease != 0 || phase != "LOCKED" || Link.HasTun() || (backend != null && !backend.HasExited))
                    throw new InvalidOperationException("stop the SGFG session and wait for its adapter before recovery");
                foreach (var p in Process.GetProcessesByName("sing-box"))
                {
                    using (p)
                    {
                        try
                        {
                            if (!p.HasExited && String.Equals(p.MainModule.FileName, Wfp.Backend, StringComparison.OrdinalIgnoreCase))
                                throw new InvalidOperationException("installed sing-box is still running");
                        }
                        catch (ArgumentException) { }
                    }
                }
                CloseLive();
                ForgetBackend();
                RemoveBarrierAndReportIdle();
            }
        }
        public void Dispose()
        {
            clock.Dispose();
            lock (gate)
            {
                try
                {
                    Seal("Windows service stopped");
                }
                finally { ForgetBackend(); }
            }
        }
    }
    internal static class Control
    {
        internal const string Service = "SGFGGuard", Pipe = "SGFG.Desktop.Guard.v1";
        [DllImport("kernel32.dll", SetLastError = true)] internal static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle h, out uint pid);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle h, out uint pid);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenSCManager(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenService(IntPtr manager, string service, uint access);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool QueryServiceStatusEx(IntPtr h, int level, [Out] byte[] b, int size, out int need);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
        [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr p, int info, [Out] IntPtr[] b, int length, out int returned);
        internal static int ParentId(Process p)
        {
            IntPtr[] v = new IntPtr[6];
            int n;
            int code = NtQueryInformationProcess(p.Handle, 0, v, IntPtr.Size * 6, out n);
            if (code != 0 || n != IntPtr.Size * 6)
                throw new InvalidOperationException("cannot verify process parent");
            return checked((int)v[5].ToInt64());
        }
        internal static uint ServicePid()
        {
            IntPtr scm = OpenSCManager(null, null, 1);
            if (scm == IntPtr.Zero)
                return 0;
            try
            {
                IntPtr svc = OpenService(scm, Service, 4);
                if (svc == IntPtr.Zero)
                    return 0;
                try
                {
                    byte[] b = new byte[36];
                    int n;
                    return QueryServiceStatusEx(svc, 0, b, b.Length, out n) && BitConverter.ToUInt32(b, 4) == 4 ? BitConverter.ToUInt32(b, 28) : 0;
                }
                finally { CloseServiceHandle(svc); }
            }
            finally { CloseServiceHandle(scm); }
        }
        internal static string ReadLine(Stream input)
        {
            var sb = new StringBuilder();
            while (sb.Length <= 240)
            {
                int c = input.ReadByte();
                if (c < 0)
                    return null;
                if (c == 10)
                    return sb.ToString();
                if (c < 32 || c > 126)
                    throw new InvalidDataException("invalid guard message");
                sb.Append((char)c);
            }
            throw new InvalidDataException("guard message too long");
        }
        internal static void WriteLine(Stream stream, string value)
        {
            byte[] data = Encoding.ASCII.GetBytes(value + "\n");
            stream.Write(data, 0, data.Length);
            stream.Flush();
        }
        internal static string Ask(string action)
        {
            using (var pipe = new NamedPipeClientStream(".", Pipe, PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.Synchronize, PipeOptions.None, TokenImpersonationLevel.Impersonation, HandleInheritability.None))
            {
                pipe.Connect(2200);
                uint pid;
                if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out pid) || pid == 0 || pid != ServicePid())
                    throw new InvalidOperationException("unexpected guard service identity");
                using (var timeout = new Timer(delegate
                {
                    try
                    {
                        pipe.Dispose();
                    }
                    catch (Exception) { }
                }, null, 6500, Timeout.Infinite))
                {
                    WriteLine(pipe, action);
                    string reply = ReadLine(pipe);
                    if (reply == null || !reply.StartsWith("OK ", StringComparison.Ordinal))
                        throw new InvalidOperationException(reply ?? "guard disconnected");
                    return reply.Substring(3);
                }
            }
        }
        internal static bool Elevated()
        {
            using (var i = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(i).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }
    internal sealed class GuardService : ServiceBase
    {
        GuardPolicy policy; volatile bool stopping; NamedPipeServerStream pending;
        readonly object sync = new object(); readonly HashSet<NamedPipeServerStream> readers = new HashSet<NamedPipeServerStream>();
        long next; Thread listener;
        internal GuardService()
        {
            ServiceName = Control.Service;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }
        static NamedPipeServerStream NewPipe()
        {
            var acl = new PipeSecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            var userIo = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.WriteAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.WriteExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), userIo, AccessControlType.Allow));
            return new NamedPipeServerStream(Control.Pipe, PipeDirection.InOut, 24, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 2048, 2048, acl);
        }
        protected override void OnStart(string[] args)
        {
            ServiceEntry.Trace("OnStart received");
            Desktop.Trusted();
            stopping=false;
            listener=new Thread(Bootstrap){IsBackground=true};
            listener.Start();
        }
        void Bootstrap()
        {
            string previous=null;
            while(!stopping){
                GuardPolicy candidate=null;
                try {
                    candidate=new GuardPolicy();
                    lock(sync) {
                        if(stopping){candidate.Dispose();return;}
                        pending=NewPipe();policy=candidate;candidate=null;
                    }
                    ServiceEntry.Trace("WFP and local control ready: "+policy.Status());
                    Listen();return;
                } catch(Exception e) {
                    if(candidate!=null)candidate.Dispose();
                    if(stopping)return;
                    if(previous!=e.Message){ServiceEntry.Trace("guard initialization: "+e);previous=e.Message;}
                    Thread.Sleep(1000);
                }
            }
        }
        void Listen()
        {
            while (!stopping)
            {
                NamedPipeServerStream p;
                lock (sync)
                {
                    if (stopping)
                        return;
                    p = pending;
                }
                try
                {
                    p.WaitForConnection();
                    lock (sync)
                    {
                        if (stopping)
                        {
                            p.Dispose();
                            return;
                        }
                        readers.Add(p);
                        pending = null;
                    }
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        Serve(p);
                    });
                    lock (sync)
                    {
                        while (!stopping && readers.Count >= 22)
                            Monitor.Wait(sync, 250);
                        if (stopping)
                            return;
                        pending = NewPipe();
                    }
                }
                catch (Exception)
                {
                    if (stopping)
                        return;
                    try
                    {
                        p.Dispose();
                    }
                    catch (Exception) { }
                    Thread.Sleep(250);
                    lock (sync)
                    {
                        if (!stopping && pending == p)
                            pending = null;
                        if (!stopping && pending == null)
                            pending = NewPipe();
                    }
                }
            }
        }
        void Serve(NamedPipeServerStream p)
        {
            long id = Interlocked.Increment(ref next);
            bool owning = false;
            using (var timeout = new Timer(delegate
            {
                try
                {
                    p.Dispose();
                }
                catch (Exception) { }
            }, null, 6000, Timeout.Infinite))
            {
                try
                {
                    bool admin = false, checkedAdmin = false;
                    uint client;
                    if (!Control.GetNamedPipeClientProcessId(p.SafePipeHandle, out client))
                        throw new InvalidOperationException("unknown pipe client");
                    while (!stopping)
                    {
                        string line = Control.ReadLine(p);
                        if (line == null)
                            break;
                        string[] a = line.Split(' ');
                        string cmd = a[0];
                        string result;
                        if (cmd == "STATUS" && a.Length == 1)
                        {
                            result = policy.Status();
                        }
                        else
                        {
                            if (!checkedAdmin)
                            {
                                p.RunAsClient(delegate
                                {
                                    admin = Control.Elevated();
                                });
                                checkedAdmin = true;
                            }
                            if (!admin)
                                throw new UnauthorizedAccessException("administrator approval required");
                            if (cmd == "ARM" && !owning && a.Length == 2)
                            {
                                uint idx = uint.Parse(a[1], CultureInfo.InvariantCulture);
                                policy.Arm(id, idx);
                                owning = true;
                            }
                            else if (cmd == "READY" && owning && a.Length == 2)
                                policy.Ready(id, checked((int)client), int.Parse(a[1], CultureInfo.InvariantCulture));
                            else if (cmd == "PING" && owning && a.Length == 1)
                                policy.Ping(id);
                            else if (cmd == "HOLD" && owning && a.Length == 1)
                                policy.Hold(id);
                            else if (cmd == "NEXT" && owning && a.Length == 1)
                                policy.Next(id);
                            else if (cmd == "RELEASE" && owning && a.Length == 1)
                            {
                                policy.Release(id);
                                owning = false;
                            }
                            else if (cmd == "RECOVER" && !owning && a.Length == 1)
                                policy.Recover();
                            else
                                throw new InvalidOperationException("unknown guard operation");
                            result = policy.Status();
                        }
                        Control.WriteLine(p, "OK " + result);
                        if (!owning)
                            break;
                        timeout.Change(result == "ARMING" ? 50000 : result == "STOPPING" ? 45000 : 22000, Timeout.Infinite);
                    }
                }
                catch (Exception e) { try { string msg = e.Message.Replace('\r', ' ').Replace('\n', ' '); Control.WriteLine(p, "ERR " + msg.Substring(0, Math.Min(185, msg.Length))); } catch (Exception) { } }
                finally { try { policy.Gone(id); } finally { try { p.Dispose(); } catch (Exception) { } lock (sync) { readers.Remove(p); Monitor.PulseAll(sync); } } }
            }
        }
        protected override void OnStop()
        {
            stopping = true;
            lock (sync)
            {
                if (pending != null)
                    pending.Dispose();
                foreach (var p in readers.ToArray())
                    p.Dispose();
                Monitor.PulseAll(sync);
            }
            if (listener != null)
                listener.Join(3000);
            if (policy != null)
                policy.Dispose();
        }
        protected override void OnShutdown()
        {
            OnStop();
        }
    }
}
