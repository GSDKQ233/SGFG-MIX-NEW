using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace SgfgDesktop
{
    internal static class Diagnostics
    {
        static int Port(TcpListener l)
        {
            return ((IPEndPoint)l.LocalEndpoint).Port;
        }
        static bool Echo(TcpListener listener)
        {
            using (var c = new TcpClient(((IPEndPoint)listener.LocalEndpoint).AddressFamily))
            {
                try
                {
                    var ar = c.BeginConnect(((IPEndPoint)listener.LocalEndpoint).Address, Port(listener), null, null);
                    using (ar.AsyncWaitHandle)
                    {
                        if (!ar.AsyncWaitHandle.WaitOne(1700))
                            return false;
                        c.EndConnect(ar);
                    }
                }
                catch (SocketException) { return false; }
                using (var peer = listener.AcceptTcpClient())
                {
                    c.ReceiveTimeout = peer.ReceiveTimeout = 1800;
                    c.GetStream().WriteByte(0x53);
                    if (peer.GetStream().ReadByte() != 0x53)
                        throw new IOException("canary payload mismatch");
                    peer.GetStream().WriteByte(0x47);
                    return c.GetStream().ReadByte() == 0x47;
                }
            }
        }
        static void Require(bool ok, string message)
        {
            if (!ok)
                throw new InvalidOperationException(message);
        }
        internal static int Lease(int p4, int p6)
        {
            if (!Control.Elevated())
                throw new UnauthorizedAccessException();
            using (var w = new Wfp(true, true))
            {
                Require(w.Present(), "missing scoped canary policy");
                w.Transaction(delegate
                {
                    w.Canary(true, 4, p4, Desktop.Exe);
                    w.Canary(true, 6, p6, Desktop.Exe);
                }, true);
                Console.Out.WriteLine("CANARY-READY");
                Console.Out.Flush();
                Console.In.ReadLine();
            }
            return 0;
        }
        internal static void SaveReport(Dictionary<string, object> result)
        {
            string runId = (string)result["runId"];
            Guid parsed;
            if (!Guid.TryParseExact(runId, "N", out parsed)) throw new InvalidDataException("Invalid guard validation ID.");
            string path = Path.Combine(Desktop.Shared, "guard-selftest.json");
            string temp = Path.Combine(Desktop.Shared, "guard-selftest-" + runId + ".tmp");
            File.WriteAllText(temp, new JavaScriptSerializer().Serialize(result), new UTF8Encoding(false));
            if (File.Exists(path)) File.Replace(temp, path, null);
            else File.Move(temp, path);
        }

        internal static int Run(bool checkService, string requestedId)
        {
            if (!Control.Elevated())
                throw new UnauthorizedAccessException("Validation requires administrator rights.");
            string id = requestedId ?? Guid.NewGuid().ToString("N");
            Guid parsed;
            if (!Guid.TryParseExact(id, "N", out parsed)) throw new InvalidDataException("Invalid guard validation ID.");
            var result = new Dictionary<string, object>();
            result["utc"] = DateTime.UtcNow.ToString("o");
            result["runId"] = id;
            bool ok = false;
            TcpListener v4 = null, v6 = null;
            Process owner = null;
            bool created = false;
            try
            {
                if(checkService)Require(Control.Ask("STATUS")=="IDLE","Run the canary with SGFG Guard idle.");
                result["servicePeerVerified"]=checkService;
                Link wan = null;
                foreach (uint idx in Link.DefaultRoutes())
                {
                    try
                    {
                        var temp = Link.Physical(idx);
                        if (temp.Name.IndexOf("mihomo", StringComparison.OrdinalIgnoreCase) < 0 && temp.Name.IndexOf("clash", StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            wan = temp;
                            break;
                        }
                    }
                    catch (Exception) { }
                }
                Require(wan != null, "no physical IPv4 uplink available for the validation plan");
                var mock = new Link
                {
                    Luid = wan.Luid ^ 0x100000000UL,
                    Index = 0xffffffff,
                    Name = "validation only",
                    Addresses = new[] { IPAddress.Parse("172.30.233.1"), IPAddress.Parse("fd87:391d:34b4::1") }
                };
                using (var w = new Wfp(false, false))
                {
                    Require(!w.Present(), "production guard already armed");
                    w.Transaction(delegate
                    {
                        w.AddObjects();
                        w.AddBarrier();
                        w.AddLive(wan, mock);
                    }, false);
                    Require(!w.Present(), "validation transaction did not roll back");
                }
                result["productionFilterPlanValidatedAndAborted"] = true;
                v4 = new TcpListener(IPAddress.Loopback, 0);
                v4.Start();
                v6 = new TcpListener(IPAddress.IPv6Loopback, 0);
                v6.Server.DualMode = false;
                v6.Start();
                Require(Echo(v4) && Echo(v6), "loopback controls failed");
                result["initialIPv4AndIPv6"] = true;
                using (var w = new Wfp(false, true))
                {
                    if (w.Present())
                        w.Remove(); // only the signed identity of this canary namespace
                    w.Transaction(delegate
                    {
                        w.AddObjects();
                        w.Canary(false, 4, Port(v4), Desktop.Exe);
                        w.Canary(false, 6, Port(v6), Desktop.Exe);
                    }, true);
                    created = true;
                }
                Require(!Echo(v4) && !Echo(v6), "scoped persistent barrier failed");
                result["scopedDualStackBlocked"] = true;
                var info = new ProcessStartInfo(Desktop.Exe, "canary-lease " + Port(v4) + " " + Port(v6))
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                owner = Process.Start(info);
                var ack = owner.StandardOutput.ReadLineAsync();
                Require(ack.Wait(7000) && ack.Result == "CANARY-READY", "dynamic permit helper did not start");
                Require(Echo(v4) && Echo(v6), "scoped dynamic traffic failed");
                result["liveExceptionPermitted"] = true;
                owner.Kill();
                Require(owner.WaitForExit(5000), "canary could not terminate");
                owner.Dispose();
                owner = null;
                Require(!Echo(v4) && !Echo(v6), "traffic escaped after owner termination");
                result["afterForcedExitIPv4AndIPv6Blocked"] = true;
                using (var w = new Wfp(false, true))
                {
                    Require(w.Present(), "persistent barrier disappeared");
                    w.Remove();
                }
                created = false;
                Require(Echo(v4) && Echo(v6), "explicit restoration failed");
                result["explicitRecoveryRestoredBoth"] = true;
                ok = true;
            }
            catch (Exception e) { result["error"] = e.Message; }
            finally
            {
                if (owner != null)
                {
                    try
                    {
                        if (!owner.HasExited)
                        {
                            owner.Kill();
                            owner.WaitForExit(3000);
                        }
                    }
                    finally { owner.Dispose(); }
                }
                if (created)
                {
                    try
                    {
                        using (var w = new Wfp(false, true))
                            w.Remove();
                    }
                    catch (Exception e) { result["cleanupError"] = e.Message; ok = false; }
                }
                if (v4 != null)
                    v4.Stop();
                if (v6 != null)
                    v6.Stop();
                result["passed"] = ok;
                string json = new JavaScriptSerializer().Serialize(result);
                SaveReport(result);
                Console.WriteLine(json);
            }
            return ok ? 0 : 1;
        }
    }
}
