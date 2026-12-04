// Windows x64 WFP management ABI. Layouts and the persistent-deny/dynamic-permit
// design were checked against the Windows SDK and SGFG-MIX-NEW b57d5c6/internal/tunrun.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Threading;

namespace SgfgDesktop
{
    internal sealed class Memory : IDisposable
    {
        private readonly List<IntPtr> memory = new List<IntPtr>();
        private readonly List<IntPtr> wfp = new List<IntPtr>();
        internal IntPtr Bytes(byte[] bytes)
        {
            IntPtr p = Marshal.AllocHGlobal(Math.Max(1, bytes.Length));
            memory.Add(p);
            Marshal.Copy(bytes, 0, p, bytes.Length);
            return p;
        }
        internal IntPtr Value<T>(T value) where T : struct
        {
            IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(T)));
            memory.Add(p);
            Marshal.StructureToPtr(value, p, false);
            return p;
        }
        internal IntPtr ArrayOf<T>(IList<T> values) where T : struct
        {
            int size = Marshal.SizeOf(typeof(T));
            if (values.Count == 0)
                return IntPtr.Zero;
            IntPtr p = Marshal.AllocHGlobal(size * values.Count);
            memory.Add(p);
            for (int i = 0; i < values.Count; i++)
                Marshal.StructureToPtr(values[i], IntPtr.Add(p, size * i), false);
            return p;
        }
        internal IntPtr Text(string text)
        {
            IntPtr p = Marshal.StringToHGlobalUni(text);
            memory.Add(p);
            return p;
        }
        internal IntPtr Security(string sddl, bool blob)
        {
            RawSecurityDescriptor sd = new RawSecurityDescriptor(sddl);
            byte[] data = new byte[sd.BinaryLength];
            sd.GetBinaryForm(data, 0);
            return blob ? Value(new Wfp.Blob { Size = (uint)data.Length, Data = Bytes(data) }) : Bytes(data);
        }
        internal IntPtr AppId(string path)
        {
            IntPtr b;
            Wfp.Check(Wfp.FwpmGetAppIdFromFileName0(path, out b), "get WFP app ID");
            wfp.Add(b);
            return b;
        }
        public void Dispose()
        {
            foreach (IntPtr p in wfp)
            {
                IntPtr q = p;
                Wfp.FwpmFreeMemory0(ref q);
            }
            for (int i = memory.Count - 1; i >= 0; i--)
                Marshal.FreeHGlobal(memory[i]);
        }
    }
    internal sealed class Link
    {
        internal ulong Luid;
        internal uint Index;
        internal string Name;
        internal IPAddress[] Addresses;
        private static bool IsNetTun(NetworkInterface x)
        {
            return x.Name.Equals("SGFG-singbox", StringComparison.OrdinalIgnoreCase);
        }
        internal static bool HasTun()
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(IsNetTun);
        }
        private static Link Read(NetworkInterface x)
        {
            Guid g = new Guid(x.Id);
            ulong luid;
            uint index;
            Wfp.Check(Wfp.ConvertInterfaceGuidToLuid(ref g, out luid), "network interface LUID");
            Wfp.Check(Wfp.ConvertInterfaceLuidToIndex(ref luid, out index), "network interface index");
            return new Link
            {
                Luid = luid,
                Index = index,
                Name = x.Name,
                Addresses = x.GetIPProperties().UnicastAddresses
                .Select(a => a.Address).Where(a => !IPAddress.IsLoopback(a)).ToArray()
            };
        }
        internal static Link Tun()
        {
            NetworkInterface n = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(x => IsNetTun(x) && x.OperationalStatus == OperationalStatus.Up);
            if (n == null || n.Description.IndexOf("sing-tun", StringComparison.OrdinalIgnoreCase) < 0)
                throw new InvalidOperationException("SGFG TUN adapter is not ready");
            Link l = Read(n);
            if (!l.Addresses.Contains(IPAddress.Parse("172.30.233.1")) || !l.Addresses.Contains(IPAddress.Parse("fd87:391d:34b4::1")))
                throw new InvalidOperationException("unexpected SGFG TUN addresses");
            return l;
        }
        private static bool Hardware(ulong luid)
        {
            // MIB_IF_ROW2, netioapi.h, x64. The prefix through InterfaceAndOperStatusFlags
            // is SDK-stable; reserve more than the complete row for the remaining counters.
            byte[] row = new byte[2048];
            Buffer.BlockCopy(BitConverter.GetBytes(luid), 0, row, 0, 8);
            Wfp.Check(Wfp.GetIfEntry2(row), "read hardware interface flags");
            return (row[1152] & 1) != 0;
        }
        internal static Link Physical(uint index)
        {
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    n.NetworkInterfaceType == NetworkInterfaceType.Tunnel || IsNetTun(n))
                    continue;
                Link l = Read(n);
                if (l.Index == index && Hardware(l.Luid) && DefaultRoutes().Contains(l.Index) && l.Addresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork))
                    return l;
            }
            throw new InvalidOperationException("selected physical default interface is no longer available");
        }
        // MIB_IPFORWARD_TABLE2 on AMD64: table starts at +8, each MIB_IPFORWARD_ROW2 is 104 bytes.
        internal static HashSet<uint> DefaultRoutes()
        {
            IntPtr table;
            Wfp.Check(Wfp.GetIpForwardTable2(0, out table), "read default routes");
            try
            {
                var indexes = new HashSet<uint>();
                int count = Marshal.ReadInt32(table);
                if (count < 0 || count > 262144)
                    throw new InvalidDataException("unexpected route count");
                for (int i = 0; i < count; i++)
                {
                    IntPtr row = IntPtr.Add(table, 8 + 104 * i);
                    int prefix = Marshal.ReadByte(row, 40);
                    int family = Marshal.ReadInt16(row, 12);
                    if ((family == 2 || family == 23) && prefix <= 1)
                        indexes.Add(unchecked((uint)Marshal.ReadInt32(row, 8)));
                }
                return indexes;
            }
            finally { Wfp.FreeMibTable(table); }
        }
        internal static bool ClashOwnsRoute()
        {
            HashSet<uint> routes = DefaultRoutes();
            return NetworkInterface.GetAllNetworkInterfaces().Any(n => n.OperationalStatus == OperationalStatus.Up &&
                (n.Name.IndexOf("Mihomo", StringComparison.OrdinalIgnoreCase) >= 0 || n.Name.IndexOf("clash", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 n.Description.IndexOf("Mihomo", StringComparison.OrdinalIgnoreCase) >= 0 || n.Description.IndexOf("clash", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 n.Description.IndexOf("Meta Tunnel", StringComparison.OrdinalIgnoreCase) >= 0) && routes.Contains(Read(n).Index));
        }
    }
    internal sealed class Wfp : IDisposable
    {
        internal static readonly string Backend = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"SGFG\sing-box-1.14.7\sing-box.exe");
        internal const string BackendSha = "314ef85ceff7a847c8c44d99cbfabfb906b1c00e227655ad38b1dbbb2aa563a3";
        internal static string HashFile(string p)
        {
            using (var f = File.OpenRead(p))
            using (var h = SHA256.Create())
                return BitConverter.ToString(h.ComputeHash(f)).Replace("-", "").ToLowerInvariant();
        }
        internal static void Check(uint e, string action)
        {
            if (e != 0)
                throw new InvalidOperationException(action + " (0x" + e.ToString("x8") + ")");
        }
        internal const uint NoProvider = 0x80320005, NoFilter = 0x80320003, NoSub = 0x80320007;
        internal static readonly Guid Owner = new Guid("f7cb90e0-ea0f-4c63-b3db-29df6827fd1d"), Sub = new Guid("3570b432-84cf-4cab-8dfd-de37124c3806");
        internal static readonly Guid LabOwner = new Guid("727519e9-d15a-4d9e-920f-5b93c555ada8"), LabSub = new Guid("667bfa4b-c03a-433c-855e-b5c279885269");
        static readonly string[] Layer4 = { "c38d57d1-05a7-4c33-904f-7fbceee60e82", "09e61aea-d214-46e2-9b21-b26b0b2f28c8", "1e5c9fae-8a84-4135-a331-950b54229ecd", "1247d66d-0b60-4a15-8d44-7155d0f53a0c" };
        static readonly string[] Layer6 = { "4a72393b-319f-44bc-84c3-ba54dcb3b6b4", "e1735bde-013f-4655-b351-a49e15762df0", "a3b3ab6b-3564-488c-9117-f34e82142763", "55a650e1-5f0a-4eca-a653-88f53b26aa8c" };
        const string Flags = "632ce23b-5167-435c-86d7-e903684aa80c", LocalIf = "4cd62a49-59c3-4969-b7f3-bda5d32890a4", NextIf = "93ae8f5b-7f6f-4719-98c8-14e97429ef04",
            App = "d78e1e87-8644-4ea5-9437-d809ecefc971", User = "af043a0a-b34d-4f86-979c-c90371af6e66", Src = "d9ee00de-c1ef-4617-bfe3-ffd8f5a08957",
            Proto = "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7", Port = "c35a604d-d22b-4e1a-91b4-68f674ee674b";
        const string Sddl = "O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)";
        const uint Block = 0x1001, Permit = 0x1002;
        const string Label = "SGFG Desktop TUN guard v1";
        [StructLayout(LayoutKind.Sequential)]
        internal struct Blob
        {
            internal uint Size; internal IntPtr Data;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Display
        {
            internal IntPtr Name, Description;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Provider
        {
            internal Guid Key; internal Display Display; internal uint Flags; internal Blob Data; internal IntPtr Service;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Sublayer
        {
            internal Guid Key; internal Display Display; internal uint Flags; internal IntPtr Owner; internal Blob Data; internal ushort Weight;
        }
        [StructLayout(LayoutKind.Explicit, Size = 16)]
        struct Val
        {
            [FieldOffset(0)] internal uint Type; [FieldOffset(8)] internal IntPtr Value;
        }
        [StructLayout(LayoutKind.Explicit, Size = 40)]
        struct Cond
        {
            [FieldOffset(0)] internal Guid Key; [FieldOffset(16)] internal uint Match; [FieldOffset(24)] internal Val Value;
        }
        [StructLayout(LayoutKind.Explicit, Size = 200)]
        struct Filter
        {
            [FieldOffset(0)] internal Guid Key; [FieldOffset(16)] internal Display Display; [FieldOffset(32)] internal uint Flags;
            [FieldOffset(40)] internal IntPtr Owner; [FieldOffset(64)] internal Guid Layer; [FieldOffset(80)] internal Guid Sub;
            [FieldOffset(96)] internal Val Weight; [FieldOffset(112)] internal uint Count; [FieldOffset(120)] internal IntPtr Conditions;
            [FieldOffset(128)] internal uint Action;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Session
        {
            internal Guid Key; internal Display Name; internal uint Flags, Timeout, Pid; internal IntPtr Sid, User; internal int Kernel;
        }
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] static extern uint FwpmEngineOpen0(string server, uint auth, IntPtr identity, ref Session session, out IntPtr handle);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr h);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr h, uint flags);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr h);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionAbort0(IntPtr h);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderAdd0(IntPtr h, ref Provider p, IntPtr sd);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr h, ref Sublayer s, IntPtr sd);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr h, ref Filter f, IntPtr sd, out ulong id);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteByKey0(IntPtr h, ref Guid key);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr h, ref Guid key);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderDeleteByKey0(IntPtr h, ref Guid key);
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr appId);
        [DllImport("fwpuclnt.dll")] internal static extern void FwpmFreeMemory0(ref IntPtr data);
        [DllImport("iphlpapi.dll")] internal static extern uint ConvertInterfaceGuidToLuid(ref Guid guid, out ulong luid);
        [DllImport("iphlpapi.dll")] internal static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);
        [DllImport("iphlpapi.dll")] internal static extern uint GetIpForwardTable2(ushort family, out IntPtr table);
        [DllImport("iphlpapi.dll")] internal static extern void FreeMibTable(IntPtr table);
        [DllImport("iphlpapi.dll")] internal static extern uint GetIfEntry2([In, Out] byte[] row);
        IntPtr h; readonly bool lab; readonly Guid owner, sub;
        internal Wfp(bool dynamicSession, bool labScope)
        {
            if (IntPtr.Size != 8 || Marshal.SizeOf(typeof(Provider)) != 64 || Marshal.SizeOf(typeof(Sublayer)) != 72 || Marshal.SizeOf(typeof(Session)) != 72)
                throw new PlatformNotSupportedException("Windows x64 WFP ABI required");
            lab = labScope;
            owner = lab ? LabOwner : Owner;
            sub = lab ? LabSub : Sub;
            Session s = new Session { Flags = dynamicSession ? 1u : 0u, Timeout = 5000 };
            Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, ref s, out h), "open BFE");
        }
        public void Dispose()
        {
            if (h != IntPtr.Zero)
            {
                Check(FwpmEngineClose0(h), "close WFP policy session");
                h = IntPtr.Zero;
            }
        }
        internal void Transaction(Action operation, bool commit)
        {
            Check(FwpmTransactionBegin0(h, 0), "begin WFP transaction");
            bool done = false;
            try
            {
                operation();
                if (commit)
                {
                    Check(FwpmTransactionCommit0(h), "commit WFP transaction");
                    done = true;
                }
            }
            finally { if (!done) Check(FwpmTransactionAbort0(h), "abort WFP transaction"); }
        }
        byte[] Marker
        {
            get
            {
                return System.Text.Encoding.ASCII.GetBytes(Label + (lab ? " canary" : " production"));
            }
        }
        Guid Key(int i)
        {
            byte[] bytes = owner.ToByteArray();
            bytes[14] ^= 0xb7;
            bytes[15] ^= (byte)(i + 1);
            return new Guid(bytes);
        }
        static Guid Layer(int index, int family)
        {
            return new Guid((family == 4 ? Layer4 : Layer6)[index]);
        }
        Display Caption(Memory m, string name)
        {
            return new Display { Name = m.Text(Label + " / " + name) };
        }
        internal bool Present()
        {
            Guid k = owner;
            IntPtr p;
            uint e = FwpmProviderGetByKey0(h, ref k, out p);
            if (e == NoProvider)
                return false;
            Check(e, "inspect SGFG WFP provider");
            try
            {
                var v = (Provider)Marshal.PtrToStructure(p, typeof(Provider));
                byte[] mark = Marker;
                if (v.Key != owner || v.Data.Size != mark.Length || v.Data.Data == IntPtr.Zero || (v.Flags & 1) == 0)
                    throw new InvalidOperationException("SGFG WFP provider identity mismatch");
                byte[] raw = new byte[mark.Length];
                Marshal.Copy(v.Data.Data, raw, 0, raw.Length);
                if (!raw.SequenceEqual(mark))
                    throw new InvalidOperationException("foreign WFP provider");
                return true;
            }
            finally { FwpmFreeMemory0(ref p); }
        }
        internal void AddObjects()
        {
            using (var m = new Memory())
            {
                var raw = Marker;
                var sd = m.Security(Sddl, false);
                var p = new Provider { Key = owner, Display = Caption(m, "provider"), Flags = 1, Data = new Blob { Size = (uint)raw.Length, Data = m.Bytes(raw) } };
                Check(FwpmProviderAdd0(h, ref p, sd), "claim SGFG provider");
                var layer = new Sublayer { Key = sub, Display = Caption(m, "quarantine"), Owner = m.Value(owner), Flags = 1, Weight = 65535 };
                Check(FwpmSubLayerAdd0(h, ref layer, sd), "claim SGFG sublayer");
            }
        }
        static Cond C(string key, uint match, uint type, IntPtr val)
        {
            return new Cond { Key = new Guid(key), Match = match, Value = new Val { Type = type, Value = val } };
        }
        static Cond Num(string k, uint match, uint type, long n)
        {
            return C(k, match, type, new IntPtr(n));
        }
        static Cond Interface(Memory m, string field, ulong id)
        {
            return C(field, 0, 4, m.Value(id));
        }
        static Cond Address(Memory m, IPAddress addr)
        {
            byte[] a = addr.GetAddressBytes();
            if (a.Length == 4)
            {
                uint bits = ((uint)a[0] << 24) | ((uint)a[1] << 16) | ((uint)a[2] << 8) | a[3];
                return Num(Src, 0, 3, bits);
            }
            return C(Src, 0, 11, m.Bytes(a));
        }
        void Add(int kind, int family, string label, bool permit, int weight, int stable, params Cond[] terms)
        {
            using (var m = new Memory())
            {
                var f = new Filter
                {
                    Display = Caption(m, label),
                    Owner = m.Value(owner),
                    Layer = Layer(kind, family),
                    Sub = sub,
                    Weight = new Val { Type = 1, Value = new IntPtr(weight) },
                    Count = (uint)terms.Length,
                    Conditions = m.ArrayOf(terms),
                    Action = permit ? Permit : Block
                };
                if (stable >= 0)
                {
                    f.Flags = 1;
                    f.Key = Key(stable);
                }
                ulong id;
                Check(FwpmFilterAdd0(h, ref f, m.Security(Sddl, false), out id), label + " IPv" + family);
            }
        }
        // The production default deny is installed before sing-box can change a route.
        // Loopback remains usable for the local control/data channels and recovery.
        internal void AddBarrier()
        {
            if (lab)
                throw new InvalidOperationException("canary cannot install a machine policy");
            for (int f = 0; f < 2; f++)
                for (int l = 0; l < 4; l++)
                {
                    int family = f == 0 ? 4 : 6;
                    var flag = l == 3 ? Num(Flags, 6, 3, 0x10) : Num(Flags, 8, 3, 1);
                    Add(l, family, l == 3 ? "deny raw socket" : "block non-loopback", false, 0, f * 4 + l, flag);
                }
        }
        internal void AddLive(Link wan, Link tun)
        {
            if (lab || wan.Luid == 0 || tun.Luid == 0 || wan.Luid == tun.Luid)
                throw new InvalidOperationException("invalid TUN or uplink identity");
            using (var m = new Memory())
            {
                Cond app = C(App, 0, 12, m.AppId(Backend)), admin = C(User, 0, 14, m.Security("O:BAG:BAD:(A;;0x1;;;BA)(A;;0x1;;;SY)", true));
                foreach (int f in new[] { 4, 6 })
                {
                    var af = f == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
                    foreach (var ip in tun.Addresses.Where(a => a.AddressFamily == af && !a.IsIPv6LinkLocal))
                    {
                        for (int l = 0; l < 3; l++)
                        {
                            var terms = new List<Cond> { Interface(m, LocalIf, tun.Luid), Address(m, ip) };
                            if (l == 0)
                                terms.Add(Interface(m, NextIf, tun.Luid));
                            Add(l, f, "captured TUN", true, 13, -1, terms.ToArray());
                        }
                    }
                    foreach (var ip in wan.Addresses.Where(a => a.AddressFamily == af && !a.IsIPv6LinkLocal))
                    {
                        Cond src = Address(m, ip), iface = Interface(m, LocalIf, wan.Luid);
                        foreach (int protocol in new[] { 6, 17 })
                        {
                            Cond proto = Num(Proto, 0, 1, protocol);
                            Add(0, f, "pinned elevated sing-box", true, 10, -1, iface, Interface(m, NextIf, wan.Luid), src, proto, app, admin);
                            Add(1, f, "uplink transport after ALE", true, 10, -1, iface, src, proto);
                        }
                        Add(2, f, "uplink source after ALE and transport", true, 10, -1, iface, src);
                    }
                }
            }
        }
        // This test can only affect this process connecting to one private loopback port.
        internal void Canary(bool allow, int family, int port, string image)
        {
            if (!lab || port < 1024 || port > 65535)
                throw new ArgumentException("invalid canary");
            using (var m = new Memory())
            {
                Add(0, family, "scoped canary", allow, allow ? 12 : 0, allow ? -1 : (family == 4 ? 0 : 4),
                    C(App, 0, 12, m.AppId(image)), Num(Flags, 6, 3, 1), Num(Proto, 0, 1, 6), Num(Port, 0, 2, port));
            }
        }
        internal void Remove()
        {
            Transaction(delegate
            {
                if (!Present())
                    return;
                for (int i = 0; i < 8; i++)
                {
                    Guid k = Key(i);
                    IntPtr p;
                    uint e = FwpmFilterGetByKey0(h, ref k, out p);
                    if (e == NoFilter)
                        continue;
                    Check(e, "inspect SGFG filter");
                    try
                    {
                        var f = (Filter)Marshal.PtrToStructure(p, typeof(Filter));
                        if (f.Key != k || f.Owner == IntPtr.Zero || (Guid)Marshal.PtrToStructure(f.Owner, typeof(Guid)) != owner || f.Sub != sub ||
                           f.Layer != Layer(i % 4, i < 4 ? 4 : 6) || f.Action != Block || (f.Flags & 1) == 0)
                            throw new InvalidOperationException("foreign WFP filter");
                    }
                    finally { FwpmFreeMemory0(ref p); }
                    Check(FwpmFilterDeleteByKey0(h, ref k), "remove SGFG filter");
                }
                Guid subKey = sub;
                IntPtr s;
                uint se = FwpmSubLayerGetByKey0(h, ref subKey, out s);
                if (se != NoSub)
                {
                    Check(se, "inspect SGFG sublayer");
                    try
                    {
                        var v = (Sublayer)Marshal.PtrToStructure(s, typeof(Sublayer));
                        if (v.Key != sub || v.Owner == IntPtr.Zero ||
                        (Guid)Marshal.PtrToStructure(v.Owner, typeof(Guid)) != owner)
                            throw new InvalidOperationException("foreign WFP sublayer");
                    }
                    finally { FwpmFreeMemory0(ref s); }
                    Check(FwpmSubLayerDeleteByKey0(h, ref subKey), "remove SGFG sublayer");
                }
                Guid owned = owner;
                Check(FwpmProviderDeleteByKey0(h, ref owned), "remove SGFG provider");
            }, true);
        }
    }
}
