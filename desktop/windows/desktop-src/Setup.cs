using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace SgfgDesktop {
// Called only for a verified installation path. No process enumeration, termination,
// permission changes, file creation, truncation or writes. Check current readiness,
// not the identity of a possible lock holder (it may be an unrelated file scanner).
internal static class SetupGuiReadiness {
    internal static void CheckGeneration(string root,string location,Action<string> owned,Action<string,string> directChild) {
        if(!Directory.Exists(root))return;
        owned(root);
        foreach(string name in new[]{"SGFG-Vue.exe","SGFG-GUI.exe"}){
            string path=Path.Combine(root,name);directChild(path,root);
            Check(path,location);
        }
    }
    internal static void Check(string path,string location) {
        const int maxAttempts=5;
        for(int attempt=1;;attempt++) {
            try {
                using(File.Open(path,FileMode.Open,FileAccess.Write,FileShare.None)){}
                return;
            } catch(FileNotFoundException) {
                return; // optional filename in older packages; never create a missing image
            } catch(UnauthorizedAccessException e) {
                throw new InvalidOperationException("无法访问 "+location+" 的 "+Path.GetFileName(path)+"。请正常退出 SGFG 界面后重试；若仍被拒绝，请查看安装日志。",e);
            } catch(IOException e) {
                int code=e.HResult&0xffff;
                if(code!=32 && code!=33 && code!=1224)throw; // sharing, lock, or user-mapped file
                if(attempt==maxAttempts)
                    throw new InvalidOperationException(location+" 的 "+Path.GetFileName(path)+" 正被占用。请正常退出 SGFG 主界面和管理窗口后重试。",e);
                Thread.Sleep(125);
            }
        }
    }
}
internal static class Setup {
    const string Marker="SGFG desktop guard installation v1";
    const string PyHash="4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3";
    const string OmhyHash="b937e28bcdae7294e5bcb75fdc4fd165bb8c570dc806c4dee02bbdd97849f886";
    const string ClientName="oh-my-hysteria-windows-amd64.exe";
    const string DirSd="O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    const string FileSd="O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
    static readonly string Source=AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
    static readonly string Parent=Path.GetDirectoryName(Desktop.Home);
    static readonly string Image=Desktop.Q(Desktop.Exe)+" service";
    static readonly string Rollback=Path.Combine(Parent,"Desktop.rollback");
    static readonly string[] Trusted={"S-1-5-18","S-1-5-32-544","S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"};
    static readonly JavaScriptSerializer Json=new JavaScriptSerializer{MaxJsonLength=262144};
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string db,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateService(IntPtr scm,string name,string display,uint access,uint type,uint start,uint error,string path,string group,IntPtr tag,IntPtr deps,string user,string password);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool DeleteService(IntPtr svc);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ChangeServiceConfig(IntPtr svc,uint type,uint start,uint error,string path,string group,IntPtr tag,IntPtr deps,string user,string password,string display);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ChangeServiceConfig2(IntPtr svc,uint level,IntPtr value);
    [StructLayout(LayoutKind.Sequential)] struct ScAction{internal uint Type,Delay;}
    [StructLayout(LayoutKind.Sequential)] struct Recovery{internal uint Reset;internal IntPtr Reboot,Command;internal uint Count;internal IntPtr Actions;}
    static void Win(bool success,string text){if(!success)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),text+" (Win32 "+Marshal.GetLastWin32Error()+")");}
    static void DirectChild(string path,string parent){
        if(!String.Equals(Path.GetDirectoryName(Path.GetFullPath(path)),Path.GetFullPath(parent),StringComparison.OrdinalIgnoreCase))throw new IOException("Unexpected installation path.");
        if((Directory.Exists(path)||File.Exists(path))&&(File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("Reparse point refused: "+path);
    }
    static void SafeAcl(string path){
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("Link in protected path: "+path);
        FileSystemSecurity sd=Directory.Exists(path)?(FileSystemSecurity)Directory.GetAccessControl(path):File.GetAccessControl(path);
        if(!Trusted.Contains(sd.GetOwner(typeof(SecurityIdentifier)).Value))throw new IOException("Unexpected owner: "+path);
        foreach(FileSystemAccessRule r in sd.GetAccessRules(true,true,typeof(SecurityIdentifier))){
            if(r.AccessControlType==AccessControlType.Allow&&(r.PropagationFlags&PropagationFlags.InheritOnly)==0&&
                !Trusted.Contains(r.IdentityReference.Value)&&((int)r.FileSystemRights&0xD0156)!=0)throw new IOException("Non-admin write permission: "+path);
        }
    }
    static void SecureDir(string path,string parent){
        DirectChild(path,parent);
        if(!Directory.Exists(path)){
            var sd=new DirectorySecurity();sd.SetSecurityDescriptorSddlForm(DirSd);Directory.CreateDirectory(path,sd);
        }
        SafeAcl(path);
    }
    static void Stamp(string path){File.WriteAllText(Path.Combine(path,"desktop.owner"),Marker,new UTF8Encoding(false));}
    static void Owned(string path){DirectChild(path,Parent);SafeAcl(path);string m=Path.Combine(path,"desktop.owner");DirectChild(m,path);
        if(File.ReadAllText(m)!=Marker)throw new IOException("Foreign installation folder: "+path);}
    static void Walk(string path,Action<string,bool> apply){
        foreach(var entry in Directory.EnumerateFileSystemEntries(path)){
            DirectChild(entry,path);bool dir=Directory.Exists(entry);apply(entry,dir);if(dir)Walk(entry,apply);
        }
    }
    static void DeleteOwned(string path){Owned(path);Walk(path,delegate(string entry,bool dir){});Directory.Delete(Path.GetFullPath(path),true);}
    static void SealTree(string path){
        Walk(path,delegate(string entry,bool isDir){
            if(isDir){var sec=new DirectorySecurity();sec.SetSecurityDescriptorSddlForm(DirSd);Directory.SetAccessControl(entry,sec);}
            else{var sec=new FileSecurity();sec.SetSecurityDescriptorSddlForm(FileSd);File.SetAccessControl(entry,sec);}
            SafeAcl(entry);
        });
    }
    static void CopyHash(string source,string dest,string digest){
        File.Copy(source,dest);if(!String.Equals(Wfp.HashFile(dest),digest,StringComparison.OrdinalIgnoreCase))throw new IOException("SHA-256 mismatch: "+Path.GetFileName(dest));
    }
    static bool HasService(){
        using(var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Control.Service)){
            if(k==null)return false;
            if(!String.Equals(Convert.ToString(k.GetValue("ImagePath")),Image,StringComparison.OrdinalIgnoreCase)||
               !String.Equals(Convert.ToString(k.GetValue("ObjectName")),"LocalSystem",StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("A different service owns the SGFGGuard name.");
            return true;
        }
    }
    static void ServiceRunning(bool running){
        using(var service=new ServiceController(Control.Service)){
            var wanted=running?ServiceControllerStatus.Running:ServiceControllerStatus.Stopped;
            if(service.Status==wanted)return;
            if(running&&service.Status==ServiceControllerStatus.Stopped)service.Start();
            if(!running&&service.Status==ServiceControllerStatus.Running)service.Stop();
            service.WaitForStatus(wanted,TimeSpan.FromSeconds(25));
        }
    }
    static void CheckIdle(){
        if(!HasService())return;
        ServiceRunning(true);
        if(Control.Ask("STATUS")!="IDLE"||Desktop.UserSession())throw new InvalidOperationException("Disconnect SGFG and explicitly recover any retained quarantine first.");
    }
    static string ProxyNode() {
        var state=Desktop.State("IDLE");
        if(Desktop.S(state,"mode")!="proxy"||Desktop.S(state,"phase")!="running")
            throw new InvalidOperationException("Finish the current SGFG operation before upgrading.");
        return Desktop.Node(Desktop.S(state,"node"));
    }

    // Quiesce only this user's own ordinary SGFG session, after UAC and staging.
    // Never signal a TUN or make an implicit WFP recovery during an upgrade.
    static void QuiesceForSetup(bool mayStopProxy) {
        if(HasService()) {
            ServiceRunning(true);
            if(Control.Ask("STATUS")!="IDLE")
                throw new InvalidOperationException("Stop protected TUN and recover any retained quarantine first.");
        }
        if(Desktop.UserSession()) {
            if(!mayStopProxy) throw new InvalidOperationException("Stop SGFG before uninstalling.");
            ProxyNode();
            using(var e=EventWaitHandle.OpenExisting(Desktop.SessionEventName(),EventWaitHandleRights.Modify)) e.Set();
            for(int i=0;i<300&&Desktop.UserSession();i++)Thread.Sleep(100);
            if(Desktop.UserSession())throw new InvalidOperationException("Previous SGFG proxy did not stop.");
        }
        try{Desktop.SendTray(".quit");}catch(WaitHandleCannotBeOpenedException){}
        for(int i=0;i<70;i++){using(var m=FindMutex(Desktop.Name+".instance")){if(m==null)return;}Thread.Sleep(100);}
        throw new InvalidOperationException("Previous SGFG tray did not exit.");
    }

    static void SetService(bool create){
        IntPtr scm=OpenSCManager(null,null,create?3u:1u);Win(scm!=IntPtr.Zero,"open service manager");
        try{using(var m=new Memory()){
            const uint access=0xF01FF;
            IntPtr svc=create?CreateService(scm,Control.Service,"SGFG TUN Guard",access,0x10,2,1,Image,null,IntPtr.Zero,IntPtr.Zero,null,null):OpenService(scm,Control.Service,access);
            Win(svc!=IntPtr.Zero,"register SGFG Guard");
            try{
                if(!create)Win(ChangeServiceConfig(svc,UInt32.MaxValue,2,UInt32.MaxValue,null,null,IntPtr.Zero,IntPtr.Zero,null,null,null),"set automatic service startup");
                Win(ChangeServiceConfig2(svc,1,m.Value(m.Text("SGFG TUN persistent outbound protection and explicit recovery."))),"set service description");
                var actions=new[]{new ScAction{Type=1,Delay=3000},new ScAction{Type=1,Delay=10000},new ScAction{Type=1,Delay=60000}};
                var recovery=new Recovery{Reset=86400,Count=3,Actions=m.ArrayOf(actions)};
                Win(ChangeServiceConfig2(svc,2,m.Value(recovery)),"set SCM recovery");
                Win(ChangeServiceConfig2(svc,4,m.Value(1)),"set SCM failure flag");
            }finally{CloseServiceHandle(svc);}
        }}finally{CloseServiceHandle(scm);}
    }
    static void DropService(){
        if(!HasService())return;ServiceRunning(false);
        IntPtr scm=OpenSCManager(null,null,1);Win(scm!=IntPtr.Zero,"open service manager");
        try{IntPtr svc=OpenService(scm,Control.Service,0x10000);Win(svc!=IntPtr.Zero,"open SGFG Guard for removal");try{Win(DeleteService(svc),"delete SGFG Guard");}finally{CloseServiceHandle(svc);}}finally{CloseServiceHandle(scm);}
    }
    static void Stage(string target,string client){
        var checks=Json.Deserialize<Dictionary<string,string>>(File.ReadAllText(Path.Combine(Source,"desktop-release.json")));
        foreach(string name in new[]{"SGFG-Desktop.exe","SGFG-Vue.exe","sgfg.py","guard_client.py","management.py","node_health.py"})CopyHash(Path.Combine(Source,name),Path.Combine(target,name),checks[name]);
        foreach(string name in new[]{"sing-box.json","tun.json"})File.Copy(Path.Combine(Source,name),Path.Combine(target,name));
        var cfg=Json.DeserializeObject(File.ReadAllText(Path.Combine(target,"sing-box.json"))) as Dictionary<string,object>;
        var route=(Dictionary<string,object>)cfg["route"];string rules=Path.Combine(target,"rulesets");Directory.CreateDirectory(rules);
        foreach(var entry in (IEnumerable)route["rule_set"]){
            var item=(Dictionary<string,object>)entry;string rel=Convert.ToString(item["path"]);
            if(Convert.ToString(item["type"])!="local"||Convert.ToString(item["format"])!="binary"||
                !System.Text.RegularExpressions.Regex.IsMatch(rel,@"\Arulesets/[a-zA-Z0-9_-]+\.srs\z"))throw new InvalidDataException("Only packaged local rule sets are allowed.");
            string dest=Path.Combine(target,rel);if(!File.Exists(dest))File.Copy(Path.Combine(Source,rel),dest);
        }
        CopyHash(client,Path.Combine(target,ClientName),OmhyHash);
        string archive=Path.Combine(target,"embed.zip"),py=Path.Combine(target,"python");
        CopyHash(Path.Combine(Source,@"runtime\python-3.12.10-embed-amd64.zip"),archive,PyHash);
        ZipFile.ExtractToDirectory(archive,py);File.Delete(archive);
        File.WriteAllLines(Path.Combine(py,"python312._pth"),new[]{"python312.zip",".",".."},Encoding.ASCII);SealTree(target);
    }
    static Dictionary<string,object> InstalledDiagnostic(bool service=true) {
        string id=Guid.NewGuid().ToString("N");
        string operation=service ? "selftest" : "kernel-plan-and-canary";
        var info=new ProcessStartInfo(Desktop.Exe,operation+" "+id) {
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=Desktop.Home
        };
        using(var child=Process.Start(info)) {
            var stdout=child.StandardOutput.ReadToEndAsync();
            var stderr=child.StandardError.ReadToEndAsync();
            if(!child.WaitForExit(60000))throw new System.TimeoutException("Guard validation timed out.");
            if(child.ExitCode!=0)throw new InvalidOperationException("Guard validation failed. "+(stdout.Result+stderr.Result).Trim());
        }
        var path=Path.Combine(Desktop.Shared,"guard-selftest.json");
        if(!File.Exists(path))throw new InvalidDataException("Guard validation exited without a receipt for this installation.");
        var proof=Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(path,Encoding.UTF8));
        object value;
        if(!proof.TryGetValue("runId",out value)||!String.Equals(value as string,id,StringComparison.Ordinal))
            throw new InvalidDataException("Guard receipt belongs to a different run.");
        foreach(string key in new[]{"passed","productionFilterPlanValidatedAndAborted","initialIPv4AndIPv6","scopedDualStackBlocked",
                                    "liveExceptionPermitted","afterForcedExitIPv4AndIPv6Blocked","explicitRecoveryRestoredBoth"}) {
            if(!proof.TryGetValue(key,out value)||!(value is bool)||(bool)value!=true)throw new InvalidDataException("Incomplete WFP verification: "+key);
        }
        if(!proof.TryGetValue("servicePeerVerified",out value)||!(value is bool)||(bool)value!=service)
            throw new InvalidDataException("Unexpected guard service verification stage.");
        return proof;
    }
    const string ClassicHash="76fd23af8a22c1386edfd6c4948c72d90e881ae360e431d81196d4225a9b4f57";
    // For an upgrade, inspect both fixed, owned desktop generations. An executable
    // open from a rollback directory can block cleanup even if the live GUI is closed.
    static void CheckGuiBeforeChange(bool install,string candidateDir,string previousDir){
        SetupGuiReadiness.CheckGeneration(Desktop.Home,"当前安装目录",Owned,DirectChild);
        SetupGuiReadiness.CheckGeneration(Rollback,"旧版回退目录",Owned,DirectChild);
        // Reuse ClassicEntry's exact ownership/hash gates: do not interrupt an
        // independent SGFG-NG distribution or demand exit for a no-op replacement.
        if(install||File.Exists(Path.Combine(candidateDir,"SGFG-Vue.exe")))
            ClassicEntry(install,candidateDir,previousDir,true);
    }
    static void ClassicEntry(bool install,string guiDir,string previousDir,bool preflight){
        string dir=Path.Combine(Parent,"SGFG-NG"),entry=Path.Combine(dir,"sgfg-ng.exe"),
               backup=Path.Combine(dir,"sgfg-ng-classic.exe"),gui=Path.Combine(guiDir,"SGFG-Vue.exe");
        if(!File.Exists(entry))return;
        string original=Wfp.HashFile(entry);
        if(original!=ClassicHash && !File.Exists(backup))return; // different independent distribution
        SafeAcl(dir);DirectChild(entry,dir);DirectChild(backup,dir);SafeAcl(entry);
        if(File.Exists(backup)){
            SafeAcl(backup);
            if(Wfp.HashFile(backup)!=ClassicHash)throw new InvalidDataException("Existing classic GUI backup has changed.");
            bool current=original==Wfp.HashFile(gui);
            if(!current && !new[]{"SGFG-GUI.exe","SGFG-Vue.exe"}.Any(n=>File.Exists(Path.Combine(previousDir,n))&&Wfp.HashFile(Path.Combine(previousDir,n))==original))
                throw new InvalidDataException("Existing GUI entry belongs to a different installation.");
            if(!install){
                if(preflight){SetupGuiReadiness.Check(entry,"兼容入口");SetupGuiReadiness.Check(backup,"经典版备份");}
                else File.Replace(backup,entry,null);
                return;
            }
            if(current)return;
        }
        if(!install)return;
        if(preflight){SetupGuiReadiness.Check(entry,"兼容入口");return;}
        string tmp=Path.Combine(dir,".sgfg-entry-"+Guid.NewGuid().ToString("N")+".tmp");
        Exception primary=null;
        try {File.Copy(gui,tmp);File.Replace(tmp,entry,File.Exists(backup)?null:backup);}
        catch(Exception e){primary=e;throw;}
        finally {CleanupAfter("classic-temp",primary,delegate{if(File.Exists(tmp))File.Delete(tmp);});}
    }
    static void Install(string client){
        SafeAcl(Parent);SafeAcl(Path.GetDirectoryName(Wfp.Backend));SafeAcl(Wfp.Backend);
        if(Wfp.HashFile(Wfp.Backend)!=Wfp.BackendSha)throw new InvalidDataException("Unexpected sing-box binary.");
        SecureDir(Desktop.Shared,Path.GetDirectoryName(Desktop.Shared));
        string stage=Path.Combine(Parent,"Desktop.stage-"+Guid.NewGuid().ToString("N"));
        SecureDir(stage,Parent);Stamp(stage);
        bool old=false,promoted=false,existing=false,stopped=false;
        Exception primary=null;
        string phase="stage-payload";
        try{
            Stage(stage,client);
            string previous=Directory.Exists(Desktop.Home)?Desktop.Home:Rollback;
            phase="check-gui";CheckGuiBeforeChange(true,stage,previous);
            phase="quiesce";QuiesceForSetup(true);CheckIdle();
            // Close the tray launch race as far as possible without killing processes,
            // retaining file handles across renames or weakening the directory ACL.
            phase="recheck-gui";CheckGuiBeforeChange(true,stage,previous);
            phase="stop-guard";existing=HasService();if(existing){ServiceRunning(false);stopped=true;}
            if(Directory.Exists(Desktop.Home)){
                phase="remove-old-rollback";Owned(Desktop.Home);if(Directory.Exists(Rollback))DeleteOwned(Rollback);
                phase="backup-live";DirectChild(Rollback,Parent);Directory.Move(Path.GetFullPath(Desktop.Home),Path.GetFullPath(Rollback));old=true;
            }
            phase="promote-stage";Owned(stage);DirectChild(Desktop.Home,Parent);Directory.Move(Path.GetFullPath(stage),Path.GetFullPath(Desktop.Home));promoted=true;
            phase="validate-kernel";
            SetupTrace("validating staged WFP policy and scoped kernel behavior");
            var proofData=InstalledDiagnostic(false);
            SetupTrace("registering Windows service");
            phase="register-guard";SetService(!existing);
            if(!EventLog.SourceExists(Control.Service))EventLog.CreateEventSource(Control.Service,"Application");
            SetupTrace("starting the registered SCM image");
            phase="start-guard";ServiceRunning(true);
            bool available=false;Exception why=null;
            for(int i=0;i<12&&!available;i++){
                try { available=Control.Ask("STATUS")=="IDLE"; }catch(Exception e){why=e;}
                if(!available)Thread.Sleep(250);
            }
            if(!available)throw new InvalidOperationException("Guard service started without a verified idle policy.",why);
            SetupTrace("SCM and authenticated guard pipe passed");
            phase="save-receipt";proofData["servicePeerVerified"]=true;
            Diagnostics.SaveReport(proofData);
            File.WriteAllText(Path.Combine(Desktop.Shared,"installed-build.txt"),Wfp.HashFile(Desktop.Exe),Encoding.ASCII);
            phase="replace-classic-entry";ClassicEntry(true,Desktop.Home,Rollback,false);
        }catch(Exception e){
            primary=e;
            SetupTrace("install["+phase+"] failed: "+e);
            try{
                if(promoted){
                    if(HasService()){if(existing)ServiceRunning(false);else DropService();}
                    DeleteOwned(Desktop.Home);
                }
                if(old){Owned(Rollback);DirectChild(Desktop.Home,Parent);Directory.Move(Path.GetFullPath(Rollback),Path.GetFullPath(Desktop.Home));}
                if(stopped && HasService())ServiceRunning(true);
            }catch(Exception undo){
                SetupTrace("rollback after install["+phase+"] failed: "+undo);
                throw new InvalidOperationException("安装失败 ["+phase+"]: "+e.Message+"；自动回退也失败，请保留安装日志。",e);
            }
            throw new InvalidOperationException("安装失败 ["+phase+"]: "+e.Message,e);
        }finally{CleanupAfter("stage after install["+phase+"]",primary,delegate{if(Directory.Exists(stage))DeleteOwned(stage);});}
    }
    static void CleanupAfter(string location,Exception primary,Action cleanup){
        try{cleanup();}
        catch(Exception secondary){
            if(primary==null)throw;
            SetupTrace("cleanup "+location+" failed: "+secondary);
        }
    }
    static void Remove(){
        CheckGuiBeforeChange(false,Desktop.Home,Rollback);
        QuiesceForSetup(false);CheckIdle();CheckGuiBeforeChange(false,Desktop.Home,Rollback);
        if(File.Exists(Path.Combine(Desktop.Home,"SGFG-Vue.exe")))ClassicEntry(false,Desktop.Home,Rollback,false);
        if(HasService())DropService();
        if(Directory.Exists(Desktop.Home))DeleteOwned(Desktop.Home);
        if(Directory.Exists(Rollback))DeleteOwned(Rollback);
    }
    static void SetupTrace(string message){
        try{SafeAcl(Desktop.Shared);File.AppendAllText(Path.Combine(Desktop.Shared,"machine-setup.log"),DateTimeOffset.Now.ToString("o")+" "+message+Environment.NewLine,new UTF8Encoding(false));}catch{}
    }
    static string UserLog {get{return Path.Combine(Desktop.UserData,"desktop-setup.log");}}
    static void Log(string s){
        Directory.CreateDirectory(Desktop.UserData);
        File.AppendAllText(UserLog,DateTimeOffset.Now.ToString("o")+" "+s+Environment.NewLine,new UTF8Encoding(false));
    }
    internal static int Machine(string[] args){
        if(args.Length!=4||!Control.Elevated())throw new UnauthorizedAccessException("Administrator authorization is required.");
        string act=args[1],pipe=args[2],client=args[3]; string msg;
        if(!System.Text.RegularExpressions.Regex.IsMatch(pipe,@"\ASGFG\.Setup\.[0-9a-f]{32}\z"))throw new ArgumentException("Unexpected setup transport.");
        try{
            bool first;using(var mutex=new Mutex(true,@"Global\SGFG.Desktop.Setup.v1",out first)){
                if(!first)throw new InvalidOperationException("Another SGFG setup is already active.");
                try{if(act=="install")Install(client);else if(act=="uninstall")Remove();else if(act=="validate"){Owned(Desktop.Home);InstalledDiagnostic();}else throw new ArgumentException("Invalid setup operation.");}
                finally{mutex.ReleaseMutex();}
            }
            msg="OK "+act;
        }catch(Exception e){SetupTrace(e.ToString());msg="ERROR "+e.Message+" / "+e.GetBaseException().Message;}
        try{using(var output=new NamedPipeClientStream(".",pipe,PipeDirection.Out,PipeOptions.None,TokenImpersonationLevel.Identification)){
            output.Connect(5000);byte[] b=Encoding.UTF8.GetBytes(msg.Substring(0,Math.Min(1600,msg.Length)));output.Write(b,0,b.Length);
        }}catch(Exception){}
        return msg.StartsWith("OK ")?0:1;
    }
    internal static int User(string action,bool auto){
        if(Control.Elevated())throw new InvalidOperationException("Start setup in the ordinary user session; it requests UAC for machine changes.");
        string client=Path.Combine(Desktop.UserData,ClientName);
        if(action=="install"&&!File.Exists(client))throw new FileNotFoundException("Existing SGFG v1.4.0 client is missing.",client);
        bool hadTray=false; using(var current=FindMutex(Desktop.Name+".instance")){hadTray=current!=null;}
        string previousNode=null;bool upgrade=File.Exists(Desktop.Exe);
        if(action!="validate" && File.Exists(Desktop.Exe)){
            if(Desktop.Guard()!="IDLE")throw new InvalidOperationException("Stop protected SGFG TUN and recover any quarantine first.");
            if(Desktop.UserSession()){
                if(action!="install")throw new InvalidOperationException("Stop SGFG before uninstalling.");
                previousNode=ProxyNode();
            }
        }
        string name="SGFG.Setup."+Guid.NewGuid().ToString("N");
        try{
            using(var channel=new NamedPipeServerStream(name,PipeDirection.In,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous)){
                // One-way diagnostics only. The elevated worker never impersonates or reads commands from this pipe.
                Task<string> read=Task.Factory.StartNew(delegate{try{channel.WaitForConnection();using(var reader=new StreamReader(channel,Encoding.UTF8))return reader.ReadToEnd();}catch{return ""; }});
                var info=new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName,"machine "+action+" "+name+" "+Desktop.Q(client)){
                    UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden,WorkingDirectory=Source};
                using(var worker=Process.Start(info)){
                    worker.WaitForExit();string report=read.Wait(7000)?read.Result:"No Windows installer response.";
                    Log(report);
                    if(worker.ExitCode!=0||!report.StartsWith("OK "))throw new InvalidOperationException(report);
                }
            }
            if(action=="install"){
                var user=new ProcessStartInfo(Desktop.Exe,"setup-user "+Desktop.Q(Source)+(upgrade?" keep":auto?" on":" off")){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Desktop.Home};
                using(var p=Process.Start(user)){p.WaitForExit();if(p.ExitCode!=0)throw new InvalidOperationException("Could not register per-user tray startup.");}
                if(previousNode!=null){
                    using(var restore=Process.Start(new ProcessStartInfo(Path.Combine(Desktop.Home,@"python\python.exe"),
                        "-I -B -S "+Desktop.Q(Path.Combine(Desktop.Home,"sgfg.py"))+" start --node "+Desktop.Node(previousNode))
                        {UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Desktop.Home})){
                        if(!restore.WaitForExit(110000)||restore.ExitCode!=0)throw new InvalidOperationException("Desktop installed. Previous proxy did not reconnect.");
                    }
                }
                Process.Start(new ProcessStartInfo(Desktop.Exe,upgrade?"tray":"tray --logon"){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Desktop.Home});
            }else if(action=="uninstall"&&Desktop.AtLogon()){Desktop.AtLogon(false);}
            return 0;
        }catch(Exception e){
            Log("Failed: "+e.Message);
            if(action!="validate" && File.Exists(Desktop.Exe)){
                try{
                    if(previousNode!=null && !Desktop.UserSession() && Desktop.Guard()=="IDLE"){
                        var python=Path.Combine(Desktop.Home,@"python\python.exe");
                        var restore=new ProcessStartInfo(python,"-I -B -S "+Desktop.Q(Path.Combine(Desktop.Home,"sgfg.py"))+" start --node "+Desktop.Node(previousNode)){
                            UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Desktop.Home
                        };
                        using(var child=Process.Start(restore)){}
                    }
                    if(hadTray){using(var t=FindMutex(Desktop.Name+".instance")){
                        if(t==null)using(var child=Process.Start(new ProcessStartInfo(Desktop.Exe,"tray"){UseShellExecute=false,CreateNoWindow=true})){}
                    }}
                }catch(Exception rollback){Log("User session restore: "+rollback.Message);}
            }
            throw;
        }
    }
    // OpenExisting on a missing mutex throws on .NET Framework.
    static System.Threading.Mutex FindMutex(string name){try{return System.Threading.Mutex.OpenExisting(name);}catch(WaitHandleCannotBeOpenedException){return null;}}
}
}
