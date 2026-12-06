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
    internal static bool CheckGeneration(string root,string location,Action<string> owned,Action<string,string> directChild) {
        if(!SetupInstallationTree.Exists(root))return false;
        owned(root);
        foreach(string name in new[]{"SGFG-Vue.exe","SGFG-GUI.exe"}){
            string path=Path.Combine(root,name);directChild(path,root);
            Check(path,location);
        }
        return true;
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
// The fixed backup is optional. Only an authenticated ordinary installation,
// never a name or an unchecked legacy folder, is authority to move or delete.
internal static class SetupInstallationTree {
    internal const string MarkerName="desktop.owner";
    internal const string MarkerValue="SGFG desktop guard installation v1";
    [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes {
        internal int Length;internal IntPtr Descriptor;internal int InheritHandle;
    }
    [StructLayout(LayoutKind.Sequential)] struct FileInformation {
        internal FileAttributes Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
        internal uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
    }
    [StructLayout(LayoutKind.Sequential)] struct FileIdentity {internal ulong Volume,Low,High;}
    const int FileIdInfo=18;
    [DllImport("kernel32.dll",EntryPoint="CreateDirectoryW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool CreateDirectory(string path,ref SecurityAttributes security);
    [DllImport("kernel32.dll",EntryPoint="MoveFileExW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool MoveFileEx(string source,string destination,uint flags);
    [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle OpenFile(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle file,out FileInformation info);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle file,int type,out FileIdentity id,uint size);

    static bool ReadAttrs(string path,out FileAttributes attrs){
        try{attrs=File.GetAttributes(path);return true;}
        catch(FileNotFoundException){}
        catch(DirectoryNotFoundException){}
        attrs=0;return false;
    }
    internal static bool Exists(string path){FileAttributes attrs;return ReadAttrs(path,out attrs);}
    internal static void CheckChild(string path,string parent){
        if(!String.Equals(Path.GetDirectoryName(Path.GetFullPath(path)),Path.GetFullPath(parent),StringComparison.OrdinalIgnoreCase))
            throw new IOException("Unexpected installation path.");
        FileAttributes attrs;
        if(ReadAttrs(path,out attrs)&&(attrs&FileAttributes.ReparsePoint)!=0)
            throw new IOException("Reparse point refused: "+path);
    }
    static bool PlainDirectory(FileAttributes attrs){return (attrs&(FileAttributes.Directory|FileAttributes.ReparsePoint))==FileAttributes.Directory;}
    internal static void RequireFile(string path,string parent,Action<string> verifyAcl){
        CheckChild(path,parent);
        if((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new IOException("Regular installation file required: "+path);
        verifyAcl(path);
    }
    internal static void RequireOwned(string path,string parent,Action<string> verifyAcl){
        CheckChild(path,parent);
        if(!PlainDirectory(File.GetAttributes(path)))throw new IOException("Installation directory required: "+path);
        verifyAcl(path);
        string marker=Path.Combine(path,MarkerName);
        RequireFile(marker,path,verifyAcl);
        if(File.ReadAllText(marker)!=MarkerValue)throw new IOException("Foreign installation folder: "+path);
    }
    enum OptionalState{Absent,Owned,Unverified}
    static OptionalState InspectOptional(string path,string parent,Action<string> verifyAcl,Action<string> trace){
        try{
            if(!Exists(path))return OptionalState.Absent;
            RequireOwned(path,parent,verifyAcl);return OptionalState.Owned;
        }catch(IOException e){trace("legacy rollback left untouched: "+e.Message);}
         catch(UnauthorizedAccessException e){trace("legacy rollback left untouched: "+e.Message);}
         catch(System.Security.SecurityException e){trace("legacy rollback left untouched: "+e.Message);}
        return OptionalState.Unverified;
    }
    internal static string VerifiedOptional(string path,string parent,Action<string> verifyAcl,Action<string> trace){
        return InspectOptional(path,parent,verifyAcl,trace)==OptionalState.Owned?path:null;
    }
    internal static void CreateFreshDirectory(string path,string parent,string sddl){
        CheckChild(path,parent);
        using(var mem=new Memory()){
            var security=new SecurityAttributes{Length=Marshal.SizeOf(typeof(SecurityAttributes)),Descriptor=mem.Security(sddl,false)};
            // CreateDirectoryW, unlike Directory.CreateDirectory, does not adopt a collision.
            if(!CreateDirectory(path,ref security))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Could not create a new installation stage.");
        }
    }
    internal static void CreateMarker(string marker,FileSecurity acl){
        // Never truncate an existing marker, including one that appeared during recovery.
        using(var file=acl==null?new FileStream(marker,FileMode.CreateNew,FileAccess.Write,FileShare.None):
            new FileStream(marker,FileMode.CreateNew,FileSystemRights.Write,FileShare.None,4096,FileOptions.None,acl))
        using(var writer=new StreamWriter(file,new UTF8Encoding(false)))writer.Write(MarkerValue);
    }
    internal static string NewBackup(string parent){return Path.Combine(parent,"Desktop.rollback-"+Guid.NewGuid().ToString("N"));}
    internal static void MoveOwned(string source,string dest,string parent,Action<string> verifyAcl){
        RequireOwned(source,parent,verifyAcl);CheckChild(dest,parent);
        if(Exists(dest))throw new IOException("Installation destination is already occupied: "+dest);
        // Windows Directory.Move also refuses an occupied destination after this check.
        Directory.Move(Path.GetFullPath(source),Path.GetFullPath(dest));
    }
    static void PlanCleanup(string folder,string marker,Action<string> verifyAcl,List<Tuple<string,bool>> plan){
        foreach(string entry in Directory.EnumerateFileSystemEntries(folder)){
            if(String.Equals(entry,marker,StringComparison.OrdinalIgnoreCase))continue;
            CheckChild(entry,folder);var attrs=File.GetAttributes(entry);
            if((attrs&FileAttributes.ReparsePoint)!=0)throw new IOException("Reparse point refused: "+entry);
            verifyAcl(entry);
            bool dir=PlainDirectory(attrs);
            if(dir)PlanCleanup(entry,marker,verifyAcl,plan);
            plan.Add(Tuple.Create(entry,dir));
        }
    }
    internal static void DeleteOwned(string path,string parent,Action<string> verifyAcl,Action<string> deleteFile,Action<string,string> removeRoot){
        RequireOwned(path,parent,verifyAcl);
        string marker=Path.Combine(path,MarkerName);
        var plan=new List<Tuple<string,bool>>();
        PlanCleanup(path,marker,verifyAcl,plan);
        foreach(var item in plan){
            CheckChild(item.Item1,Path.GetDirectoryName(item.Item1));var attrs=File.GetAttributes(item.Item1);
            if((attrs&FileAttributes.ReparsePoint)!=0||PlainDirectory(attrs)!=item.Item2)
                throw new IOException("Installation entry changed before cleanup: "+item.Item1);
            verifyAcl(item.Item1);
            if(item.Item2)Directory.Delete(item.Item1,false);else deleteFile(item.Item1);
        }
        RequireOwned(path,parent,verifyAcl);
        var remaining=Directory.GetFileSystemEntries(path);
        if(remaining.Length!=1||!String.Equals(remaining[0],marker,StringComparison.OrdinalIgnoreCase))
            throw new IOException("Unexpected entries remain; refusing to remove the ownership marker: "+path);
        removeRoot(path,marker); // marker is last, and the final removal must not recurse
    }
    static Microsoft.Win32.SafeHandles.SafeFileHandle OpenObject(string path,bool directory,bool shareDelete,out FileIdentity id){
        // FILE_READ_ATTRIBUTES, FILE_SHARE_READ|WRITE[|DELETE], OPEN_EXISTING,
        // FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT (do not follow links).
        var handle=OpenFile(path,0x80,shareDelete?7u:3u,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
        try{
            FileInformation info;
            if(handle.IsInvalid||!GetFileInformationByHandle(handle,out info))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Could not check cleanup object.");
            if((info.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=(directory?FileAttributes.Directory:0))
                throw new IOException("Unexpected directory, file, or link during cleanup.");
            // FILE_ID_INFO supplies a 128-bit ID, also suitable for ReFS.
            if(!GetFileInformationByHandleEx(handle,FileIdInfo,out id,(uint)Marshal.SizeOf(typeof(FileIdentity))))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Could not verify cleanup object identity.");
            return handle;
        }catch{handle.Dispose();throw;}
    }
    static Microsoft.Win32.SafeHandles.SafeFileHandle OpenDirectory(string path,bool shareDelete,out FileIdentity id){
        return OpenObject(path,true,shareDelete,out id);
    }
    static bool SameObject(FileIdentity original,FileIdentity current){
        return current.Volume==original.Volume&&current.High==original.High&&current.Low==original.Low;
    }
    static void SameDirectory(FileIdentity original,FileIdentity current){
        if(!SameObject(original,current))throw new IOException("Cleanup directory was replaced; refusing to change its marker.");
    }
    internal static void MoveMarkerNoClobber(string source,string dest){
        // No REPLACE_EXISTING, COPY_ALLOWED, or delay. Keep the same file (and
        // descriptor), not an ACL reconstructed by a fresh CreateFile call.
        if(!MoveFileEx(source,dest,0))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Could not move the ownership marker.");
    }
    static void VerifyParkedMarker(string parked,string parent,FileIdentity original,Action<string> verifyAcl){
        CheckChild(parked,parent);FileIdentity current;
        using(OpenObject(parked,false,true,out current)){
            if(!SameObject(original,current))throw new IOException("Parked ownership marker was replaced; leaving it untouched.");
            RequireFile(parked,parent,verifyAcl);
            if(File.ReadAllText(parked)!=MarkerValue)throw new IOException("Unexpected parked ownership marker.");
        }
    }
    internal static void MoveMarkerLast(string path,string parked,Action park,Action<string> removeRoot,
                                        Action restore,Action<string> discard,Action<string> trace){
        park();
        try{removeRoot(path);}
        catch{
            try{restore();trace("ownership marker restored after root cleanup failed: "+path);}
            catch(Exception e){trace("ownership marker retained at "+Path.GetFileName(parked)+": "+e.Message);}
            throw;
        }
        // The root is gone. Failure to remove our parked file is housekeeping,
        // not a failure to remove the root or a reason to orphan anything else.
        try{discard(parked);}
        catch(Exception e){trace("ownership marker cleanup incomplete at "+Path.GetFileName(parked)+": "+e.Message);}
    }
    internal static void DeleteVerifiedRoot(string path,string marker,Action<string> verifyAcl,Action<string> removeRoot,Action<string> trace){
        FileIdentity original;
        string parent=Path.GetDirectoryName(path);
        CheckChild(path,parent);verifyAcl(parent);
        string parked=Path.Combine(parent,"Desktop.marker-"+Guid.NewGuid().ToString("N")+".tmp");
        Microsoft.Win32.SafeHandles.SafeFileHandle markerHold=null;
        FileIdentity markerId=default(FileIdentity);
        try{
            using(OpenDirectory(path,true,out original)){
                MoveMarkerLast(path,parked,delegate{
                    FileIdentity current;
                    using(OpenDirectory(path,false,out current)){
                        SameDirectory(original,current);
                        RequireOwned(path,parent,verifyAcl);
                        var remaining=Directory.GetFileSystemEntries(path);
                        if(remaining.Length!=1||!String.Equals(remaining[0],marker,StringComparison.OrdinalIgnoreCase))
                            throw new IOException("Unexpected entries remain; refusing to move the ownership marker: "+path);
                        CheckChild(parked,parent);
                        // Keep the original ID live even if another trusted actor moves the parked name.
                        markerHold=OpenObject(marker,false,true,out markerId);
                        MoveMarkerNoClobber(marker,parked);
                    }
                },removeRoot,delegate{
                    FileIdentity current;
                    using(OpenDirectory(path,false,out current)){
                        SameDirectory(original,current);verifyAcl(path);
                        if(Directory.GetFileSystemEntries(path).Length!=0)
                            throw new IOException("Nonempty cleanup directory left untouched; refusing to restore its marker.");
                        VerifyParkedMarker(parked,parent,markerId,verifyAcl);
                        CheckChild(marker,path);
                        MoveMarkerNoClobber(parked,marker);
                    }
                },delegate(string name){
                    VerifyParkedMarker(name,parent,markerId,verifyAcl);
                    File.Delete(name);
                },trace);
            }
        }finally{if(markerHold!=null)markerHold.Dispose();}
    }
    internal static void FinishBackup(string backup,string legacy,string parent,Action<string> verifyAcl,Action<string> deleteOwned,Action<string> trace){
        // This is post-commit housekeeping. Retain the known-good previous
        // generation when the old fixed path can't be reused. Never sweep names.
        try{
            RequireOwned(backup,parent,verifyAcl);
            var state=InspectOptional(legacy,parent,verifyAcl,trace);
            if(state==OptionalState.Unverified){
                trace("verified previous generation retained at "+Path.GetFileName(backup));
                return;
            }
            if(state==OptionalState.Owned)deleteOwned(legacy);
            MoveOwned(backup,legacy,parent,verifyAcl);
        }catch(Exception e){trace("post-install backup housekeeping incomplete for "+Path.GetFileName(backup)+": "+e.Message);}
    }
}
internal static class Setup {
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
    static void DirectChild(string path,string parent){SetupInstallationTree.CheckChild(path,parent);}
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
    static void StampNewStage(string path){
        var sec=new FileSecurity();sec.SetSecurityDescriptorSddlForm(FileSd);
        SetupInstallationTree.CreateMarker(Path.Combine(path,SetupInstallationTree.MarkerName),sec);
    }
    static void Owned(string path){SetupInstallationTree.RequireOwned(path,Parent,SafeAcl);}
    static void MoveOwned(string source,string dest){SetupInstallationTree.MoveOwned(source,dest,Parent,SafeAcl);}
    static string VerifiedLegacy(){return SetupInstallationTree.VerifiedOptional(Rollback,Parent,SafeAcl,SetupTrace);}
    static void Walk(string path,Action<string,bool> apply){
        foreach(var entry in Directory.EnumerateFileSystemEntries(path)){
            DirectChild(entry,path);bool dir=Directory.Exists(entry);apply(entry,dir);if(dir)Walk(entry,apply);
        }
    }
    static void DeleteOwned(string path){
        SetupInstallationTree.DeleteOwned(path,Parent,SafeAcl,File.Delete,
            delegate(string folder,string marker){SetupInstallationTree.DeleteVerifiedRoot(folder,marker,SafeAcl,Directory.Delete,SetupTrace);});
    }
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
    // Only live GUI and the verified alias can block cutover; a stale fixed
    // backup isn't part of this transaction and must not be probed as payload.
    static string CheckGuiBeforeChange(bool install,string candidateDir,out bool hasLive){
        hasLive=SetupGuiReadiness.CheckGeneration(Desktop.Home,"当前安装目录",Owned,DirectChild);
        string previousDir=install&&hasLive?Desktop.Home:VerifiedLegacy();
        if(install||(hasLive&&SetupInstallationTree.Exists(Path.Combine(candidateDir,"SGFG-Vue.exe"))))
            ClassicEntry(install,candidateDir,previousDir,true);
        return previousDir;
    }
    static bool MatchesPriorGui(string previousDir,string digest){
        if(previousDir==null)return false;
        Owned(previousDir);
        foreach(string name in new[]{"SGFG-GUI.exe","SGFG-Vue.exe"}){
            string candidate=Path.Combine(previousDir,name);
            if(!SetupInstallationTree.Exists(candidate))continue;
            SetupInstallationTree.RequireFile(candidate,previousDir,SafeAcl);
            if(Wfp.HashFile(candidate)==digest)return true;
        }
        return false;
    }
    static bool VerifyClassicEntry(string dir,string entry,bool hasBackup){
        try{SafeAcl(dir);SetupInstallationTree.RequireFile(entry,dir,SafeAcl);return true;}
        catch(IOException){if(hasBackup)throw;}
        catch(UnauthorizedAccessException){if(hasBackup)throw;}
        catch(System.Security.SecurityException){if(hasBackup)throw;}
        SetupTrace("unverified independent classic entry left untouched");
        return false;
    }
    static void ClassicEntry(bool install,string guiDir,string previousDir,bool preflight){
        string dir=Path.Combine(Parent,"SGFG-NG"),entry=Path.Combine(dir,"sgfg-ng.exe"),
               backup=Path.Combine(dir,"sgfg-ng-classic.exe"),gui=Path.Combine(guiDir,"SGFG-Vue.exe");
        if(!SetupInstallationTree.Exists(dir))return;
        DirectChild(dir,Parent);
        if(!SetupInstallationTree.Exists(entry))return;
        bool hasBackup=SetupInstallationTree.Exists(backup);
        if(!VerifyClassicEntry(dir,entry,hasBackup))return;
        string original=Wfp.HashFile(entry);
        if(original!=ClassicHash && !hasBackup)return; // different independent distribution
        if(hasBackup){
            SetupInstallationTree.RequireFile(backup,dir,SafeAcl);
            if(Wfp.HashFile(backup)!=ClassicHash)throw new InvalidDataException("Existing classic GUI backup has changed.");
            SetupInstallationTree.RequireFile(gui,guiDir,SafeAcl);
            bool current=original==Wfp.HashFile(gui);
            if(!current && !MatchesPriorGui(previousDir,original))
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
        SetupInstallationTree.RequireFile(gui,guiDir,SafeAcl);
        string tmp=Path.Combine(dir,".sgfg-entry-"+Guid.NewGuid().ToString("N")+".tmp");
        Exception primary=null;
        try {File.Copy(gui,tmp);File.Replace(tmp,entry,hasBackup?null:backup);}
        catch(Exception e){primary=e;throw;}
        finally {CleanupAfter("classic-temp",primary,delegate{if(File.Exists(tmp))File.Delete(tmp);});}
    }
    static void Install(string client){
        SafeAcl(Parent);SafeAcl(Path.GetDirectoryName(Wfp.Backend));SafeAcl(Wfp.Backend);
        if(Wfp.HashFile(Wfp.Backend)!=Wfp.BackendSha)throw new InvalidDataException("Unexpected sing-box binary.");
        SecureDir(Desktop.Shared,Path.GetDirectoryName(Desktop.Shared));
        string stage=Path.Combine(Parent,"Desktop.stage-"+Guid.NewGuid().ToString("N"));
        string backup=SetupInstallationTree.NewBackup(Parent);
        bool old=false,promoted=false,existing=false,stopped=false,stageOwned=false,hasLive;
        Dictionary<string,object> proofData;
        Exception primary=null;
        string phase="stage-payload";
        try{
            SetupInstallationTree.CreateFreshDirectory(stage,Parent,DirSd);
            SafeAcl(stage);StampNewStage(stage);stageOwned=true;
            Stage(stage,client);
            phase="check-gui";CheckGuiBeforeChange(true,stage,out hasLive);
            phase="quiesce";QuiesceForSetup(true);CheckIdle();
            phase="recheck-gui";string previous=CheckGuiBeforeChange(true,stage,out hasLive);
            phase="stop-guard";existing=HasService();if(existing){ServiceRunning(false);stopped=true;}
            if(hasLive){
                phase="backup-live";SetupTrace("previous generation reserved at "+Path.GetFileName(backup));
                MoveOwned(Desktop.Home,backup);old=true;
            }
            phase="promote-stage";MoveOwned(stage,Desktop.Home);stageOwned=false;promoted=true;
            phase="validate-kernel";
            SetupTrace("validating staged WFP policy and scoped kernel behavior");
            proofData=InstalledDiagnostic(false);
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
            phase="replace-classic-entry";ClassicEntry(true,Desktop.Home,old?backup:previous,false);
        }catch(Exception e){
            primary=e;
            SetupTrace("install["+phase+"] failed: "+e);
            try{
                if(promoted){
                    if(HasService()){if(existing)ServiceRunning(false);else DropService();}
                    // Move the candidate away before doing any fallible recursive cleanup.
                    MoveOwned(Desktop.Home,stage);stageOwned=true;
                }
                if(old)MoveOwned(backup,Desktop.Home);
                if(stopped && HasService())ServiceRunning(true);
            }catch(Exception undo){
                SetupTrace("rollback after install["+phase+"] failed: "+undo);
                throw new InvalidOperationException("安装失败 ["+phase+"]: "+e.Message+"；自动回退也失败，请保留安装日志。",e);
            }
            throw new InvalidOperationException("安装失败 ["+phase+"]: "+e.Message,e);
        }finally{CleanupAfter("stage after install["+phase+"]",primary,delegate{if(stageOwned)DeleteOwned(stage);});}
        // Machine commit is complete. A stale advisory receipt or failed
        // housekeeping must not undo a successful classic entry replacement.
        try{
            proofData["servicePeerVerified"]=true;Diagnostics.SaveReport(proofData);
            File.WriteAllText(Path.Combine(Desktop.Shared,"installed-build.txt"),Wfp.HashFile(Desktop.Exe),Encoding.ASCII);
        }catch(Exception e){SetupTrace("install committed; advisory receipt not updated: "+e.Message);}
        if(old)SetupInstallationTree.FinishBackup(backup,Rollback,Parent,SafeAcl,DeleteOwned,SetupTrace);
    }
    static void CleanupAfter(string location,Exception primary,Action cleanup){
        try{cleanup();}
        catch(Exception secondary){
            if(primary==null)throw;
            SetupTrace("cleanup "+location+" failed: "+secondary);
        }
    }
    static void Remove(){
        if(!SetupInstallationTree.Exists(Parent)){
            if(HasService())throw new IOException("Guard exists without its installation directory.");
            return;
        }
        SafeAcl(Parent);
        bool hasLive;
        CheckGuiBeforeChange(false,Desktop.Home,out hasLive);
        QuiesceForSetup(false);CheckIdle();
        string previous=CheckGuiBeforeChange(false,Desktop.Home,out hasLive);
        if(hasLive&&SetupInstallationTree.Exists(Path.Combine(Desktop.Home,"SGFG-Vue.exe")))ClassicEntry(false,Desktop.Home,previous,false);
        if(HasService())DropService();
        if(hasLive)DeleteOwned(Desktop.Home);
        if(previous!=null){
            try{DeleteOwned(previous);}
            catch(Exception e){SetupTrace("uninstall legacy backup left in place: "+e.Message);}
        }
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
