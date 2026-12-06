// Offline harness. Runs only in its own temporary directory; never calls UAC, SCM,
// WFP or the installer and never enumerates or terminates a user's processes.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Reflection;
using System.Threading;
using SgfgDesktop;

internal static class SetupGuiReadinessTests {
    static void Assert(bool test,string msg){if(!test)throw new Exception(msg);}
    static void ExpectBlocked(Action action,string label,string file){
        try{action();}catch(InvalidOperationException e){
            Assert(e.Message.Contains(label)&&e.Message.Contains(Path.GetFileName(file))&&e.Message.Contains("重试"),"unhelpful error: "+e);
            Assert(e.InnerException is IOException||e.InnerException is UnauthorizedAccessException,"missing cause");
            return;
        }
        throw new Exception("Replaceability check accepted a blocked GUI file");
    }
    static int HoldMappedImage(string ready,string release){
        File.WriteAllText(ready,"ready");
        var until=Stopwatch.StartNew();while(!File.Exists(release)&&until.ElapsedMilliseconds<15000)Thread.Sleep(25);
        return File.Exists(release)?0:2;
    }
    static void WindowsMapped(string root,string image){
        File.Copy(Assembly.GetExecutingAssembly().Location,image);
        string ready=Path.Combine(root,"ready"),release=Path.Combine(root,"release");
        var start=new ProcessStartInfo(image,"--mapped-fixture \""+ready+"\" \""+release+"\""){UseShellExecute=false,
            WorkingDirectory=root,CreateNoWindow=true};
        using(var child=Process.Start(start)){
            try{
                var wait=Stopwatch.StartNew();while(!File.Exists(ready)&&!child.HasExited&&wait.ElapsedMilliseconds<5000)Thread.Sleep(25);
                Assert(File.Exists(ready),"temporary mapped test image did not start");
                ExpectBlocked(delegate{SetupGuiReadiness.Check(image,"当前安装目录");},"当前安装目录",image);
                Assert(!child.HasExited,"probe unexpectedly terminated another process");
            }finally{File.WriteAllText(release,"release");Assert(child.WaitForExit(6000)&&child.ExitCode==0,"fixture did not exit normally");}
        }
        SetupGuiReadiness.Check(image,"当前安装目录");
    }
    const string AppFile="SGFG-Vue.exe";
    static readonly Action<string> AllowFixture=delegate{};
    static string Tree(string folder,string value,string marker){
        Directory.CreateDirectory(folder);
        string image=Path.Combine(folder,AppFile);
        File.WriteAllText(image,value);
        if(marker!=null)File.WriteAllText(Path.Combine(folder,SetupInstallationTree.MarkerName),marker);
        return image;
    }
    static void SameTree(string folder,string value){Assert(File.ReadAllText(Path.Combine(folder,AppFile))==value,"fixture tree changed: "+folder);}
    static void Fails(Action task,string text){
        try{task();}
        catch(IOException){return;}
        throw new Exception(text);
    }
    static void CleanFixture(string folder,string root,Action<string> acl,Action<string> deleteFile){
        SetupInstallationTree.DeleteOwned(folder,root,acl,deleteFile,delegate(string dir,string m){
            string saved=Path.Combine(root,"fixture-park-"+Guid.NewGuid().ToString("N"));
            SetupInstallationTree.MoveMarkerLast(dir,saved,()=>File.Move(m,saved),Directory.Delete,()=>File.Move(saved,m),File.Delete,delegate{});
        });
    }
    static byte[] AclBinary(RawAcl acl){
        if(acl==null)return null;
        byte[] value=new byte[acl.BinaryLength];acl.GetBinaryForm(value,0);return value;
    }
    static bool SameBytes(byte[] a,byte[] b){return a==null||b==null?a==b:a.SequenceEqual(b);}
    static void RequireSameMarker(string path,byte[] bytes,RawSecurityDescriptor before){
        Assert(File.Exists(path),"native marker absent");
        var sections=AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group;
        var after=new RawSecurityDescriptor(File.GetAccessControl(path,sections).GetSecurityDescriptorBinaryForm(),0);
        bool unchangedBytes=SameBytes(bytes,File.ReadAllBytes(path));
        bool sameOwner=Object.Equals(before.Owner,after.Owner),sameGroup=Object.Equals(before.Group,after.Group);
        bool sameDacl=SameBytes(AclBinary(before.DiscretionaryAcl),AclBinary(after.DiscretionaryAcl));
        bool sameFlags=before.ControlFlags==after.ControlFlags;
        Console.WriteLine("MARKER_NATIVE bytes={0} owner={1} group={2} dacl={3} flags={4} beforeFlags=0x{5:x4} afterFlags=0x{6:x4} beforeAces={7} afterAces={8}",
            unchangedBytes,sameOwner,sameGroup,sameDacl,sameFlags,(int)before.ControlFlags,(int)after.ControlFlags,
            before.DiscretionaryAcl==null?-1:before.DiscretionaryAcl.Count,after.DiscretionaryAcl==null?-1:after.DiscretionaryAcl.Count);
        Assert(unchangedBytes,"native marker bytes changed");
        Assert(sameOwner,"native marker owner changed");
        Assert(sameGroup,"native marker group changed");
        Assert(sameFlags,"native marker security control flags changed");
        Assert(sameDacl,"native marker discretionary ACL changed");
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle file,int type,[Out]byte[] id,uint size);
    static byte[] WindowsMarkerId(string path){
        var id=new byte[24]; // FILE_ID_INFO: volume serial + 128-bit file identifier
        using(var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
            if(!GetFileInformationByHandleEx(file.SafeFileHandle,18,id,(uint)id.Length))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        return id;
    }
    static void TreeFixture(string test,string root){
        string fixedPath=Path.Combine(root,"Desktop.rollback"),live=Path.Combine(root,"Desktop"),
               stage=Path.Combine(root,"Desktop.stage-fixture"),backup=SetupInstallationTree.NewBackup(root);
        string other=SetupInstallationTree.NewBackup(root),owner=SetupInstallationTree.MarkerValue,
               marker=Path.Combine(fixedPath,SetupInstallationTree.MarkerName);
        var trace=new List<string>();
        switch(test){
        case "unmarked": case "wrong-marker": case "refused-acl": case "marker-directory":
            var app=Tree(fixedPath,"foreign",test=="wrong-marker"?"Other project":test=="refused-acl"?owner:null);
            if(test=="marker-directory")Directory.CreateDirectory(marker);
            var modified=File.GetLastWriteTimeUtc(app);
            Action<string> inspect=delegate(string file){
                Assert(file!=app,"unverified legacy payload was inspected");
                if(file==fixedPath&&test=="refused-acl")throw new UnauthorizedAccessException("fixture");
            };
            Assert(SetupInstallationTree.VerifiedOptional(fixedPath,root,inspect,trace.Add)==null,"foreign folder supplied alias evidence");
            Tree(live,"previous",owner);Tree(stage,"new",owner);Tree(other,"other verified transaction",owner);
            using(File.Open(app,FileMode.Open,FileAccess.Read,FileShare.None)){
                SetupInstallationTree.MoveOwned(live,backup,root,inspect);
                SetupInstallationTree.MoveOwned(stage,live,root,inspect);
                SetupInstallationTree.FinishBackup(backup,fixedPath,root,inspect,
                    delegate(string b){throw new Exception("unexpected cleanup in collision: "+b);},trace.Add);
            }
            SameTree(live,"new");SameTree(backup,"previous");SameTree(fixedPath,"foreign");SameTree(other,"other verified transaction");
            Assert(File.GetLastWriteTimeUtc(app)==modified&&trace.Exists(s=>s.Contains("verified previous generation retained")),"collision retention unverifiable");
            Assert(Directory.GetFileSystemEntries(fixedPath).Length==(test=="unmarked"?1:2),"foreign tree relabelled");
            if(test=="wrong-marker")Assert(File.ReadAllText(marker)=="Other project","foreign marker altered");
            if(test=="marker-directory")Assert(Directory.Exists(marker),"foreign marker dir altered");
            SetupInstallationTree.RequireOwned(backup,root,AllowFixture);
            break;
        case "normal": case "no-legacy":
            if(test=="normal")Tree(fixedPath,"older",owner);
            Tree(live,"previous",owner);Tree(stage,"new",owner);
            SetupInstallationTree.MoveOwned(live,backup,root,AllowFixture);
            SetupInstallationTree.MoveOwned(stage,live,root,AllowFixture);
            SetupInstallationTree.FinishBackup(backup,fixedPath,root,AllowFixture,p=>CleanFixture(p,root,AllowFixture,File.Delete),trace.Add);
            SameTree(live,"new");SameTree(fixedPath,"previous");
            Assert(!Directory.Exists(backup)&&trace.Count==0,"normal backup was not retained in fixed slot");
            break;
        case "collision": case "file-collision":
            Tree(live,"old",owner);
            if(test=="collision")Tree(backup,"occupied",null);else File.WriteAllText(backup,"occupied");
            Fails(()=>SetupInstallationTree.MoveOwned(live,backup,root,AllowFixture),"collision adopted");
            SameTree(live,"old");
            if(test=="collision")SameTree(backup,"occupied");else Assert(File.ReadAllText(backup)=="occupied","foreign object changed");
            break;
        case "restore-before": case "restore-after":
            Tree(fixedPath,"unknown",null);Tree(live,"exact previous version",owner);
            Tree(stage,"candidate",test=="restore-before"?null:owner);
            SetupInstallationTree.MoveOwned(live,backup,root,AllowFixture);
            if(test=="restore-before")Fails(()=>SetupInstallationTree.MoveOwned(stage,live,root,AllowFixture),"stage without marker moved");
            else{
                SetupInstallationTree.MoveOwned(stage,live,root,AllowFixture);
                SetupInstallationTree.MoveOwned(live,stage,root,AllowFixture);
            }
            SetupInstallationTree.MoveOwned(backup,live,root,AllowFixture);
            SameTree(live,"exact previous version");SameTree(stage,"candidate");SameTree(fixedPath,"unknown");
            break;
        case "live-unmarked":
            Tree(live,"unknown",null);
            Fails(()=>SetupGuiReadiness.CheckGeneration(live,"live",p=>SetupInstallationTree.RequireOwned(p,root,AllowFixture),SetupInstallationTree.CheckChild),
                "unverified live treated as absent");
            Assert(!SetupGuiReadiness.CheckGeneration(stage,"absent",p=>SetupInstallationTree.RequireOwned(p,root,AllowFixture),SetupInstallationTree.CheckChild),
                "missing installation treated as present");
            SameTree(live,"unknown");break;
        case "marker-last": case "late-entry":
            var image=Tree(fixedPath,"stays owned after failure",owner);
            var removed=new List<string>();
            Fails(()=>CleanFixture(fixedPath,root,AllowFixture,delegate(string f){
                Assert(f==image,"marker or unknown path deleted before fixture failure");removed.Add(f);
                if(test=="marker-last")throw new IOException("simulated child lock");
                File.Delete(f);File.WriteAllText(Path.Combine(fixedPath,"late-arrival"),"new");
            }),"unexpected cleanup success");
            Assert(File.ReadAllText(marker)==owner&&removed.Count==1,"marker lost before payload cleanup");
            if(test=="marker-last")SameTree(fixedPath,"stays owned after failure");
            else Assert(File.Exists(Path.Combine(fixedPath,"late-arrival")),"late file was deleted");
            removed.Clear();
            CleanFixture(fixedPath,root,AllowFixture,delegate(string f){removed.Add(f);File.Delete(f);});
            Assert(!removed.Contains(marker)&&!Directory.Exists(fixedPath),"marker was deleted as payload or root remained");
            break;
        case "cleanup-failure-post-commit":
            var cannotDelete=Tree(fixedPath,"stale",owner);
            Tree(live,"new",owner);Tree(backup,"old",owner);
            Action<string> verify=delegate(string s){if(s==cannotDelete)throw new UnauthorizedAccessException("fixture child");};
            SetupInstallationTree.FinishBackup(backup,fixedPath,root,verify,p=>CleanFixture(p,root,verify,File.Delete),trace.Add);
            SameTree(live,"new");SameTree(fixedPath,"stale");SameTree(backup,"old");
            Assert(trace.Exists(s=>s.Contains("housekeeping incomplete")),"post-commit retention not logged");break;
        case "restore-marker": case "dont-overwrite-marker": case "park-cleanup-failure":
            Directory.CreateDirectory(fixedPath);SetupInstallationTree.CreateMarker(marker,null);
            string saved=Path.Combine(root,"parked-marker");
            var failure=new IOException("original nonrecursive root failure");
            bool original=false;
            try{
                SetupInstallationTree.MoveMarkerLast(fixedPath,saved,()=>File.Move(marker,saved),delegate(string p){
                    Assert(!File.Exists(marker)&&File.ReadAllText(saved)==owner,"marker not parked last");
                    if(test=="park-cleanup-failure"){Directory.Delete(p,false);return;}
                    if(test=="dont-overwrite-marker")File.WriteAllText(marker,"independent new marker");
                    throw failure;
                },()=>File.Move(saved,marker),name=>{
                    if(test=="park-cleanup-failure")throw new IOException("parked file held");
                    File.Delete(name);
                },trace.Add);
            }catch(IOException error){original=Object.ReferenceEquals(error,failure);}
            if(test=="park-cleanup-failure"){
                Assert(!original&&!Directory.Exists(fixedPath)&&File.ReadAllText(saved)==owner,"post-success cleanup undid root removal or removed parked marker");
                Assert(trace.Exists(s=>s.Contains("cleanup incomplete")),"retained parked marker wasn't logged");
            }else{
                Assert(original,"rollback replaced original failure");
                Assert(File.ReadAllText(marker)==(test=="restore-marker"?owner:"independent new marker"),"missing or overwritten marker");
                Assert(File.Exists(saved)==(test=="dont-overwrite-marker"),"parked marker incorrectly discarded or leaked");
                if(test=="dont-overwrite-marker")Assert(File.ReadAllText(saved)==owner,"original parked bytes changed");
                Assert(trace.Exists(s=>s.Contains(test=="restore-marker"?"marker restored":"marker retained")),"restore outcome not logged");
            }
            break;
        case "native-stage":
            Tree(stage,"occupied",null);
            bool denied=false;
            try{SetupInstallationTree.CreateFreshDirectory(stage,root,"D:(A;OICI;FA;;;SY)");}
            catch(System.ComponentModel.Win32Exception e){denied=e.NativeErrorCode==183;}
            Assert(denied,"CreateDirectoryW adopted existing stage");SameTree(stage,"occupied");break;
        case "native-park-collision":
            Directory.CreateDirectory(fixedPath);SetupInstallationTree.CreateMarker(marker,null);
            var occupied=Path.Combine(root,"existing-exact-name");
            File.WriteAllText(occupied,"preserve destination");
            bool noClobber=false;
            try{SetupInstallationTree.MoveMarkerNoClobber(marker,occupied);}
            catch(System.ComponentModel.Win32Exception e){noClobber=e.NativeErrorCode==183||e.NativeErrorCode==80;}
            Assert(noClobber&&File.ReadAllText(marker)==owner&&File.ReadAllText(occupied)=="preserve destination",
                "native move altered a collision or original marker");
            break;
        case "native-root-delete":
            Directory.CreateDirectory(fixedPath);SetupInstallationTree.CreateMarker(marker,null);
            SetupInstallationTree.DeleteVerifiedRoot(fixedPath,marker,AllowFixture,Directory.Delete,trace.Add);
            Assert(!Directory.Exists(fixedPath)&&Directory.GetFileSystemEntries(root).Length==0&&trace.Count==0,
                "verified empty native directory or its parked marker remained");break;
        case "native-marker": case "native-protected-marker": case "native-marker-swap": case "native-new-marker":
        case "native-park-swap-restore": case "native-park-swap-discard":
            Directory.CreateDirectory(fixedPath);
            FileSecurity acl=null;
            if(test=="native-protected-marker"){
                acl=new FileSecurity();
                using(var identity=System.Security.Principal.WindowsIdentity.GetCurrent())
                    acl.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;"+identity.User.Value+")");
            }
            SetupInstallationTree.CreateMarker(marker,acl);
            var sections=AccessControlSections.Access|AccessControlSections.Owner|AccessControlSections.Group;
            var markerBytes=File.ReadAllBytes(marker);var markerId=WindowsMarkerId(marker);
            var before=new RawSecurityDescriptor(File.GetAccessControl(marker,sections).GetSecurityDescriptorBinaryForm(),0);
            if(acl!=null)Assert((before.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0,"protected fixture not protected");
            var expected=new IOException("native nonrecursive delete interrupted");
            bool swapPark=test.StartsWith("native-park-swap-",StringComparison.Ordinal);
            string displacedMarker=Path.Combine(root,"displaced-marker-fixture");
            byte[] replacementId=null;
            bool originalError=false;
            try{
                SetupInstallationTree.DeleteVerifiedRoot(fixedPath,marker,AllowFixture,delegate(string old){
                    Assert(!File.Exists(marker)&&Directory.GetFiles(root,"Desktop.marker-*.tmp").Length==1,"native marker not safely parked");
                    if(test=="native-marker-swap"){
                        Directory.Move(old,other);Directory.CreateDirectory(old);
                    }
                    if(test=="native-new-marker")File.WriteAllText(marker,"independent new marker");
                    if(swapPark){
                        string originalPark=Directory.GetFiles(root,"Desktop.marker-*.tmp").Single();
                        File.Move(originalPark,displacedMarker);
                        // Match the content and regular-file form so only a real
                        // identity check prevents clobbering someone else's object.
                        SetupInstallationTree.CreateMarker(originalPark,null);
                        replacementId=WindowsMarkerId(originalPark);
                        if(test=="native-park-swap-discard"){Directory.Delete(old,false);return;}
                    }
                    throw expected;
                },trace.Add);
            }catch(IOException actual){originalError=Object.ReferenceEquals(expected,actual);}
            Assert(originalError==(test!="native-park-swap-discard"),"native cleanup outcome changed original result");
            var parked=Directory.GetFiles(root,"Desktop.marker-*.tmp");
            if(swapPark){
                Assert(!File.Exists(marker)&&parked.Length==1&&WindowsMarkerId(parked[0]).SequenceEqual(replacementId),
                    "substituted parked marker was returned or deleted");
                Assert(trace.Exists(s=>s.Contains("marker was replaced")),"parked identity refusal not logged");
                Assert(WindowsMarkerId(displacedMarker).SequenceEqual(markerId),"original parked object disappeared");
                RequireSameMarker(displacedMarker,markerBytes,before);
                break;
            }
            if(test=="native-marker-swap"){
                Assert(!File.Exists(marker)&&trace.Exists(s=>s.Contains("was replaced"))&&parked.Length==1,"substituted path received marker or original was lost");
            }
            if(test=="native-new-marker"){
                Assert(File.ReadAllText(marker)=="independent new marker"&&parked.Length==1&&trace.Exists(s=>s.Contains("marker retained")),
                    "new marker overwritten or parked original removed");
            }
            string originalLocation=(test=="native-marker-swap"||test=="native-new-marker")?parked.Single():marker;
            if(originalLocation==marker)Assert(parked.Length==0,"restored marker left a duplicate");
            Assert(WindowsMarkerId(originalLocation).SequenceEqual(markerId),"restored/parked marker was a different file object");
            RequireSameMarker(originalLocation,markerBytes,before);
            break;
        default:throw new ArgumentException("unknown setup tree fixture");
        }
    }
    static void ReparseFixture(string root,string shape){
        string fixedPath=Path.Combine(root,"Desktop.rollback"),backup=SetupInstallationTree.NewBackup(root);
        var trace=new List<string>();Tree(backup,"previous installation",SetupInstallationTree.MarkerValue);
        Action<string> acl=delegate(string path){Assert(path!=fixedPath&&!path.StartsWith(fixedPath+Path.DirectorySeparatorChar),"traversed reparse");};
        Assert(SetupInstallationTree.VerifiedOptional(fixedPath,root,acl,trace.Add)==null,"untrusted reparse offered prior GUI proof");
        SetupInstallationTree.FinishBackup(backup,fixedPath,root,acl,delegate{throw new Exception("unknown backup cleanup");},trace.Add);
        Assert((File.GetAttributes(fixedPath)&FileAttributes.ReparsePoint)!=0,"untrusted link was removed");
        if(shape=="present")SameTree(Path.Combine(root,"target"),"unmodified");
        SameTree(backup,"previous installation");
        Assert(trace.Exists(s=>s.Contains("Reparse point refused")),"reparse refusal absent");
    }
    static int Main(string[] args){
        if(args.Length==3&&args[0]=="--mapped-fixture")return HoldMappedImage(args[1],args[2]);
        if(args.Length==3&&args[0]=="--reparse"){ReparseFixture(args[1],args[2]);return 0;}
        string root=Path.Combine(Path.GetTempPath(),"sgfg-setup-test-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);string path=Path.Combine(root,"SGFG-Vue.exe");
        const string content="unchanged image sentinel";
        try {
            if(args[0].StartsWith("tree:")){
                TreeFixture(args[0].Substring(5),root);Console.WriteLine("PASS "+args[0]);return 0;
            }
            switch(args[0]){
            case "available":
                File.WriteAllText(path,content);var old=DateTime.UtcNow.AddMinutes(-10);File.SetLastWriteTimeUtc(path,old);
                var stamp=File.GetLastWriteTimeUtc(path);SetupGuiReadiness.Check(path,"当前安装目录");
                Assert(File.ReadAllText(path)==content&&File.GetLastWriteTimeUtc(path)==stamp,"probe altered image");
                break;
            case "missing":
                SetupGuiReadiness.Check(path,"旧版回退目录");Assert(!File.Exists(path),"probe created a missing file");break;
            case "persistent":
                File.WriteAllText(path,content);using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None)){
                    var timer=Stopwatch.StartNew();
                    ExpectBlocked(delegate{SetupGuiReadiness.Check(path,"当前安装目录");},"当前安装目录",path);
                    Assert(timer.ElapsedMilliseconds<5000,"unbounded lock wait");
                }
                SetupGuiReadiness.Check(path,"当前安装目录");Assert(File.ReadAllText(path)==content,"lost live image");break;
            case "transient":
                File.WriteAllText(path,content);
                using(var held=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None)){
                    var release=new Thread(delegate(){Thread.Sleep(125);held.Dispose();});
                    release.Start();try{SetupGuiReadiness.Check(path,"当前安装目录");}finally{release.Join();}
                }
                Assert(File.ReadAllText(path)==content,"lost image during retry");break;
            case "read-only":
                File.WriteAllText(path,content);
                var attrs=File.GetAttributes(path);File.SetAttributes(path,attrs|FileAttributes.ReadOnly);
                try{ExpectBlocked(delegate{SetupGuiReadiness.Check(path,"旧版回退目录");},"旧版回退目录",path);}
                finally{File.SetAttributes(path,attrs);}
                Assert(File.ReadAllText(path)==content,"modified read-only file");break;
            case "reject-foreign":
                bool refused=false,childChecked=false;
                try{SetupGuiReadiness.CheckGeneration(root,"旧版回退目录",delegate{throw new InvalidDataException("foreign");},delegate{childChecked=true;});}
                catch(InvalidDataException e){refused=e.Message=="foreign";}
                Assert(refused&&!childChecked,"foreign directory was inspected");break;
            case "foreign-files":
                string other=Path.Combine(root,"Unrelated.exe");File.WriteAllText(other,content);
                int dirs=0;var children=new List<string>();
                using(File.Open(other,FileMode.Open,FileAccess.Read,FileShare.None)){
                    SetupGuiReadiness.CheckGeneration(root,"当前安装目录",delegate(string d){Assert(d==root,"wrong root");dirs++;},
                        delegate(string file,string owner){Assert(owner==root&&dirs==1,"path checked before ownership");children.Add(Path.GetFileName(file));});
                }
                Assert(dirs==1&&String.Join(",",children)=="SGFG-Vue.exe,SGFG-GUI.exe","unexpected paths probed");break;
            case "rollback-legacy":
                path=Path.Combine(root,"SGFG-GUI.exe");File.WriteAllText(path,content);
                using(File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None)){
                    ExpectBlocked(delegate{SetupGuiReadiness.CheckGeneration(root,"旧版回退目录",delegate{},delegate{});},"旧版回退目录",path);
                }
                Assert(File.ReadAllText(path)==content,"lost rollback image");break;
            case "mapped-windows":
                if(Environment.OSVersion.Platform!=PlatformID.Win32NT)throw new Exception("requires Windows");WindowsMapped(root,path);break;
            default: throw new ArgumentException("unknown test");
            }
            Console.WriteLine("PASS "+args[0]);return 0;
        }finally{Directory.Delete(root,true);}
    }
}
