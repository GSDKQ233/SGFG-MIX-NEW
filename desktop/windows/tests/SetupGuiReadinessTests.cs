// Offline harness. Runs only in its own temporary directory; never calls UAC, SCM,
// WFP or the installer and never enumerates or terminates a user's processes.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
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
            SetupInstallationTree.RemoveMarkerLast(dir,m,deleteFile,Directory.Delete,name=>SetupInstallationTree.CreateMarker(name,null),delegate{});
        });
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
            Assert(removed[removed.Count-1]==marker&&!Directory.Exists(fixedPath),"marker not removed last");
            break;
        case "cleanup-failure-post-commit":
            var cannotDelete=Tree(fixedPath,"stale",owner);
            Tree(live,"new",owner);Tree(backup,"old",owner);
            Action<string> verify=delegate(string s){if(s==cannotDelete)throw new UnauthorizedAccessException("fixture child");};
            SetupInstallationTree.FinishBackup(backup,fixedPath,root,verify,p=>CleanFixture(p,root,verify,File.Delete),trace.Add);
            SameTree(live,"new");SameTree(fixedPath,"stale");SameTree(backup,"old");
            Assert(trace.Exists(s=>s.Contains("housekeeping incomplete")),"post-commit retention not logged");break;
        case "restore-marker": case "dont-overwrite-marker":
            Directory.CreateDirectory(fixedPath);SetupInstallationTree.CreateMarker(marker,null);
            Assert(File.ReadAllText(marker)==owner,"fixture never stamped");
            var failure=new IOException("original nonrecursive root failure");
            bool original=false;
            try{
                SetupInstallationTree.RemoveMarkerLast(fixedPath,marker,File.Delete,delegate(string p){
                    Assert(!File.Exists(marker),"marker was not last");
                    if(test=="dont-overwrite-marker")File.WriteAllText(marker,"independent new marker");
                    throw failure;
                },name=>SetupInstallationTree.CreateMarker(name,null),trace.Add);
            }catch(IOException error){original=Object.ReferenceEquals(error,failure);}
            Assert(original,"rollback replaced original failure");
            Assert(File.ReadAllText(marker)==(test=="restore-marker"?owner:"independent new marker"),"missing or overwritten marker");
            Assert(trace.Exists(s=>s.Contains(test=="restore-marker"?"marker restored":"marker not restored")),"restore outcome not logged");
            break;
        case "native-stage":
            Tree(stage,"occupied",null);
            bool denied=false;
            try{SetupInstallationTree.CreateFreshDirectory(stage,root,"D:(A;OICI;FA;;;SY)");}
            catch(System.ComponentModel.Win32Exception e){denied=e.NativeErrorCode==183;}
            Assert(denied,"CreateDirectoryW adopted existing stage");SameTree(stage,"occupied");break;
        case "native-root-delete":
            Directory.CreateDirectory(fixedPath);SetupInstallationTree.CreateMarker(marker,null);
            SetupInstallationTree.DeleteVerifiedRoot(fixedPath,marker,AllowFixture,Directory.Delete,trace.Add);
            Assert(!Directory.Exists(fixedPath)&&trace.Count==0,"verified empty native directory was not removed");break;
        case "native-marker": case "native-marker-swap":
            Directory.CreateDirectory(fixedPath);SetupInstallationTree.CreateMarker(marker,null);
            var sections=System.Security.AccessControl.AccessControlSections.Access|System.Security.AccessControl.AccessControlSections.Owner|
                System.Security.AccessControl.AccessControlSections.Group;
            var before=File.GetAccessControl(marker,sections).GetSecurityDescriptorSddlForm(sections);
            var expected=new IOException("native nonrecursive delete interrupted");
            bool originalError=false;
            try{
                SetupInstallationTree.DeleteVerifiedRoot(fixedPath,marker,AllowFixture,delegate(string old){
                    Assert(!File.Exists(marker),"native marker deletion not reached");
                    if(test=="native-marker-swap"){
                        Directory.Move(old,other);Directory.CreateDirectory(old);
                    }
                    throw expected;
                },trace.Add);
            }catch(IOException actual){originalError=Object.ReferenceEquals(expected,actual);}
            Assert(originalError,"native restoration replaced original failure");
            if(test=="native-marker-swap")Assert(!File.Exists(marker)&&trace.Exists(s=>s.Contains("was replaced")),"substituted path received marker");
            else Assert(File.ReadAllText(marker)==owner&&File.GetAccessControl(marker,sections).GetSecurityDescriptorSddlForm(sections)==before,"native marker ACL or bytes changed");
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
