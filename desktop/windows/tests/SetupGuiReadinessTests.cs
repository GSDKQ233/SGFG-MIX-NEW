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
    static int Main(string[] args){
        if(args.Length==3&&args[0]=="--mapped-fixture")return HoldMappedImage(args[1],args[2]);
        string root=Path.Combine(Path.GetTempPath(),"sgfg-setup-test-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);string path=Path.Combine(root,"SGFG-Vue.exe");
        const string content="unchanged image sentinel";
        try {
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
