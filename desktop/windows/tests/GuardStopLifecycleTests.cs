// Offline fixtures. No WFP service, UAC, adapter, network, or installed path.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;
using SgfgDesktop;

internal static class GuardStopLifecycleTests
{
    static void Check(bool yes,string description)
    {
        if(!yes)throw new Exception(description);
    }
    static void ParallelExit()
    {
        var policy=new object();
        var process=new object();
        using (var callbackReturned=new ManualResetEvent(false))
        using (var withdrawn=new ManualResetEvent(false))
        {
            var watcher=new Thread(delegate(){
                lock(process){
                    GuardPolicy.QueueBackendExit(policy,()=>true,()=>withdrawn.Set());
                    callbackReturned.Set();
                }
            }) {IsBackground=true};
            lock(policy){
                watcher.Start();
                Check(callbackReturned.WaitOne(4000),"Process callback waited on Guard gate under Process lock");
                Check(!withdrawn.WaitOne(0),"Guard action ran under the Process callback");
                Check(Monitor.TryEnter(process,2000),"Guard could not proceed to dispose the Process");
                Monitor.Exit(process);
            }
            Check(watcher.Join(2000)&&withdrawn.WaitOne(4000),"ACTIVE backend exit did not withdraw permits");
        }
    }
    static void StaleExit(bool switched)
    {
        var policy=new object();
        var watched=new object();
        object current=watched;
        string phase="ACTIVE";
        using(var consulted=new ManualResetEvent(false))
        using(var unexpected=new ManualResetEvent(false))
        {
            lock(policy){
                GuardPolicy.QueueBackendExit(policy,delegate{
                    consulted.Set();
                    return Object.ReferenceEquals(current,watched)&&phase=="ACTIVE";
                },()=>unexpected.Set());
                if(switched)current=new object();else phase="STOPPING";
            }
            Check(consulted.WaitOne(4000),"queued exit did not check current guard state");
            lock(policy)Check(!unexpected.WaitOne(0),"stale backend exit changed another generation or STOPPING");
        }
    }
    static void CommitState(bool removes)
    {
        var order=new System.Collections.Generic.List<string>();
        const string locked="LOCKED";
        string phase=locked;
        var failure=new InvalidOperationException("injected removal failure");
        bool leaked=false;
        try{
            GuardPolicy.CommitRemoval(delegate{
                order.Add("remove");
                if(!removes)throw failure;
            },delegate{
                order.Add("idle");
                phase="IDLE";
            },delegate{
                order.Add("close");
                throw new IOException("injected close error");
            },committed=>order.Add("audit:"+(committed?"committed":"uncommitted")));
        }catch(InvalidOperationException observed){
            leaked=Object.ReferenceEquals(failure,observed);
            if(!leaked)throw;
        }
        Check(phase==(removes?"IDLE":locked),"phase does not reflect committed firewall state");
        Check(leaked!=removes,"wrong exception propagated after firewall cleanup");
        Check(String.Join(",",order)==(removes?"remove,idle,close,audit:committed":"remove,close,audit:uncommitted"),
            "unexpected WFP removal/commit/cleanup order");
    }
    static void ProtectedScope()
    {
        string sid=new String('a',32),gen=new String('b',32);
        var current=new System.Collections.Generic.Dictionary<string,object>{
            {"mode","tun"},{"phase","running"},{"session",sid},{"generation",gen}
        };
        var target=ProtectedStopTarget.Parse(new[]{"stop-tun",sid,gen,"--caller-ui"},3);
        Check(ProtectedStopTarget.Parse(new[]{"stop-tun"},1)==null,"explicit watchdog stop-tun syntax changed");
        var reviewed=ProtectedStopTarget.RequireLive("ACTIVE",current,target);
        Check(reviewed.Session==sid&&reviewed.Generation==gen,"captured identity did not round trip");
        bool rejected=false;
        try{ProtectedStopTarget.RequireLive("IDLE",current,target);}
        catch(InvalidOperationException){rejected=true;}
        Check(rejected,"an Idle Guard implicitly authorized protected Stop");
        current["generation"]=new String('c',32);rejected=false;
        try{ProtectedStopTarget.RequireLive("ACTIVE",current,target);}
        catch(InvalidOperationException){rejected=true;}
        Check(rejected,"a protected Stop target crossed generation");
        current["mode"]="proxy";rejected=false;
        try{ProtectedStopTarget.RequireLive("ACTIVE",current,target);}
        catch(InvalidOperationException){rejected=true;}
        Check(rejected,"a protected Stop could address proxy status");
        rejected=false;
        try{ProtectedStopTarget.Parse(new[]{"stop-tun",sid,"--something"},3);}
        catch(ArgumentException){rejected=true;}
        Check(rejected,"non-identity argument was accepted");
    }
    static System.Collections.Generic.Dictionary<string,object> TrayState(string mode,string phase,object auth)
    {
        return new System.Collections.Generic.Dictionary<string,object>{
            {"mode",mode},{"phase",phase},{"authenticated",auth},{"session",new String('a',32)},
            {"generation",new String('b',32)}
        };
    }
    static void TrayHealth()
    {
        var proxy=TrayState("proxy","running",true);
        var known=new TraySessionView("IDLE",true,proxy,true);
        Check(known.Connected&&known.CanStop&&!known.Pending,"healthy scoped local proxy was not shown as connected");
        var unproven=new TraySessionView("IDLE",true,proxy,false);
        Check(!unproven.Connected&&!unproven.CanStop&&unproven.Active,"generic liveness misidentified a stale local proxy");
        foreach(string guard in new[]{"UNAVAILABLE","OFFLINE","LOCKED","ACTIVE","ARMING","STOPPING"})
        {
            var stale=new TraySessionView(guard,true,proxy,true);
            Check(!stale.Connected&&!stale.CanStop,"stale local proxy offered connection actions under "+guard);
        }
        proxy["authenticated"]="true";
        var unverified=new TraySessionView("IDLE",true,proxy,true);
        Check(!unverified.Connected&&unverified.CanStop,"non-boolean authentication lit up or suppressed exact proxy Stop");
        proxy["authenticated"]=false;proxy["phase"]="error";
        var failed=new TraySessionView("IDLE",true,proxy,true);
        Check(!failed.Connected&&failed.CanStop,"a known stopped-waiting local proxy could not be safely stopped");
        var tun=TrayState("tun","running",true);
        Check(new TraySessionView("ACTIVE",true,tun,false).Connected,"healthy protected TUN did not light up");
        Check(!new TraySessionView("ACTIVE",false,tun,false).Connected,"wrong account or vanished TUN lit up");
        Check(!new TraySessionView("STOPPING",true,tun,false).Connected,"a stopping TUN stayed green");
        Check(!new TraySessionView("UNAVAILABLE",true,tun,false).Connected,"stale TUN stayed green after failed Guard");
        tun["phase"]="reloading";
        var pending=new TraySessionView("ARMING",true,tun,false);
        Check(!pending.Connected&&pending.Pending,"a reloading TUN did not show the waiting state");
        tun.Remove("generation");
        Check(!new TraySessionView("ARMING",true,tun,false).CanStop,"incomplete protected scope enabled Stop");
    }
    static void TrayStopSurvivesDispatch()
    {
        var source=TrayState("proxy","running",true);
        string old=(string)source["session"],live=new String('c',32),nativeArg=null;
        var clicked=new TraySessionView("IDLE",true,source,true);
        source["session"]=live;
        clicked.Stop(_=>{throw new Exception("old proxy click changed to protected Stop");},s=>nativeArg=s);
        Check(nativeArg==old&&nativeArg!=live,"proxy click was redirected to a later session");
        var machine=TrayState("tun","running",true);
        var target=new TraySessionView("ACTIVE",true,machine,false);
        string generation=(string)machine["generation"];
        machine["generation"]=live;
        bool rejected=false;
        try {
            target.Stop(scope=>{
                Check(scope.Generation==generation,"protected scope was replaced after capture");
                ProtectedStopTarget.RequireLive("ACTIVE",machine,scope);
            },_=>{throw new Exception("old TUN click was redirected to local Stop");});
        } catch(InvalidOperationException) { rejected=true; }
        Check(rejected,"old TUN scope was permitted to stop a new generation");
        rejected=false;
        try{
            target.Stop(scope=>ProtectedStopTarget.RequireLive("IDLE",source,scope),
                _=>{throw new Exception("old TUN click was redirected to local Stop after UAC");});
        } catch(InvalidOperationException) { rejected=true; }
        Check(rejected,"old TUN scope was permitted to stop a new local proxy");
    }
    static void WindowsExitedEvent()
    {
        string temp=Path.Combine(Path.GetTempPath(),"sgfg-guard-exit-test-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        string exitPath=Path.Combine(temp,"exit");
        var gate=new object();
        using(var called=new ManualResetEvent(false))
        using(var withdrawn=new ManualResetEvent(false))
        {
            try{
                var child=new Process{StartInfo=new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,
                    "--fixture \""+exitPath+"\""){UseShellExecute=false,CreateNoWindow=true}};
                using(child){
                    child.Exited+=delegate{
                        GuardPolicy.QueueBackendExit(gate,()=>true,()=>withdrawn.Set());
                        called.Set();
                    };
                    child.EnableRaisingEvents=true;
                    Check(child.Start(),"could not start harmless exit fixture");
                    lock(gate){
                        File.WriteAllText(exitPath,"exit");
                        Check(called.WaitOne(5000),"native .NET Process callback did not return while Guard gate was held");
                        // Actual Framework Process.Close includes StopWatchingForExit on
                        // the same monitor held while the event delegate is dispatched.
                        child.Close();
                        Check(!withdrawn.WaitOne(0),"withdraw ran before Guard released gate");
                    }
                    Check(withdrawn.WaitOne(4000),"native Process exit no longer notifies Guard");
                }
            }finally{Directory.Delete(temp,true);}
        }
    }
    static int Main(string[] args)
    {
        if(args.Length==2&&args[0]=="--fixture"){
            var watch=Stopwatch.StartNew();
            while(!File.Exists(args[1])&&watch.ElapsedMilliseconds<8000)Thread.Sleep(20);
            return 0;
        }
        switch(args[0]){
        case "parallel": ParallelExit();break;
        case "stale": StaleExit(true);StaleExit(false);break;
        case "committed": CommitState(true);break;
        case "not-committed": CommitState(false);break;
        case "scope": ProtectedScope();break;
        case "tray-health": TrayHealth();break;
        case "tray-click": TrayStopSurvivesDispatch();break;
        case "windows": WindowsExitedEvent();break;
        default:throw new ArgumentException("unknown case");
        }
        Console.WriteLine("PASS "+args[0]);
        return 0;
    }
}
