using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("KeyShot Network Guard")]
[assembly: AssemblyDescription("Per-program Windows firewall controls for KeyShot Studio")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

namespace KeyShotGuard
{
    internal static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length == 0) { Application.Run(new GuardForm()); return 0; }
            if (args.Length != 4 || args[0] != "--apply" || (args[1] != "enable" && args[1] != "disable")) return 2;
            try {
                string path = Encoding.UTF8.GetString(Convert.FromBase64String(args[3]));
                using (var mutex = new Mutex(false, @"Global\KeyShotNetworkGuard-652380F8")) {
                    bool locked;
                    try { locked = mutex.WaitOne(TimeSpan.FromSeconds(45)); }
                    catch (AbandonedMutexException) { locked = true; }
                    if (!locked) throw new InvalidOperationException(args[2] == "en" ? "Another operation is in progress." : "另一个规则操作仍在进行。");
                    try {
                        bool enabled = args[1] == "enable";
                        string[] files = enabled ? SystemChecks.Targets(path) : new string[0];
                        using (var wfp = new Wfp(Wfp.GuardLayer)) wfp.Set(enabled,files);
                        if (!enabled) SystemChecks.Firewall("disable","");
                    }
                    finally { mutex.ReleaseMutex(); }
                }
                return 0;
            } catch (Exception ex) {
                MessageBox.Show(ex.Message, args[2] == "en" ? "Firewall operation failed" : "防火墙操作失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }
    }

    internal sealed partial class GuardForm : Form
    {
        readonly Label title = new Label(), state = new Label(), subtitle = new Label(), heading = new Label(), footer = new Label();
        readonly Button language = new Button(), browse = new Button(), refresh = new Button(), details = new Button(),
            enable = new Button(), disable = new Button();
        readonly Label[] keys = new Label[6], values = new Label[6];
        string main = "", error = "", hostError = "", targetError = "", proxy = "";
        string[] targets = new string[0];
        Rules rules;
        string[] hosts = new string[0];
        Wfp.Status ipStatus;
        string wfpError = "";
        bool busy, applying, scanned;
        bool en = String.Equals(Registry.GetValue(SystemChecks.Settings, "Language", "zh") as string, "en");
        DateTime checkedAt;
        readonly ToolTip tips = new ToolTip();
        string L(string zh, string english) { return en ? english : zh; }

        public GuardForm()
        {
            BuildLayout();
            showLog.Click += delegate { OpenLog(); };
            update.Click += async delegate { await CheckUpdates(); };
            about.Click += delegate { OpenLink(AuthorUrl); };
            language.Click += delegate { en = !en; Save("Language", en ? "en" : "zh"); Render(); };
            refresh.Click += async delegate { await Scan(); };
            browse.Click += async delegate {
                using (var dialog = new OpenFileDialog { Filter = "KeyShot Studio (keyshot.exe)|keyshot.exe", Title = L("选择 KeyShot 主程序","Select KeyShot executable") }) {
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    if (!SystemChecks.Valid(dialog.FileName)) { MessageBox.Show(this,L("请选择本机磁盘上的 keyshot.exe。","Select keyshot.exe on a local drive.")); return; }
                    main = dialog.FileName;
                    Save("Executable",main);
                    await Scan();
                }
            };
            details.Click += delegate {
                var lines = new[] {main, String.Join(Environment.NewLine, targets.Select(Path.GetFileName)),values[3].Text,
                    L("hosts 域名映射","Hosts mappings") + Environment.NewLine + (hosts.Length == 0 ? values[5].Text :
                    String.Join(Environment.NewLine,hosts)),targetError,hostError,error,wfpError}
                    .Where(t => !String.IsNullOrWhiteSpace(t));
                MessageBox.Show(this,String.Join(Environment.NewLine + Environment.NewLine,lines),details.Text);
            };
            enable.Click += async delegate { await Change(true); };
            disable.Click += async delegate { await Change(false); };
            Shown += async delegate {
                Log(L("本次会话开始","Session started") + " · " + CurrentVersion.ToString(3));
                await Scan();
            };
            FormClosing += delegate(object sender, FormClosingEventArgs e) { if (applying) e.Cancel = true; };
            Render();
        }

        static void Save(string key,string value)
        {
            try { Registry.SetValue(SystemChecks.Settings,key,value); }
            catch (UnauthorizedAccessException) { } catch (System.Security.SecurityException) { }
        }

        async Task Scan()
        {
            Log(L("开始检查本机环境。","Checking the local environment."));
            busy = true;
            Render();
            error = hostError = targetError = wfpError = "";
            rules = null;
            ipStatus = null;
            hosts = new string[0];
            await Task.Run(delegate {
                try {
                    if (!SystemChecks.Valid(main)) main = SystemChecks.Discover();
                    targets = SystemChecks.Targets(main);
                } catch (Exception ex) { targets = new string[0]; targetError = ex.Message; }
                try { hosts = SystemChecks.HostsMappings(File.ReadLines(Path.Combine(Environment.SystemDirectory,@"drivers\etc\hosts"))); }
                catch (Exception ex) { hostError = ex.Message; }
                try { rules = SystemChecks.Firewall("inspect",main); }
                catch (Exception ex) { error = ex.Message; }
                try { using (var wfp = new Wfp(Wfp.GuardLayer)) ipStatus = wfp.Inspect(targets); }
                catch (Exception ex) { wfpError = ex.Message; }
            });
            checkedAt = DateTime.Now;
            scanned = true;
            busy = false;
            Render();
            for (int i = 0; i < keys.Length; i++) {
                if (i == 5 && hosts.Length > 0) {
                    foreach (string mapping in hosts) Log(keys[i].Text + "  " + mapping);
                } else Log(keys[i].Text + "  " + values[i].Text);
            }
            foreach (string problem in new[] {targetError,hostError,error,wfpError})
                if (!String.IsNullOrEmpty(problem)) Log(problem);
        }

        async Task Change(bool turnOn)
        {
            if (busy || applying) return;
            applying = true;
            Render();
            string message = null;
            string action = turnOn ? L("开启网络屏蔽","Enable blocking") : L("关闭网络屏蔽","Disable blocking");
            Log(action + " · " + L("请求管理员权限","Requesting administrator access"));
            try {
                string path = Convert.ToBase64String(Encoding.UTF8.GetBytes(main ?? ""));
                var start = new ProcessStartInfo(Application.ExecutablePath) {
                    Verb = "runas", UseShellExecute = true, WorkingDirectory = Environment.SystemDirectory,
                    Arguments = "--apply " + (turnOn ? "enable" : "disable") + (en ? " en " : " zh ") + "\"" + path + "\""
                };
                using (var worker = Process.Start(start)) {
                    await Task.Run((Action)worker.WaitForExit);
                    Log(action + " · " + (worker.ExitCode == 0 ? L("规则操作成功","Rule operation succeeded") :
                        L("规则操作失败，退出码 ","Rule operation failed, exit code ") + worker.ExitCode));
                }
            } catch (Win32Exception ex) {
                message = ex.NativeErrorCode == 1223 ? L("已取消管理员授权。","Elevation was canceled.") : ex.Message;
            } catch (Exception ex) { message = ex.Message; }
            if (message != null) Log(action + " · " + message);
            try { await Scan(); }
            finally { applying = false; Render(); }
            if (message != null) MessageBox.Show(this,message,Text);
        }

        void Render()
        {
            bool wait = busy || applying || !scanned;
            bool complete = ipStatus != null && ipStatus.Expected > 0 && ipStatus.Verified == ipStatus.Expected;
            string unknown = L("无法读取 · 查看详情","Unavailable · see details");
            string waiting = L("正在检查…","Checking…");
            title.Text = "KeyShot Studio  /  Network Guard";
            language.Text = en ? "简体中文" : "English";
            state.Text = applying ? L("正在更新规则","Updating rules") : wait ? L("正在检查环境","Checking environment") :
                ipStatus == null ? L("IP 屏蔽状态未知","IP blocking status unknown") :
                complete ? L("IP 网络屏蔽已开启","IP blocking enabled") :
                ipStatus.HasLayer ? L("存在部分或其他安装的过滤器","Partial or other installation filters") :
                rules != null && rules.Managed > 0 ? L("仅有旧版防火墙规则","Legacy firewall rules only") :
                L("WFP 网络屏蔽已关闭","WFP network blocking off");
            subtitle.Text = L("按程序阻断 IPv4 / IPv6 连接，包括到本机代理的回环连接。","Block IPv4 and IPv6 connections, including loopback connections to local proxies.");
            heading.Text = L("环境检查","Environment");
            string[] labels = en ? new[] {"Application","Proxy settings","Firewall profiles","WFP filters","Firewall rules","Hosts file"} :
                new[] {"目标程序","代理设置","防火墙配置","IP 阻断（WFP）","防火墙规则","hosts 域名映射"};
            for (int i = 0; i < keys.Length; i++) keys[i].Text = labels[i];
            values[0].Text = targetError != "" ? unknown : main == "" ? (wait ? waiting : L("未找到，请选择 keyshot.exe","Select keyshot.exe to continue")) : main;
            try { proxy = SystemChecks.Proxy(en); } catch { proxy = unknown; }
            values[1].Text = proxy;
            values[2].Text = rules == null ? (wait ? waiting : unknown) : String.Join("   ",rules.Profiles.Select(p => {
                string name = en ? p.Name : p.Name == "Domain" ? "域" : p.Name == "Private" ? "专用" : "公用";
                return name + " " + (p.On ? L("开","on") : L("关","off")) + (p.Local ? "" : L("（禁用本地规则）"," (local rules disabled)"));
            }));
            values[3].Text = ipStatus == null ? (wait ? waiting : unknown) : String.Format(
                L("IPv4 / IPv6 入站与出站  {0}/{1}","IPv4 / IPv6 inbound and outbound  {0}/{1}"),ipStatus.Verified,ipStatus.Expected);
            values[4].Text = rules == null ? (wait ? waiting : unknown) : String.Format(
                L("旧版规则 {0} 条   ·   指定地址的出站规则 {1} 条","Legacy rules {0}   ·   Address-specific outbound blocks {1}"),rules.Managed,rules.Scoped);
            values[5].Text = hostError != "" ? unknown : !scanned ? waiting : hosts.Length == 0 ?
                L("未发现 KeyShot / Luxion 域名映射","No KeyShot / Luxion host mappings") : String.Join(Environment.NewLine,hosts);
            foreach (var value in values) tips.SetToolTip(value,value.Text);
            enable.Text = L("开启网络屏蔽","Enable blocking");
            disable.Text = L("关闭网络屏蔽","Disable blocking");
            browse.Text = L("选择程序…","Choose app…");
            details.Text = L("检查详情","Check details");
            refresh.Text = L("重新检查","Refresh");
            showLog.Text = L("日志","Log");
            about.Text = L("关于","About");
            tips.SetToolTip(about, AuthorUrl);
            update.Text = checkingUpdate ? L("检查更新中…","Checking…") : L("检查更新","Check for updates");
            update.Enabled = !checkingUpdate;
            if (logWindow != null) logWindow.SetLanguage(en);
            enable.Enabled = !wait && targets.Length > 0 && !complete;
            disable.Enabled = !wait && (ipStatus == null || ipStatus.HasLayer || rules == null || rules.Managed > 0);
            browse.Enabled = details.Enabled = refresh.Enabled = !wait;
            language.Enabled = !wait;
            footer.Text = wait ? L("请稍候…","Please wait…") : String.Format(
                L("{0:HH:mm:ss} 已检查   ·   {1} 个目标程序   ·   切换规则需要管理员权限",
                  "Checked at {0:HH:mm:ss}   ·   {1} executables   ·   Changes require administrator access"),checkedAt,targets.Length);
            ArrangeHeading();
        }
    }
}
