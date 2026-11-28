using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace KeyShotGuard
{
    internal sealed partial class GuardForm
    {
        const string AuthorUrl = "https://github.com/Scorpio-1111";
        const string ReleasesUrl = AuthorUrl + "/KeyShot-Network-Guard/releases/latest";
        const string ReleaseApi = "https://api.github.com/repos/Scorpio-1111/KeyShot-Network-Guard/releases/latest";
        static readonly Version CurrentVersion = Assembly.GetExecutingAssembly().GetName().Version;
        readonly Button showLog = new Button(), update = new Button(), about = new Button();
        readonly StringBuilder sessionLog = new StringBuilder();
        ActivityWindow logWindow;
        bool checkingUpdate;

        void Log(string message)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message + Environment.NewLine;
            sessionLog.Append(line);
            if (logWindow != null) logWindow.Append(line);
        }

        void OpenLog()
        {
            if (logWindow == null) {
                logWindow = new ActivityWindow(Icon,en,sessionLog.ToString());
                logWindow.FormClosed += delegate { logWindow = null; };
                logWindow.Show(this);
            } else {
                if (logWindow.WindowState == FormWindowState.Minimized) logWindow.WindowState = FormWindowState.Normal;
                logWindow.Activate();
            }
        }

        void OpenLink(string url)
        {
            try {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                Log(L("已请求浏览器打开 ","Requested browser navigation to ") + url);
            } catch (Exception ex) {
                Log(ex.Message);
                MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        internal static Version ParseTag(string tag)
        {
            if (tag == null) throw new FormatException();
            if (tag.StartsWith("v",StringComparison.OrdinalIgnoreCase)) tag = tag.Substring(1);
            Version version;
            if (!Version.TryParse(tag,out version)) throw new FormatException();
            return new Version(version.Major,version.Minor,Math.Max(version.Build,0),Math.Max(version.Revision,0));
        }

        static Version LatestRelease()
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var request = (HttpWebRequest)WebRequest.Create(ReleaseApi);
            request.UserAgent = "KeyShot-Network-Guard/" + CurrentVersion.ToString(3);
            request.Accept = "application/vnd.github+json";
            request.Timeout = request.ReadWriteTimeout = 10000;
            try {
                using (var response = request.GetResponse())
                using (var reader = new StreamReader(response.GetResponseStream(),Encoding.UTF8)) {
                    var data = new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(reader.ReadToEnd());
                    object tag;
                    return ParseTag(data != null && data.TryGetValue("tag_name",out tag) ? tag as string : null);
                }
            } catch (WebException ex) {
                using (var response = ex.Response as HttpWebResponse) {
                    if (response != null && response.StatusCode == HttpStatusCode.NotFound) return null;
                }
                throw;
            }
        }

        async Task CheckUpdates()
        {
            if (checkingUpdate) return;
            checkingUpdate = true;
            update.Enabled = false;
            update.Text = L("检查更新中…","Checking…");
            Log(L("正在查询 GitHub 正式版本。","Checking GitHub Releases."));
            string result;
            bool newer = false;
            try {
                var latest = await Task.Run((Func<Version>)LatestRelease);
                if (latest == null) result = L("GitHub 上尚无可访问的正式发布版本。","No public release is available on GitHub yet.");
                else if (latest > CurrentVersion) {
                    newer = true;
                    result = String.Format(L("发现新版本 {0}。当前版本为 {1}。","Version {0} is available. Installed version is {1}."),
                        latest.Revision == 0 ? latest.ToString(3) : latest.ToString(),CurrentVersion.ToString(3));
                } else result = L("当前版本已是最新。","Your version is up to date.");
            } catch (FormatException) { result = L("无法识别发布版本号。","The release tag is not a recognized version number."); }
            catch (Exception ex) { result = L("检查更新失败。","Update check failed.") + Environment.NewLine + ex.Message; }
            checkingUpdate = false;
            if (IsDisposed || Disposing) return;
            update.Enabled = true;
            update.Text = L("检查更新","Check for updates");
            Log(result);
            if (newer) {
                if (MessageBox.Show(this,result + Environment.NewLine + L("打开发布页面？","Open the release page?"),
                    update.Text,MessageBoxButtons.YesNo,MessageBoxIcon.Information) == DialogResult.Yes) OpenLink(ReleasesUrl);
            } else MessageBox.Show(this,result,update.Text,MessageBoxButtons.OK,MessageBoxIcon.Information);
        }
    }

    internal sealed class ActivityWindow : Form
    {
        readonly TextBox contents = new TextBox();
        readonly Button save = new Button();
        bool english;

        internal ActivityWindow(Icon icon,bool en,string history)
        {
            SuspendLayout();
            AutoScaleDimensions = new SizeF(96,96);
            AutoScaleMode = AutoScaleMode.Dpi;
            Icon = icon;
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Color.White;
            Font = new Font("Microsoft YaHei UI",10);
            ClientSize = new Size(700,410);
            MinimumSize = new Size(440,250);
            Padding = new Padding(16);
            contents.Multiline = true;
            contents.ReadOnly = true;
            contents.MaxLength = 0;
            contents.WordWrap = true;
            contents.ScrollBars = ScrollBars.Vertical;
            contents.Dock = DockStyle.Fill;
            contents.BackColor = Color.White;
            contents.Font = Font;
            contents.Text = history;
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.RightToLeft,
                Padding = new Padding(0,8,0,0) };
            save.FlatStyle = FlatStyle.Flat;
            save.BackColor = Color.FromArgb(32,32,32);
            save.ForeColor = Color.White;
            save.AutoSize = true;
            save.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            save.Padding = new Padding(10,4,10,4);
            save.Margin = Padding.Empty;
            bar.Controls.Add(save);
            Controls.Add(contents);
            Controls.Add(bar);
            SetLanguage(en);
            ResumeLayout(true);
            save.Click += delegate { SaveText(); };
            Shown += delegate { contents.Select(contents.TextLength,0); contents.ScrollToCaret(); };
        }

        internal void SetLanguage(bool en)
        {
            english = en;
            Text = en ? "Activity log" : "运行日志";
            save.Text = en ? "Save as TXT…" : "保存为 TXT…";
        }

        internal void Append(string line) { contents.AppendText(line); }

        void SaveText()
        {
            using (var dialog = new SaveFileDialog { Title = save.Text, DefaultExt = "txt",
                Filter = english ? "Text files (*.txt)|*.txt" : "文本文档 (*.txt)|*.txt",
                FileName = "KeyShot-Network-Guard-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".txt" }) {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                try { File.WriteAllText(dialog.FileName,contents.Text,new UTF8Encoding(true)); }
                catch (Exception ex) { MessageBox.Show(this,ex.Message,save.Text,MessageBoxButtons.OK,MessageBoxIcon.Error); }
            }
        }
    }
}
