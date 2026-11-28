using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace KeyShotGuard
{
    public sealed class Profile
    {
        public string Name { get; set; }
        public bool On { get; set; }
        public bool Local { get; set; }
    }

    public sealed class Rules
    {
        public int Verified { get; set; }
        public int Expected { get; set; }
        public int Managed { get; set; }
        public int Scoped { get; set; }
        public Profile[] Profiles { get; set; }
    }

    internal static class SystemChecks
    {
        internal const string Settings = @"HKEY_CURRENT_USER\Software\KeyShotNetworkGuard";
        internal static bool Valid(string path)
        {
            return !String.IsNullOrEmpty(path) && Regex.IsMatch(path, @"^[a-zA-Z]:\\") &&
                String.Equals(Path.GetFileName(path), "keyshot.exe", StringComparison.OrdinalIgnoreCase) && File.Exists(path);
        }

        internal static string Discover()
        {
            string saved = Registry.GetValue(Settings, "Executable", "") as string;
            if (Valid(saved)) return saved;
            foreach (var proc in Process.GetProcessesByName("keyshot"))
            {
                using (proc) try { if (Valid(proc.MainModule.FileName)) return proc.MainModule.FileName; }
                catch (System.ComponentModel.Win32Exception) { } catch (InvalidOperationException) { }
            }
            var roots = new List<string> { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs") };
            roots.AddRange(DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed).Select(d => d.Name));
            foreach (string root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try {
                    if (!Directory.Exists(root)) continue;
                    foreach (string dir in Directory.GetDirectories(root, "*KeyShot*").OrderByDescending(s => s))
                        foreach (string sub in new [] { "bin", "" }) {
                            string file = Path.Combine(dir, sub, "keyshot.exe");
                            if (Valid(file)) return file;
                        }
                } catch (UnauthorizedAccessException) { } catch (IOException) { }
            }
            return "";
        }

        internal static string[] Targets(string path)
        {
            if (!Valid(path)) return new string[0];
            return Directory.GetFiles(Path.GetDirectoryName(path), "keyshot*.exe")
                .Where(f => Regex.IsMatch(Path.GetFileName(f), @"^keyshot(?:_[\w-]+)?\.exe$", RegexOptions.IgnoreCase))
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToArray();
        }

        internal static string[] HostsMappings(IEnumerable<string> lines)
        {
            var mappings = new List<string>();
            foreach (string line in lines) {
                var fields = Regex.Split(line.Split('#')[0].Trim(), @"\s+");
                IPAddress address;
                if (fields.Length < 2 || !IPAddress.TryParse(fields[0], out address)) continue;
                foreach (string name in fields.Skip(1))
                    if (Regex.IsMatch(name.TrimEnd('.'),@"(^|\.)(keyshot|luxion)\.(com|net)$",RegexOptions.IgnoreCase))
                        mappings.Add(name + " → " + fields[0]);
            }
            return mappings.ToArray();
        }

        [StructLayout(LayoutKind.Sequential)]
        struct UserProxy { public int Auto; public IntPtr Pac, Server, Bypass; }
        [StructLayout(LayoutKind.Sequential)]
        struct HttpProxy { public int Access; public IntPtr Server, Bypass; }
        [DllImport("winhttp.dll", SetLastError = true)]
        static extern bool WinHttpGetIEProxyConfigForCurrentUser(out UserProxy proxy);
        [DllImport("winhttp.dll", SetLastError = true)]
        static extern bool WinHttpGetDefaultProxyConfiguration(out HttpProxy proxy);
        [DllImport("kernel32.dll")]
        static extern IntPtr GlobalFree(IntPtr ptr);

        internal static string Proxy(bool en)
        {
            var parts = new List<string>();
            UserProxy user;
            if (WinHttpGetIEProxyConfigForCurrentUser(out user)) {
                try {
                    if (user.Auto != 0) parts.Add(en ? "Auto-detect" : "自动检测");
                    if (user.Pac != IntPtr.Zero) parts.Add("PAC");
                    if (user.Server != IntPtr.Zero) parts.Add(en ? "Manual" : "手动代理");
                } finally { GlobalFree(user.Pac); GlobalFree(user.Server); GlobalFree(user.Bypass); }
            } else parts.Add(en ? "User settings unavailable" : "用户配置不可读");
            HttpProxy http;
            if (WinHttpGetDefaultProxyConfiguration(out http)) {
                try { if (http.Access == 3) parts.Add("WinHTTP"); }
                finally { GlobalFree(http.Server); GlobalFree(http.Bypass); }
            } else parts.Add(en ? "WinHTTP unavailable" : "WinHTTP 不可读");
            if (new[] {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}.Any(k => !String.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(k))))
                parts.Add(en ? "Environment" : "环境变量");
            return parts.Count == 0 ? (en ? "Direct" : "直连") : String.Join(" · ", parts);
        }

        internal static Rules Firewall(string action, string target)
        {
            var start = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments = "-NoLogo -NoProfile -NonInteractive -Command \"[Console]::InputEncoding = [Text.UTF8Encoding]::new($false); [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); & ([ScriptBlock]::Create([Console]::In.ReadToEnd()))\"",
                WorkingDirectory = Environment.SystemDirectory, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            };
            start.EnvironmentVariables["KNG_ACTION"] = action;
            start.EnvironmentVariables["KNG_MAIN"] = target ?? "";
            start.EnvironmentVariables["PSModulePath"] = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules");
            using (var proc = Process.Start(start))
            using (var script = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("Firewall.ps1"), Encoding.UTF8)) {
                Task<string> output = proc.StandardOutput.ReadToEndAsync();
                Task<string> error = proc.StandardError.ReadToEndAsync();
                byte[] data = Encoding.UTF8.GetBytes(script.ReadToEnd());
                proc.StandardInput.BaseStream.Write(data, 0, data.Length);
                proc.StandardInput.Close();
                proc.WaitForExit();
                if (proc.ExitCode != 0) throw new InvalidOperationException(error.Result.Trim());
                return new JavaScriptSerializer().Deserialize<Rules>(output.Result);
            }
        }
    }
}
