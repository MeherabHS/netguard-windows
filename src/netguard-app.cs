// NetGuard tray app: status, notifications for newly blocked programs, and a small window to
// allow / revoke programs. Runs as the normal user; every change goes through netguard.ps1
// elevated (UAC), exactly like the command line. Build: scripts\build.ps1
using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

static class App
{
    const string Dir = @"C:\ProgramData\NetGuard";
    static readonly string SeenPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"NetGuard\seen.txt");

    static NotifyIcon tray;
    static MainForm form;
    static HashSet<string> seen;
    static DateTime blockedStamp;

    [STAThread]
    static void Main(string[] args)
    {
        bool fresh;
        using (var mutex = new Mutex(true, @"Local\NetGuardApp", out fresh))
        using (var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\NetGuardApp.Show"))
        {
            if (!fresh) { showEvent.Set(); return; }   // already running: bring its window up
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            invoker = new Control(); invoker.CreateControl();

            tray = new NotifyIcon { Icon = LoadIcon(), Visible = true, Text = "NetGuard" };
            var menu = new ContextMenuStrip();
            menu.Items.Add("Open NetGuard", null, (s, e) => ShowForm());
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Pause / resume protection", null, (s, e) => Cli(IsOn() ? "off" : "on", ""));
            menu.Items.Add("Launch checks on / off", null, (s, e) => Cli("gate", GateOn() ? "off" : "on"));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, (s, e) => { tray.Visible = false; Application.Exit(); });
            tray.ContextMenuStrip = menu;
            tray.DoubleClick += (s, e) => ShowForm();
            tray.BalloonTipClicked += (s, e) => ShowForm();

            // First run: everything already in blocked.json counts as seen (no flood of notifications).
            seen = LoadSeen();
            if (seen == null) { seen = new HashSet<string>(Blocked().Select(b => b.Path), StringComparer.OrdinalIgnoreCase); SaveSeen(); }

            // The watcher rewrites blocked.json every 2 minutes; checking its timestamp is cheap.
            var timer = new System.Windows.Forms.Timer { Interval = 10000 };
            timer.Tick += (s, e) => Poll();
            timer.Start();
            Poll();

            // Second launch -> show the window.
            ThreadPool.RegisterWaitForSingleObject(showEvent, (s, t) => Ui(ShowForm), null, -1, false);
            if (args.Contains("--show")) ShowForm();
            Application.Run();
            tray.Dispose();
        }
    }

    // Hidden control created on the UI thread, used to run code there from background threads.
    static Control invoker;
    static void Ui(Action a) { invoker.BeginInvoke(a); }

    static void ShowForm()
    {
        if (form == null || form.IsDisposed) form = new MainForm();
        form.RefreshAll();
        form.Show();
        if (form.WindowState == FormWindowState.Minimized) form.WindowState = FormWindowState.Normal;
        form.Activate();
    }

    static void Poll()
    {
        bool on = IsOn(), gate = GateOn();
        tray.Text = !on ? "NetGuard: protection PAUSED" : gate ? "NetGuard: protected" : "NetGuard: on (launch checks off)";

        DateTime stamp;
        try { stamp = File.GetLastWriteTimeUtc(Path.Combine(Dir, "blocked.json")); } catch { return; }
        if (stamp == blockedStamp) return;
        blockedStamp = stamp;

        var fresh = Blocked().Where(b => !seen.Contains(b.Path)).ToList();
        if (fresh.Count == 0) return;
        foreach (var b in fresh) seen.Add(b.Path);
        SaveSeen();
        if (fresh.Count == 1)
            tray.ShowBalloonTip(8000, "NetGuard blocked " + fresh[0].Name,
                (fresh[0].Signer.Length > 0 ? "Signed by " + fresh[0].Signer : "Not signed") + " - tried to reach " + fresh[0].LastDest + "\nClick to review.", ToolTipIcon.Warning);
        else
            tray.ShowBalloonTip(8000, "NetGuard blocked " + fresh.Count + " programs",
                string.Join(", ", fresh.Take(4).Select(b => b.Name)) + (fresh.Count > 4 ? ", ..." : "") + "\nClick to review.", ToolTipIcon.Warning);
        if (form != null && form.Visible) form.RefreshAll();
    }

    // ---------------- state ----------------
    internal static bool IsOn()
    {
        if (File.Exists(Path.Combine(Dir, "disabled.flag"))) return false;
        foreach (var p in new[] { "DomainProfile", "StandardProfile", "PublicProfile" })
        {
            var v = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + p, "DefaultOutboundAction", 0);
            if (!(v is int) || (int)v != 1) return false;
        }
        return true;
    }

    // `netguard gate on` adds the "NetGuard-Block: BITS transfers" rule; `gate off` removes it.
    internal static bool GateOn()
    {
        try
        {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"))
                return k != null && k.GetValueNames().Any(n => { var s = k.GetValue(n) as string; return s != null && s.Contains("|Name=NetGuard-Block: BITS transfers|"); });
        }
        catch { return false; }
    }

    internal static bool GatekeeperRunning() { return Process.GetProcessesByName("gatekeeper").Length > 0; }

    internal class Entry { public string Path = "", Name = "", Signer = "", Count = "", Last = "", LastDest = "", When = "", How = ""; }

    static ArrayList ReadJson(string file)
    {
        for (int i = 0; i < 3; i++)
        {
            try
            {
                string text;
                using (var fs = new FileStream(Path.Combine(Dir, file), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var r = new StreamReader(fs)) text = r.ReadToEnd().Trim();   // StreamReader drops the UTF-8 BOM
                if (text.Length == 0) return new ArrayList();
                var o = new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.DeserializeObject(text);
                var list = o as object[];
                return list != null ? new ArrayList(list) : new ArrayList { o };   // PS 5.1 writes one item as an object
            }
            catch (FileNotFoundException) { return new ArrayList(); }
            catch (IOException) { Thread.Sleep(200); }
            catch { return new ArrayList(); }
        }
        return new ArrayList();
    }

    static string S(object o, string key) { var d = o as Dictionary<string, object>; object v; return d != null && d.TryGetValue(key, out v) && v != null ? v.ToString() : ""; }

    internal static List<Entry> Blocked()
    {
        return ReadJson("blocked.json").Cast<object>().Select(o => new Entry { Path = S(o, "path"), Name = S(o, "name"), Signer = S(o, "signer"), Count = S(o, "count"), Last = S(o, "last"), LastDest = S(o, "lastDest") })
            .Where(e => e.Path.Length > 0).OrderByDescending(e => e.Last).ToList();
    }

    internal static List<Entry> Approved()
    {
        return ReadJson("approved.json").Cast<object>().Select(o => new Entry { Path = S(o, "path"), Name = S(o, "name"), Signer = S(o, "signer"), When = S(o, "approvedAt"), How = S(o, "how") })
            .Where(e => e.Path.Length > 0).OrderBy(e => e.Name).ToList();
    }

    // ---------------- actions ----------------
    // Runs `netguard.ps1 <command> <target>` elevated; the UAC prompt is the confirmation step.
    internal static void Cli(string command, string target)
    {
        try
        {
            var psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + Path.Combine(Dir, "netguard.ps1") + "\" " + command + (target.Length > 0 ? " \"" + target + "\"" : ""))
                { Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden };
            var p = Process.Start(psi);
            ThreadPool.QueueUserWorkItem(_ => { p.WaitForExit(); Ui(() => { Poll(); if (form != null && form.Visible) form.RefreshAll(); }); });
        }
        catch (Win32Exception) { }   // UAC cancelled
    }

    // ---------------- seen list / icon ----------------
    static HashSet<string> LoadSeen()
    {
        try { return new HashSet<string>(File.ReadAllLines(SeenPath).Where(l => l.Length > 0), StringComparer.OrdinalIgnoreCase); }
        catch { return null; }
    }

    static void SaveSeen()
    {
        try { Directory.CreateDirectory(Path.GetDirectoryName(SeenPath)); File.WriteAllLines(SeenPath, seen); } catch { }
    }

    internal static Icon LoadIcon()
    {
        try
        {
            using (var s = typeof(App).Assembly.GetManifestResourceStream("netguard-icon.png"))
            using (var src = new Bitmap(s))
            using (var bmp = new Bitmap(32, 32))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                    float scale = Math.Min(32f / src.Width, 32f / src.Height);
                    float w = src.Width * scale, h = src.Height * scale;
                    g.DrawImage(src, (32 - w) / 2, (32 - h) / 2, w, h);
                }
                return Icon.FromHandle(bmp.GetHicon());
            }
        }
        catch { return SystemIcons.Shield; }
    }
}

class MainForm : Form
{
    readonly Label status = new Label { AutoSize = false, Dock = DockStyle.Top, Height = 64, Padding = new Padding(12, 10, 12, 0), Font = new Font("Segoe UI", 11f) };
    readonly Button protect = new Button { AutoSize = true, Padding = new Padding(6, 2, 6, 2) };
    readonly Button gate = new Button { AutoSize = true, Padding = new Padding(6, 2, 6, 2) };
    readonly ListView blocked = NewList("Program", "Signed by", "Times", "Last blocked", "Tried to reach", "Path");
    readonly ListView allowed = NewList("Program", "Signed by", "Allowed on", "How", "Path");
    readonly Button allow = new Button { Text = "Allow selected...", AutoSize = true, Enabled = false };
    readonly Button revoke = new Button { Text = "Revoke selected...", AutoSize = true, Enabled = false };

    public MainForm()
    {
        Text = "NetGuard";
        Icon = App.LoadIcon();
        Size = new Size(900, 560);
        MinimumSize = new Size(640, 400);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9f);
        AutoScaleMode = AutoScaleMode.Dpi;

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 42, Padding = new Padding(8, 4, 8, 4) };
        var refresh = new Button { Text = "Refresh", AutoSize = true };
        refresh.Click += (s, e) => RefreshAll();
        protect.Click += (s, e) => App.Cli(App.IsOn() ? "off" : "on", "");
        gate.Click += (s, e) => App.Cli("gate", App.GateOn() ? "off" : "on");
        buttons.Controls.AddRange(new Control[] { protect, gate, refresh });

        var tabs = new TabControl { Dock = DockStyle.Fill };
        tabs.TabPages.Add(Page("Blocked", blocked, allow, "Programs that tried to connect to the internet and were stopped. Allowing one lets that exact file connect."));
        tabs.TabPages.Add(Page("Allowed", allowed, revoke, "Programs you (or the installer) allowed. Revoking blocks them again."));

        blocked.SelectedIndexChanged += (s, e) => allow.Enabled = blocked.SelectedItems.Count == 1;
        allowed.SelectedIndexChanged += (s, e) => revoke.Enabled = allowed.SelectedItems.Count == 1;
        allow.Click += (s, e) => Confirm(blocked, "Allow", "approve", "will be allowed to connect to the internet.");
        revoke.Click += (s, e) => Confirm(allowed, "Revoke", "revoke", "will be blocked from the internet again.");

        Controls.Add(tabs);
        Controls.Add(buttons);
        Controls.Add(status);

        // Closing the window keeps NetGuard in the tray.
        FormClosing += (s, e) => { if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); } };
    }

    static ListView NewList(params string[] cols)
    {
        var lv = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false };
        foreach (var c in cols) lv.Columns.Add(c, c == "Path" ? 360 : c == "Program" ? 160 : 110);
        return lv;
    }

    static TabPage Page(string title, ListView list, Button action, string help)
    {
        var page = new TabPage(title) { Padding = new Padding(6) };
        var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 38, Padding = new Padding(0, 4, 0, 0) };
        bottom.Controls.Add(action);
        bottom.Controls.Add(new Label { Text = help, AutoSize = true, ForeColor = SystemColors.GrayText, Padding = new Padding(6, 7, 0, 0) });
        page.Controls.Add(list);
        page.Controls.Add(bottom);
        return page;
    }

    void Confirm(ListView list, string verb, string command, string effect)
    {
        if (list.SelectedItems.Count != 1) return;
        var e = (App.Entry)list.SelectedItems[0].Tag;
        string msg = e.Name + "\n" + e.Path + "\n\nSigned by: " + (e.Signer.Length > 0 ? e.Signer : "NOT signed - only allow it if you trust where it came from") +
            "\n\nThis program " + effect + "\nWindows will ask for administrator approval next.";
        if (MessageBox.Show(this, msg, verb + " " + e.Name + "?", MessageBoxButtons.OKCancel, e.Signer.Length > 0 ? MessageBoxIcon.Question : MessageBoxIcon.Warning) == DialogResult.OK)
            App.Cli(command, e.Path);
    }

    public void RefreshAll()
    {
        bool on = App.IsOn(), gateOn = App.GateOn(), keeper = App.GatekeeperRunning();
        status.Text = !on ? "Protection is PAUSED - every program can reach the internet."
            : "Protected - programs you haven't allowed can't reach the internet." +
              (gateOn ? (keeper ? "\nLaunch checks are on: risky uses of curl, node, python, ssh and git are stopped first." : "\nLaunch checks are on, but the Gatekeeper isn't running (it restarts within a minute).")
                      : "\nLaunch checks are off: allowed tools like curl and node start without being checked.");
        status.ForeColor = !on ? Color.Firebrick : gateOn ? Color.DarkGreen : Color.DarkGoldenrod;
        protect.Text = on ? "Pause protection" : "Resume protection";
        gate.Text = gateOn ? "Turn launch checks off" : "Turn launch checks on";

        Fill(blocked, App.Blocked(), e => new[] { e.Name, e.Signer.Length > 0 ? e.Signer : "NOT signed", e.Count, e.Last, e.LastDest, e.Path });
        Fill(allowed, App.Approved(), e => new[] { e.Name, e.Signer.Length > 0 ? e.Signer : "NOT signed", e.When, e.How, e.Path });
        allow.Enabled = blocked.SelectedItems.Count == 1;
        revoke.Enabled = allowed.SelectedItems.Count == 1;
    }

    static void Fill(ListView lv, List<App.Entry> items, Func<App.Entry, string[]> cells)
    {
        string keep = lv.SelectedItems.Count == 1 ? ((App.Entry)lv.SelectedItems[0].Tag).Path : null;
        lv.BeginUpdate();
        lv.Items.Clear();
        foreach (var e in items)
        {
            var it = new ListViewItem(cells(e)) { Tag = e };
            if (e.Signer.Length == 0) it.ForeColor = Color.DarkGoldenrod;
            lv.Items.Add(it);
            if (e.Path == keep) it.Selected = true;
        }
        lv.EndUpdate();
    }
}
