using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Web.Script.Serialization;
using Microsoft.Win32;

[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]
[assembly: AssemblyInformationalVersion("1.2.0")]

namespace MihomoKillSwitchSetup
{
    internal static class NativeDwm
    {
        [DllImport("dwmapi.dll")]
        internal static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
    }

    internal static class L10n
    {
        internal static readonly bool IsZh = CultureInfo.CurrentUICulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase);

        internal static string AppTitle { get { return IsZh ? "Mihomo 断线保护" : "Mihomo Kill Switch"; } }
        internal static string SetupTitle { get { return IsZh ? "Mihomo 断线保护 安装向导" : "Mihomo Kill Switch Setup"; } }
        internal static string Subtitle { get { return IsZh ? "Windows WFP 内核级防直连保护 · v1.2.0" : "Windows WFP Kernel-Level Leak Protection · v1.2.0"; } }
        internal static string Desc { get { return IsZh ? "为 Clash Verge Rev / Mihomo Party / FlClash / Nyanpasu 提供断网不直连、策略组防回落及开机自启托盘。" : "Prevents direct traffic leaks on TUN drop or node fallback for Clash Verge Rev, Mihomo Party, FlClash, and Nyanpasu."; } }
        internal static string PathLabel { get { return IsZh ? "安装位置（受保护目录）" : "Install Location (Protected Directory)"; } }
        internal static string Browse { get { return IsZh ? "浏览..." : "Browse..."; } }
        internal static string OptionsLabel { get { return IsZh ? "安装选项" : "Options"; } }
        internal static string ChkDesktop { get { return IsZh ? "创建桌面快捷方式（管理员启动）" : "Create Desktop shortcut (runs as Admin)"; } }
        internal static string ChkStartMenu { get { return IsZh ? "创建开始菜单快捷方式" : "Create Start Menu shortcut"; } }
        internal static string ChkLaunch { get { return IsZh ? "安装完成后立即启动托盘" : "Launch tray after setup"; } }
        internal static string BtnInstall { get { return IsZh ? "立即安装" : "Install"; } }
        internal static string BtnCancel { get { return IsZh ? "取消" : "Cancel"; } }
        internal static string BtnClose { get { return IsZh ? "完成" : "Finish"; } }
        internal static string Installing { get { return IsZh ? "正在校验目录并安全部署文件..." : "Validating directory and staging files..."; } }
        internal static string InstallOk { get { return IsZh ? "安装已完成！" : "Installation complete!"; } }
        internal static string InstallSubOk { get { return IsZh ? "已登记到 Windows「已安装的应用」。如需保护，请打开托盘手动开启并确认状态。" : "Registered in Windows Installed Apps. If needed, open the tray, turn on protection and verify the status."; } }
        internal static string ErrTitle { get { return IsZh ? "安装出错" : "Setup Error"; } }
        internal static string UninstallTitle { get { return IsZh ? "卸载 Mihomo 断线保护" : "Uninstall Mihomo Kill Switch"; } }
        internal static string UninstallAsk { get { return IsZh ? "确定要卸载 Mihomo 断线保护吗？\n仅清理本安装归属的文件、快捷方式和计划任务，保留第三方文件。" : "Uninstall Mihomo Kill Switch?\nOnly files, shortcuts, and tasks owned by this install will be removed."; } }
        internal static string UninstallNoReceipt { get { return IsZh ? "未找到有效的安装登记收据（HKLM 卸载项或 install-manifest.txt），已拒绝卸载以防止误删文件。" : "No valid installation receipt (HKLM entry or install-manifest.txt) found. Uninstall aborted safely."; } }
        internal static string UninstallDone { get { return IsZh ? "Mihomo 断线保护已卸载完成。" : "Mihomo Kill Switch has been uninstalled."; } }
    }

    internal sealed class ProgressRing : Control
    {
        private float angle = 0f;
        public ProgressRing()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
        }
        public void Step(float delta) { angle = (angle + delta) % 360f; Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            RectangleF r = new RectangleF(2f, 2f, Width - 4f, Height - 4f);
            using (Pen track = new Pen(Color.FromArgb(226, 226, 226), 2.2f)) e.Graphics.DrawEllipse(track, r);
            using (Pen arc = new Pen(Color.FromArgb(0, 103, 192), 2.2f))
            {
                arc.StartCap = LineCap.Round;
                arc.EndCap = LineCap.Round;
                e.Graphics.DrawArc(arc, r, angle, 110f);
            }
        }
    }

    internal sealed class SetupForm : Form
    {
        private static readonly Color WinBg = Color.FromArgb(243, 243, 243);
        private static readonly Color CardBg = Color.White;
        private static readonly Color BorderCol = Color.FromArgb(226, 226, 226);
        private static readonly Color AccentBlue = Color.FromArgb(0, 103, 192);
        private static readonly Color AccentHover = Color.FromArgb(0, 90, 168);
        private static readonly Color TextPrimary = Color.FromArgb(26, 26, 26);
        private static readonly Color TextMuted = Color.FromArgb(95, 95, 95);
        private static readonly Color OkGreen = Color.FromArgb(15, 123, 15);

        private TextBox pathBox;
        private Button browseBtn;
        private CheckBox chkDesktop;
        private CheckBox chkStartMenu;
        private CheckBox chkLaunch;
        private CheckBox chkClaudeFirefox;
        private Button installBtn;
        private Button cancelBtn;
        private ProgressRing ring;
        private Label statusLbl;
        private SizeF displayScale;
        private bool finished = false;
        private string installedDir = "";

        public SetupForm()
        {
            SuspendLayout();
            AutoScaleMode = AutoScaleMode.None;
            Text = L10n.SetupTitle;
            ClientSize = new Size(540, 438);
            BackColor = WinBg;
            ForeColor = TextPrimary;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            Font = new Font(L10n.IsZh ? "Microsoft YaHei UI" : "Segoe UI", 10f);
            Icon = LoadEmbeddedIcon() ?? SystemIcons.Shield;

            HandleCreated += (s, e) =>
            {
                try { int pref = 2; NativeDwm.DwmSetWindowAttribute(Handle, 33, ref pref, 4); } catch { }
            };

            BuildUi();
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero))
                displayScale = new SizeF(g.DpiX / 96f, g.DpiY / 96f);
            Scale(displayScale);
            ResumeLayout(true);
        }

        private void SetScaledBounds(Control control, int x, int y, int width, int height)
        {
            control.Bounds = Rectangle.Round(new RectangleF(
                x * displayScale.Width, y * displayScale.Height,
                width * displayScale.Width, height * displayScale.Height));
        }

        private static Icon LoadEmbeddedIcon()
        {
            try
            {
                using (Stream st = Assembly.GetExecutingAssembly().GetManifestResourceStream("MihomoGuard.ico"))
                {
                    if (st != null) return new Icon(st);
                }
            }
            catch { }
            return null;
        }

        private static Bitmap CreateShieldBitmap()
        {
            Bitmap bmp = new Bitmap(72, 72);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                PointF[] pts = new PointF[]
                {
                    new PointF(36, 6), new PointF(62, 16), new PointF(60, 38),
                    new PointF(36, 65), new PointF(12, 38), new PointF(10, 16)
                };
                using (GraphicsPath gp = new GraphicsPath())
                using (SolidBrush br = new SolidBrush(AccentBlue))
                using (Pen pen = new Pen(Color.White, 5.5f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                {
                    gp.AddPolygon(pts);
                    g.FillPath(br, gp);
                    g.DrawLines(pen, new PointF[] { new PointF(24, 36), new PointF(33, 45), new PointF(49, 27) });
                }
            }
            return bmp;
        }

        private static void PaintCardBorder(object s, PaintEventArgs e)
        {
            Panel p = (Panel)s;
            using (Pen pen = new Pen(BorderCol, 1f)) e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
        }

        private void BuildUi()
        {
            Panel header = new Panel { BackColor = CardBg };
            header.SetBounds(0, 0, 540, 74);
            header.Paint += (s, e) => { using (Pen p = new Pen(BorderCol, 1f)) e.Graphics.DrawLine(p, 0, header.Height - 1, header.Width, header.Height - 1); };
            Controls.Add(header);

            PictureBox pic = new PictureBox { SizeMode = PictureBoxSizeMode.Zoom, Image = CreateShieldBitmap() };
            pic.SetBounds(20, 19, 36, 36);
            header.Controls.Add(pic);

            Label title = new Label { Text = L10n.AppTitle, Font = new Font(Font.FontFamily, 14f, FontStyle.Bold), ForeColor = TextPrimary };
            title.SetBounds(66, 14, 450, 26);
            header.Controls.Add(title);

            Label sub = new Label { Text = L10n.Subtitle, Font = new Font(Font.FontFamily, 10f), ForeColor = TextMuted };
            sub.SetBounds(67, 42, 450, 20);
            header.Controls.Add(sub);

            Label desc = new Label { Text = L10n.Desc, ForeColor = TextMuted };
            desc.SetBounds(22, 84, 496, 42);
            Controls.Add(desc);

            Panel pathCard = new Panel { BackColor = CardBg };
            pathCard.SetBounds(20, 126, 500, 76);
            pathCard.Paint += PaintCardBorder;
            Controls.Add(pathCard);

            Label pathTitle = new Label { Text = L10n.PathLabel, Font = new Font(Font.FontFamily, 9f, FontStyle.Bold) };
            pathTitle.SetBounds(14, 10, 320, 20);
            pathCard.Controls.Add(pathTitle);

            pathBox = new TextBox
            {
                Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Mihomo-Kill-Switch"),
                BorderStyle = BorderStyle.FixedSingle
            };
            pathBox.SetBounds(14, 36, 378, 24);
            pathCard.Controls.Add(pathBox);

            browseBtn = new Button { Text = L10n.Browse, FlatStyle = FlatStyle.Flat, BackColor = CardBg, Cursor = Cursors.Hand };
            browseBtn.FlatAppearance.BorderSize = 1;
            browseBtn.FlatAppearance.BorderColor = Color.FromArgb(209, 209, 209);
            browseBtn.SetBounds(400, 35, 86, 26);
            browseBtn.Click += (s, e) =>
            {
                using (FolderBrowserDialog fbd = new FolderBrowserDialog { SelectedPath = pathBox.Text })
                {
                    if (fbd.ShowDialog(this) == DialogResult.OK)
                    {
                        string sel = fbd.SelectedPath;
                        if (!sel.EndsWith("Mihomo-Kill-Switch", StringComparison.OrdinalIgnoreCase))
                            sel = Path.Combine(sel, "Mihomo-Kill-Switch");
                        pathBox.Text = sel;
                    }
                }
            };
            pathCard.Controls.Add(browseBtn);

            Panel optsCard = new Panel { BackColor = CardBg };
            optsCard.SetBounds(20, 212, 500, 140);
            optsCard.Paint += PaintCardBorder;
            Controls.Add(optsCard);

            Label optsTitle = new Label { Text = L10n.OptionsLabel, Font = new Font(Font.FontFamily, 9f, FontStyle.Bold) };
            optsTitle.SetBounds(14, 10, 200, 20);
            optsCard.Controls.Add(optsTitle);

            chkDesktop = new CheckBox { Text = L10n.ChkDesktop, Checked = true };
            chkDesktop.SetBounds(14, 34, 470, 22);
            optsCard.Controls.Add(chkDesktop);

            chkStartMenu = new CheckBox { Text = L10n.ChkStartMenu, Checked = true };
            chkStartMenu.SetBounds(14, 58, 470, 22);
            optsCard.Controls.Add(chkStartMenu);

            chkLaunch = new CheckBox { Text = L10n.ChkLaunch, Checked = true };
            chkLaunch.SetBounds(14, 82, 470, 22);
            optsCard.Controls.Add(chkLaunch);

            bool offlineFirefox = Program.HasFirefoxSetupMedia();
            chkClaudeFirefox = new CheckBox {
                Checked = offlineFirefox,
                Text = L10n.IsZh
                    ? (offlineFirefox ? "安装 Claude 专用 Firefox ESR" : "从 Mozilla 下载并安装 Claude 专用 Firefox ESR")
                    : (offlineFirefox ? "Install dedicated Firefox ESR for Claude" : "Download Firefox ESR from Mozilla for Claude")
            };
            chkClaudeFirefox.SetBounds(14, 106, 470, 22);
            optsCard.Controls.Add(chkClaudeFirefox);

            Panel footerDiv = new Panel { BackColor = BorderCol };
            footerDiv.SetBounds(0, 368, 540, 1);
            Controls.Add(footerDiv);

            ring = new ProgressRing { Visible = false };
            ring.SetBounds(20, 392, 16, 16);
            Controls.Add(ring);

            statusLbl = new Label { Text = "", ForeColor = TextMuted, AutoEllipsis = true };
            statusLbl.SetBounds(20, 391, 290, 20);
            Controls.Add(statusLbl);

            installBtn = new Button
            {
                Text = L10n.BtnInstall,
                FlatStyle = FlatStyle.Flat,
                BackColor = AccentBlue,
                ForeColor = Color.White,
                Font = new Font(Font.FontFamily, 9f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            installBtn.FlatAppearance.BorderSize = 0;
            installBtn.FlatAppearance.MouseOverBackColor = AccentHover;
            installBtn.SetBounds(326, 384, 96, 34);
            installBtn.Click += OnInstallClick;
            Controls.Add(installBtn);

            cancelBtn = new Button
            {
                Text = L10n.BtnCancel,
                FlatStyle = FlatStyle.Flat,
                BackColor = CardBg,
                ForeColor = TextPrimary,
                Cursor = Cursors.Hand
            };
            cancelBtn.FlatAppearance.BorderSize = 1;
            cancelBtn.FlatAppearance.BorderColor = Color.FromArgb(209, 209, 209);
            cancelBtn.SetBounds(430, 384, 90, 34);
            cancelBtn.Click += (s, e) => Close();
            Controls.Add(cancelBtn);
        }

        private bool installing;

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            base.OnFormClosing(e);
            if (installing) e.Cancel = true;
        }

        private async void OnInstallClick(object sender, EventArgs e)
        {
            if (installing) return;
            if (finished)
            {
                if (chkLaunch.Checked) LaunchTray(installedDir);
                Close();
                return;
            }

            string targetDir = pathBox.Text.Trim();
            if (string.IsNullOrEmpty(targetDir)) return;

            try
            {
                Program.CheckProtectionOffBeforeInstall();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, L10n.SetupTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            bool makeDesktop = chkDesktop.Checked;
            bool makeStartMenu = chkStartMenu.Checked;
            bool installFirefox = chkClaudeFirefox.Checked;

            installBtn.Enabled = false;
            cancelBtn.Enabled = false;
            browseBtn.Enabled = false;
            pathBox.Enabled = false;
            chkDesktop.Enabled = false;
            chkStartMenu.Enabled = false;
            chkClaudeFirefox.Enabled = false;
            ring.Visible = true;
            SetScaledBounds(statusLbl, 42, 391, 276, 20);
            statusLbl.ForeColor = TextPrimary;
            statusLbl.Text = L10n.Installing;

            Timer spin = new Timer { Interval = 25 };
            spin.Tick += (ts, te) => ring.Step(12f);
            spin.Start();
            installing = true;

            try
            {
                await Task.Run(() => PerformInstall(targetDir, makeDesktop, makeStartMenu));
                string browserWarning = null;
                if (installFirefox)
                {
                    statusLbl.Text = L10n.IsZh ? "正在安装专用 Firefox..." : "Installing dedicated Firefox...";
                    browserWarning = await Task.Run(() => Program.ProvisionFirefox(targetDir));
                }
                installedDir = targetDir;
                finished = true;
                spin.Stop();
                ring.Visible = false;
                SetScaledBounds(statusLbl, 20, 391, 296, 20);
                statusLbl.ForeColor = OkGreen;
                statusLbl.Text = L10n.InstallOk;
                installBtn.Text = L10n.BtnClose;
                installBtn.Enabled = true;
                cancelBtn.Visible = false;
                SetScaledBounds(installBtn, 420, 384, 100, 34);
                MessageBox.Show(this, L10n.InstallOk + "\n" + L10n.InstallSubOk, L10n.SetupTitle, MessageBoxButtons.OK, MessageBoxIcon.Information);
                if (browserWarning != null)
                    MessageBox.Show(this, browserWarning, L10n.SetupTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            catch (Exception ex)
            {
                spin.Stop();
                ring.Visible = false;
                SetScaledBounds(statusLbl, 20, 391, 296, 20);
                statusLbl.ForeColor = Color.FromArgb(196, 43, 28);
                statusLbl.Text = ex.Message;
                installBtn.Enabled = true;
                cancelBtn.Enabled = true;
                browseBtn.Enabled = true;
                pathBox.Enabled = true;
                chkDesktop.Enabled = true;
                chkStartMenu.Enabled = true;
                chkClaudeFirefox.Enabled = true;
                MessageBox.Show(this, ex.Message, L10n.ErrTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                installing = false;
                spin.Dispose();
            }
        }

        internal static string ValidateProtectedTarget(string rawTarget)
        {
            string full = Path.GetFullPath(rawTarget).TrimEnd('\\');
            string root = Path.GetPathRoot(full).TrimEnd('\\');
            if (string.Equals(full, root, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to install to a drive root.");

            string pf64 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\');
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\');
            bool underPf = full.StartsWith(pf64 + "\\", StringComparison.OrdinalIgnoreCase) ||
                           (!string.IsNullOrEmpty(pf86) && full.StartsWith(pf86 + "\\", StringComparison.OrdinalIgnoreCase));
            if (!underPf)
                throw new InvalidOperationException("Install path must be inside Program Files to protect elevated scripts from non-admin modification.");

            DirectoryInfo cur = new DirectoryInfo(full);
            while (cur != null)
            {
                if (cur.Exists && (cur.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Refusing reparse point in install path: " + cur.FullName);
                cur = cur.Parent;
            }
            return full;
        }

        internal static void ApplyProtectedAcl(string dirPath)
        {
            DirectorySecurity sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(dirPath, sec);
        }

        internal const string UninstallerFileName = "Uninstall.exe";

        internal static void ClearUninstallerReadOnly(string path)
        {
            if (!File.Exists(path)) return;
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Refusing a reparse point for the uninstaller: " + path);
            if ((attributes & FileAttributes.ReadOnly) == 0) return;
            attributes &= ~FileAttributes.ReadOnly;
            File.SetAttributes(path, attributes == 0 ? FileAttributes.Normal : attributes);
        }

        private static void PerformInstall(string rawTargetDir, bool desktopShortcut, bool startMenuShortcut)
        {
            string targetDir = ValidateProtectedTarget(rawTargetDir);
            Program.CheckAppGuardServiceLocation(targetDir);
            string tag = Guid.NewGuid().ToString("N").Substring(0, 8);
            string stagingDir = targetDir + ".staging-" + tag;
            string backupDir = targetDir + ".backup-" + tag;
            List<string> installedFiles = new List<string>();
            var backedUpFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var changedFiles = new List<string>();
            var undoPublication = new Stack<Action>();
            bool hadExistingDir = Directory.Exists(targetDir);
            string originalAccess = hadExistingDir ? Directory.GetAccessControl(targetDir, AccessControlSections.Access)
                .GetSecurityDescriptorSddlForm(AccessControlSections.Access) : null;
            bool accessChanged = false;
            bool keepBackup = false;
            bool serviceWasStopped = false;
            bool serviceWasOwned = false;
            bool registrationAttempted = false;

            try
            {
                Directory.CreateDirectory(stagingDir);
                using (Stream zipStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
                {
                    if (zipStream == null) throw new InvalidOperationException("Missing embedded payload.");
                    using (ZipArchive archive = new ZipArchive(zipStream, ZipArchiveMode.Read))
                    {
                        foreach (ZipArchiveEntry entry in archive.Entries)
                        {
                            if (string.IsNullOrEmpty(entry.Name)) continue;
                            string dest = Path.GetFullPath(Path.Combine(stagingDir, entry.Name));
                            if (!dest.StartsWith(stagingDir + "\\", StringComparison.OrdinalIgnoreCase))
                                throw new InvalidOperationException("Invalid archive entry path.");
                            entry.ExtractToFile(dest, true);
                            installedFiles.Add(entry.Name);
                        }
                    }
                }
                if (installedFiles.Count == 0) throw new InvalidOperationException("Embedded payload was empty.");
                Program.VerifyManagedCorePayload(stagingDir);
                // The installer can be launched from a read-only ISO. Its installed copy must remain replaceable.
                string stagedUninstaller = Path.Combine(stagingDir, UninstallerFileName);
                File.Copy(Assembly.GetExecutingAssembly().Location, stagedUninstaller, false);
                ClearUninstallerReadOnly(stagedUninstaller);

                if (hadExistingDir)
                {
                    Directory.CreateDirectory(backupDir);
                    foreach (string fp in Directory.GetFiles(targetDir))
                    {
                        string nm = Path.GetFileName(fp);
                        File.Copy(fp, Path.Combine(backupDir, nm), true);
                        backedUpFiles.Add(nm);
                    }
                }

                // Recheck after staging and immediately before any change to the existing tray.
                Program.CheckProtectionOffBeforeInstall();
                Program.CheckAppGuardServiceLocation(targetDir);

                try
                {
                    Program.StopRunningTrayForInstallDir(targetDir);
                    // Upgrade: stopping the service leaves persistent application rules in place (fail closed).
                    serviceWasOwned = Program.AppGuardServiceOwnedBy(targetDir);
                    serviceWasStopped = Program.StopAppGuardService(targetDir);
                    // Session hosts and protected proxies hold image files open; they exit with the tray but asynchronously.
                    Program.StopProductProcesses(targetDir);
                    Directory.CreateDirectory(targetDir);
                    accessChanged = true;
                    ApplyProtectedAcl(targetDir);

                    foreach (string name in installedFiles)
                    {
                        changedFiles.Add(name);
                        File.Copy(Path.Combine(stagingDir, name), Path.Combine(targetDir, name), true);
                    }

                    string uninstallExe = Path.Combine(targetDir, UninstallerFileName);
                    changedFiles.Add(UninstallerFileName);
                    ClearUninstallerReadOnly(uninstallExe);
                    File.Copy(stagedUninstaller, uninstallExe, true);
                    installedFiles.Add(UninstallerFileName);
                    installedFiles.Add("install-manifest.txt");

                    string manifestPath = Path.Combine(targetDir, "install-manifest.txt");
                    changedFiles.Add("install-manifest.txt");
                    File.WriteAllLines(manifestPath, installedFiles.ToArray());

                    if (installedFiles.Contains(Program.AppGuardExeName))
                    {
                        registrationAttempted = true;
                        Program.RegisterAppGuardService(Path.Combine(targetDir, Program.AppGuardExeName));
                    }

                    string trayEntry = Path.Combine(targetDir, "TrayEntry.ps1");
                    string icoPath = Path.Combine(targetDir, "MihomoGuard.ico");
                    string psArgs = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + trayEntry + "\"";

                    if (desktopShortcut)
                    {
                        string lnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), L10n.AppTitle + ".lnk");
                        SaveShortcutForRollback(lnk, undoPublication);
                        CreateShortcut(lnk, Program.SystemPsExe, psArgs, targetDir, icoPath, true);
                    }

                    if (startMenuShortcut)
                    {
                        string smDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Mihomo Kill Switch");
                        if (!Directory.Exists(smDir))
                            undoPublication.Push(() => RemoveEmptyDirectory(smDir));
                        Directory.CreateDirectory(smDir);
                        string startLink = Path.Combine(smDir, L10n.AppTitle + ".lnk");
                        string uninstallLink = Path.Combine(smDir, L10n.UninstallTitle + ".lnk");
                        SaveShortcutForRollback(startLink, undoPublication);
                        CreateShortcut(startLink, Program.SystemPsExe, psArgs, targetDir, icoPath, true);
                        SaveShortcutForRollback(uninstallLink, undoPublication);
                        CreateShortcut(uninstallLink, uninstallExe, "--uninstall", targetDir, icoPath, true);
                    }

                    SaveReceiptForRollback(undoPublication);
                    using (RegistryKey key = Registry.LocalMachine.CreateSubKey(Program.UninstallRegPath))
                    {
                        key.SetValue("DisplayName", L10n.AppTitle);
                        key.SetValue("DisplayVersion", "1.2.0");
                        key.SetValue("Publisher", "Mihomo Kill Switch");
                        key.SetValue("InstallLocation", targetDir);
                        key.SetValue("DisplayIcon", icoPath);
                        key.SetValue("UninstallString", "\"" + uninstallExe + "\" --uninstall");
                        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                        if (installedFiles.Contains(Program.AppGuardExeName)) key.SetValue("AppGuardService", Program.AppGuardServiceName);
                    }
                }
                catch (Exception installEx)
                {
                    var rollbackFailures = new List<string>();
                    // The failed candidate may have started. Stop it before restoring the old executable.
                    if (serviceWasOwned && registrationAttempted)
                    {
                        try { Program.StopAppGuardService(targetDir); }
                        catch (Exception ex) { rollbackFailures.Add(ex.Message); }
                    }
                    else if (registrationAttempted)
                    {
                        try
                        {
                            string failure = Program.RemoveAppGuardService(targetDir);
                            if (failure != null) rollbackFailures.Add(failure);
                        }
                        catch (Exception ex) { rollbackFailures.Add(ex.Message); }
                    }
                    if (rollbackFailures.Count == 0)
                    {
                        foreach (string nm in changedFiles)
                        {
                            try
                            {
                                string path = Path.Combine(targetDir, nm);
                                if (nm.Equals(UninstallerFileName, StringComparison.OrdinalIgnoreCase))
                                    ClearUninstallerReadOnly(path);
                                if (backedUpFiles.Contains(nm)) File.Copy(Path.Combine(backupDir, nm), path, true);
                                else File.Delete(path);
                            }
                            catch (Exception ex) { rollbackFailures.Add(nm + ": " + ex.Message); }
                        }
                        try
                        {
                            if (accessChanged && originalAccess != null)
                            {
                                var restoredAccess = new DirectorySecurity();
                                restoredAccess.SetSecurityDescriptorSddlForm(originalAccess, AccessControlSections.Access);
                                Directory.SetAccessControl(targetDir, restoredAccess);
                            }
                            if (!hadExistingDir) RemoveEmptyDirectory(targetDir);
                        }
                        catch (Exception ex) { rollbackFailures.Add(ex.Message); }
                        foreach (Action undo in undoPublication)
                        {
                            try { undo(); }
                            catch (Exception ex) { rollbackFailures.Add(ex.Message); }
                        }
                    }
                    if (serviceWasStopped && rollbackFailures.Count == 0)
                    {
                        try { Program.StartAppGuardService(); }
                        catch (Exception ex) { rollbackFailures.Add(ex.Message); }
                    }
                    if (rollbackFailures.Count > 0)
                    {
                        keepBackup = true;
                        string backup = Directory.Exists(backupDir) ? " Backup preserved at: " + backupDir + "." : "";
                        throw new InvalidOperationException(installEx.Message + " (Rollback incomplete." + backup + " " +
                            string.Join(" ", rollbackFailures.ToArray()) + ")", installEx);
                    }
                    throw;
                }
            }
            finally
            {
                try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, true); } catch { }
                if (!keepBackup)
                {
                    try
                    {
                        ClearUninstallerReadOnly(Path.Combine(backupDir, UninstallerFileName));
                        if (Directory.Exists(backupDir)) Directory.Delete(backupDir, true);
                    }
                    catch { }
                }
            }
        }

        private static void RemoveEmptyDirectory(string path)
        {
            if (Directory.Exists(path) && Directory.GetFileSystemEntries(path).Length == 0)
                Directory.Delete(path);
        }

        private static void SaveShortcutForRollback(string path, Stack<Action> undo)
        {
            byte[] previous = File.Exists(path) ? File.ReadAllBytes(path) : null;
            undo.Push(() => { if (previous == null) File.Delete(path); else File.WriteAllBytes(path, previous); });
        }

        private static void SaveReceiptForRollback(Stack<Action> undo)
        {
            using (RegistryKey previous = Registry.LocalMachine.OpenSubKey(Program.UninstallRegPath))
            {
                if (previous == null)
                {
                    undo.Push(() => Registry.LocalMachine.DeleteSubKey(Program.UninstallRegPath, false));
                    return;
                }
                foreach (string name in new[] { "DisplayName", "DisplayVersion", "Publisher", "InstallLocation", "DisplayIcon",
                    "UninstallString", "NoModify", "NoRepair", "AppGuardService" })
                {
                    object value = previous.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    RegistryValueKind kind = value == null ? RegistryValueKind.Unknown : previous.GetValueKind(name);
                    undo.Push(() => {
                        using (RegistryKey receipt = Registry.LocalMachine.OpenSubKey(Program.UninstallRegPath, true))
                        {
                            if (value == null) receipt.DeleteValue(name, false);
                            else receipt.SetValue(name, value, kind);
                        }
                    });
                }
            }
        }

        private static void CreateShortcut(string lnkPath, string target, string args, string workDir, string iconPath, bool runAsAdmin)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            object shell = Activator.CreateInstance(shellType);
            try
            {
                object sc = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                Type scType = sc.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, sc, new object[] { target });
                scType.InvokeMember("Arguments", BindingFlags.SetProperty, null, sc, new object[] { args });
                scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, sc, new object[] { workDir });
                if (File.Exists(iconPath))
                    scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, sc, new object[] { iconPath });
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, sc, null);
                Marshal.FinalReleaseComObject(sc);
            }
            finally
            {
                Marshal.FinalReleaseComObject(shell);
            }

            if (runAsAdmin && File.Exists(lnkPath))
            {
                byte[] bytes = File.ReadAllBytes(lnkPath);
                if (bytes.Length > 21)
                {
                    bytes[21] = (byte)(bytes[21] | 0x20);
                    File.WriteAllBytes(lnkPath, bytes);
                }
            }
        }

        private static Process LaunchTray(string targetDir)
        {
            string trayEntry = Path.Combine(targetDir, "TrayEntry.ps1");
            if (!File.Exists(trayEntry)) return null;
            return Process.Start(new ProcessStartInfo
            {
                FileName = Program.SystemPsExe,
                Arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + trayEntry + "\"",
                WorkingDirectory = targetDir,
                WindowStyle = ProcessWindowStyle.Hidden,
                CreateNoWindow = true,
                UseShellExecute = false
            });
        }
    }

    internal static class Program
    {
        internal const string UninstallRegPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MihomoKillSwitch";
        internal static string SystemPsExe { get { return Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"); } }
        internal static string SchtasksExe { get { return Path.Combine(Environment.SystemDirectory, "schtasks.exe"); } }

        [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineOpen0(string s, uint auth, IntPtr id, IntPtr sess, out IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr sublayer);
        [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport("fwpuclnt.dll")] private static extern void FwpmFreeMemory0(ref IntPtr mem);

        [STAThread]
        private static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (args.Length > 0 && string.Equals(args[0], "--uninstall", StringComparison.OrdinalIgnoreCase))
            {
                RunUninstallEntry();
                return;
            }
            if (args.Length > 1 && string.Equals(args[0], "--uninstall-worker", StringComparison.OrdinalIgnoreCase))
            {
                RunUninstallWorker(args[1]);
                return;
            }
            Application.Run(new SetupForm());
        }

        private static string FirefoxSetupMediaPath()
        {
            string installerDirectory = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            return Path.Combine(installerDirectory, "FirefoxESR-x64.msi");
        }

        internal static bool HasFirefoxSetupMedia() { return File.Exists(FirefoxSetupMediaPath()); }

        internal static string ProvisionFirefox(string installDir)
        {
            string msi = FirefoxSetupMediaPath();
            string action = File.Exists(msi) ? "-FirefoxMsi \"" + msi + "\"" : "-Download";
            try
            {
                RunFirefoxMaintenance(installDir, action);
                return null;
            }
            catch (Exception)
            {
                return L10n.IsZh
                    ? "Mihomo Kill Switch 已安装。专用 Firefox 未能完成配置，请核对 Mozilla 安装包及签名后重试。"
                    : "Mihomo Kill Switch was installed. Dedicated Firefox setup did not complete. Check the Mozilla installer and its signature before retrying.";
            }
        }
        private static void RunFirefoxMaintenance(string installDir, string action)
        {
            string script = Path.Combine(installDir, "Install-ClaudeFirefox.ps1");
            using (Process process = Process.Start(new ProcessStartInfo {
                FileName = SystemPsExe,
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + script + "\" " + action,
                WorkingDirectory = installDir,
                UseShellExecute = false,
                CreateNoWindow = true
            }))
            {
                if (process == null || !process.WaitForExit(600000) || process.ExitCode != 0)
                    throw new InvalidOperationException("Dedicated Firefox maintenance failed.");
            }
        }

        internal static void CheckProtectionOffBeforeInstall()
        {
            CheckProtectionOffBeforeInstall(() => ReadWfpSublayerActive(true) || ReadModeProtectionPolicyActive());
        }

        internal static void CheckProtectionOffBeforeInstall(Func<bool> readProtectionActive)
        {
            if (readProtectionActive())
            {
                throw new InvalidOperationException(L10n.IsZh
                    ? "断线保护当前已开启，安装已暂停，当前托盘会继续运行。请先关闭需要防直连的应用，再在托盘中手动关闭保护，然后重试。升级完成后，请手动开启保护并确认状态，再恢复使用。也可以取消并保留当前版本。"
                    : "Kill switch protection is active. Setup has paused and left the tray running. Close apps that must not connect directly, then turn off protection in the tray and retry. After upgrading, turn protection back on and verify it before reopening those apps. Cancel to keep the current version.");
            }
        }

        internal static void VerifyManagedCorePayload(string directory)
        {
            string manifest = Path.Combine(directory, "managed-core.sha256");
            string core = Path.Combine(directory, "verge-mihomo.exe");
            bool haveManifest = File.Exists(manifest), haveCore = File.Exists(core);
            if (!haveManifest && !haveCore) return;
            if (!haveManifest || !haveCore || !File.Exists(Path.Combine(directory, AppGuardExeName)) ||
                new FileInfo(manifest).Length > 80)
                throw new InvalidDataException("The managed Mihomo payload is incomplete.");
            string expected = File.ReadAllText(manifest).Trim();
            using (var sha = System.Security.Cryptography.SHA256.Create())
            using (var file = File.OpenRead(core))
            {
                string actual = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "");
                if (!String.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("The managed Mihomo core failed SHA-256 verification.");
            }
        }

        internal static bool ReadModeProtectionPolicyActive()
        {
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "MihomoKillSwitch", "mode-interlock.json");
            try
            {
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length >= 16384) throw new InvalidDataException("Mode policy is too large.");
                    using (var reader = new StreamReader(stream))
                    {
                        var policy = new JavaScriptSerializer().DeserializeObject(reader.ReadToEnd()) as Dictionary<string, object>;
                        object rawMode;
                        if (policy == null || !policy.TryGetValue("mode", out rawMode) || !(rawMode is string))
                            throw new InvalidDataException("Mode policy is malformed.");
                        return !String.Equals((string)rawMode, "off", StringComparison.Ordinal);
                    }
                }
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
            catch (Exception ex)
            {
                throw new InvalidOperationException(L10n.IsZh
                    ? "无法核对模式保护状态。请先在托盘确认已关闭保护。"
                    : "The mode protection state could not be checked. Confirm that protection is off in the tray.", ex);
            }
        }

        private static bool ReadWfpSublayerActive(bool includeSession = false)
        {
            IntPtr eng = IntPtr.Zero;
            uint openResult = FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out eng);
            if (openResult != 0)
            {
                throw ProtectionStatusUnavailable(openResult);
            }
            try
            {
                Guid slotA = new Guid("f0b8df84-27ae-4c4d-8e27-6666217ecdca");
                Guid slotB = new Guid("f0b8df84-27ae-4c4d-8e27-6666217ecdcb");
                Guid modeGate = new Guid("73801f58-7eef-4aba-8a1a-be9645f02780");
                Guid ruleBoundary = new Guid("a5f91ee7-942d-48c3-967f-304ceffbab02");
                foreach (Guid g in includeSession ? new[] { slotA, slotB, modeGate, ruleBoundary, AppProtectionSublayers[1] } :
                    new[] { slotA, slotB, modeGate, ruleBoundary })
                {
                    Guid k = g;
                    IntPtr sub = IntPtr.Zero;
                    uint result = FwpmSubLayerGetByKey0(eng, ref k, out sub);
                    if (result == 0 && sub != IntPtr.Zero)
                    {
                        FwpmFreeMemory0(ref sub);
                        if (g == ruleBoundary)
                        {
                            // WFP refuses to delete a sublayer referenced by even one active filter.
                            // This only collects the empty container left by an exited dynamic session.
                            uint cleanup = FwpmSubLayerDeleteByKey0(eng, ref k);
                            if (cleanup == 0 || cleanup == 0x80320007) continue;
                            if (cleanup != 0x8032000A) throw ProtectionStatusUnavailable(cleanup);
                        }
                        return true;
                    }
                    if (result != 0x80320007)
                        throw ProtectionStatusUnavailable(result);
                }
                return false;
            }
            finally { FwpmEngineClose0(eng); }
        }

        internal const string AppGuardServiceName = "MihomoAppGuard";
        internal const string AppGuardExeName = "MihomoAppGuard.exe";
        internal static string ScExe { get { return Path.Combine(Environment.SystemDirectory, "sc.exe"); } }

        // Application Protection objects (persistent and session sublayers, and the experimental prototype sublayer).
        private static readonly Guid[] AppProtectionSublayers = {
            new Guid("0eab61bb-6874-4726-a348-8c3f7db5b8a7"),
            new Guid("c51d616a-dcc3-44e0-ae0b-bcf2fe470f54"),
            new Guid("cb19999a-d0fb-4f5f-be64-481db47f5800")
        };

        internal static bool ReadAppProtectionObjectsPresent()
        {
            IntPtr eng = IntPtr.Zero;
            uint openResult = FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out eng);
            if (openResult != 0) throw ProtectionStatusUnavailable(openResult);
            try
            {
                foreach (Guid g in AppProtectionSublayers)
                {
                    Guid k = g;
                    IntPtr sub = IntPtr.Zero;
                    uint result = FwpmSubLayerGetByKey0(eng, ref k, out sub);
                    if (result == 0 && sub != IntPtr.Zero) { FwpmFreeMemory0(ref sub); return true; }
                    if (result != 0x80320007) throw ProtectionStatusUnavailable(result);
                }
                return false;
            }
            finally { FwpmEngineClose0(eng); }
        }

        private static bool ReadOwnedDnsRoutePresent()
        {
            const string script = @"
$ErrorActionPreference = 'Stop'
Import-Module ([IO.Path]::Combine($PSHOME, 'Modules', 'DnsClient', 'DnsClient.psd1'))
$owned = @(DnsClient\Get-DnsClientNrptRule | Where-Object {
    $_.DisplayName -ceq 'Mihomo App Guard loopback DNS' -and
    $_.Comment -ceq 'MihomoAppGuard SystemDnsPolicy 65ef8eca-b338-43c1-834d-c4a2224c4028'
})
if ($owned.Count) { [Console]::WriteLine('PRESENT') } else { [Console]::WriteLine('ABSENT') }
";
            string directory = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0");
            var start = new ProcessStartInfo {
                FileName = Path.Combine(directory, "powershell.exe"),
                Arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand " +
                    Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script)),
                WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.EnvironmentVariables["PSModulePath"] = Path.Combine(directory, "Modules");
            try
            {
                using (Process process = Process.Start(start))
                {
                    if (process == null) throw new InvalidOperationException("Could not start Windows PowerShell.");
                    var stdout = process.StandardOutput.ReadToEndAsync();
                    var stderr = process.StandardError.ReadToEndAsync();
                    if (!process.WaitForExit(12000))
                    {
                        try { process.Kill(); } catch (InvalidOperationException) { }
                        throw new InvalidOperationException("DNS policy inspection timed out.");
                    }
                    if (!Task.WaitAll(new Task[] { stdout, stderr }, 2000) || process.ExitCode != 0)
                        throw new InvalidOperationException("DNS policy inspection failed.");
                    string output = stdout.Result.Trim();
                    if (output == "PRESENT") return true;
                    if (output == "ABSENT") return false;
                    throw new InvalidOperationException("Unexpected DNS policy inspection result.");
                }
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(L10n.IsZh
                    ? "无法确认应用保护的 DNS 路由已清理。请运行紧急恢复后重试卸载。"
                    : "Could not confirm cleanup of the Application Protection DNS route. Run emergency recovery before retrying uninstall.", ex);
            }
        }

        // These IDs are also used by the service's PackageTagPolicy. Check even when
        // there are no WFP filters, since a failed cleanup may leave an App Control policy.
        private static bool ReadPackageTagPoliciesPresent()
        {
            string ciTool = Path.Combine(Environment.SystemDirectory, "CiTool.exe");
            if (!File.Exists(ciTool)) return false;
            try
            {
                using (Process process = Process.Start(new ProcessStartInfo {
                    FileName = ciTool, Arguments = "-lp -json", WorkingDirectory = Environment.SystemDirectory,
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true
                }))
                {
                    if (process == null) throw new InvalidOperationException("Could not start CiTool.");
                    var stdout = process.StandardOutput.ReadToEndAsync();
                    var stderr = process.StandardError.ReadToEndAsync();
                    if (!process.WaitForExit(20000))
                    {
                        try { process.Kill(); } catch (InvalidOperationException) { }
                        throw new InvalidOperationException("CiTool did not return policy status in time.");
                    }
                    if (!Task.WaitAll(new Task[] { stdout, stderr }, 5000) || process.ExitCode != 0)
                        throw new InvalidOperationException("CiTool could not list policies.");
                    var reply = new JavaScriptSerializer().DeserializeObject(stdout.Result) as Dictionary<string, object>;
                    object value;
                    if (reply == null || !reply.TryGetValue("Policies", out value) || !(value is object[]))
                        throw new InvalidOperationException("Unexpected CiTool policy inventory.");
                    foreach (object item in (object[])value)
                    {
                        var entry = item as Dictionary<string, object>;
                        Guid id;
                        if (entry == null || !entry.TryGetValue("PolicyID", out value) ||
                            !Guid.TryParse(value as string, out id))
                            throw new InvalidOperationException("Unexpected CiTool policy identifier.");
                        if (id == new Guid("76ef638d-a057-422c-9862-e39e61ec137e") ||
                            id == new Guid("515668c3-1ea5-4d72-bce9-6744ef03b3f1")) return true;
                    }
                    return false;
                }
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(L10n.IsZh
                    ? "无法确认应用标签策略已清理，已停止卸载。请检查应用保护状态后重试。"
                    : "Could not confirm that application tag policies were removed. Check Application Protection before retrying uninstall.", ex);
            }
        }

        internal static int RunSc(string arguments, out string output)
        {
            using (Process p = Process.Start(new ProcessStartInfo
            {
                FileName = ScExe,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                UseShellExecute = false,
                WindowStyle = ProcessWindowStyle.Hidden
            }))
            {
                var stdout = p.StandardOutput.ReadToEndAsync();
                var stderr = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(20000))
                {
                    try { p.Kill(); } catch (InvalidOperationException) { }
                    output = "Service control command timed out.";
                    return -1;
                }
                output = stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult();
                return p.ExitCode;
            }
        }

        internal static bool AppGuardServiceOwnedBy(string installDir)
        {
            string expected = "\"" + Path.Combine(installDir, AppGuardExeName) + "\"";
            using (RegistryKey service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + AppGuardServiceName))
            {
                string image = service == null ? null : service.GetValue("ImagePath") as string;
                return string.Equals(image, expected, StringComparison.OrdinalIgnoreCase);
            }
        }

        internal static void CheckAppGuardServiceLocation(string installDir)
        {
            using (RegistryKey service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + AppGuardServiceName))
            {
                if (service != null && !AppGuardServiceOwnedBy(installDir))
                    throw new InvalidOperationException("A " + AppGuardServiceName + " service from another install location exists. Uninstall it first; it was not modified.");
            }
        }

        /// <summary>Stops the product service if it belongs to this install. Rules stay in place.</summary>
        /// <returns>True when a service that was running or stopping reached Stopped.</returns>
        internal static bool StopAppGuardService(string installDir)
        {
            if (!AppGuardServiceOwnedBy(installDir)) return false;
            using (var service = new ServiceController(AppGuardServiceName))
            {
                ServiceControllerStatus status = service.Status;
                if (status == ServiceControllerStatus.Stopped) return false;
                if (status != ServiceControllerStatus.StopPending) service.Stop();
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                return true;
            }
        }

        internal static void RegisterAppGuardService(string exePath)
        {
            string o;
            string bin = "binPath= \"\\\"" + exePath + "\\\"\"";
            bool exists = RunSc("query " + AppGuardServiceName, out o) == 0;
            if (exists) CheckAppGuardServiceLocation(Path.GetDirectoryName(exePath));
            int rc = exists
                ? RunSc("config " + AppGuardServiceName + " " + bin + " start= auto depend= BFE", out o)
                : RunSc("create " + AppGuardServiceName + " " + bin + " start= auto depend= BFE obj= LocalSystem DisplayName= \"Mihomo Kill Switch Application Protection\"", out o);
            if (rc != 0) throw new InvalidOperationException("Service registration failed: " + o.Trim());
            RunSc("description " + AppGuardServiceName + " \"Single writer of Mihomo Kill Switch application rules. Stopping it keeps the rules; disable protection in the tray to remove them.\"", out o);
            // Restart after a crash; a crash never removes rules.
            RunSc("failure " + AppGuardServiceName + " reset= 86400 actions= restart/5000/restart/5000/restart/30000", out o);
            RunSc("failureflag " + AppGuardServiceName + " 1", out o);
            StartAppGuardService();
        }

        internal static void StartAppGuardService()
        {
            using (var service = new ServiceController(AppGuardServiceName))
            {
                ServiceControllerStatus status = service.Status;
                if (status == ServiceControllerStatus.Running) return;
                if (status != ServiceControllerStatus.StartPending) service.Start();

                var watch = Stopwatch.StartNew();
                while (watch.Elapsed < TimeSpan.FromSeconds(305))
                {
                    service.Refresh();
                    status = service.Status;
                    if (status == ServiceControllerStatus.Running) return;
                    if (status == ServiceControllerStatus.Stopped)
                        throw new InvalidOperationException(AppGuardServiceName + " stopped during startup.");
                    System.Threading.Thread.Sleep(250);
                }
                throw new InvalidOperationException(AppGuardServiceName + " did not reach Running.");
            }
        }

        /// <summary>Returns null on success, or a failure line. Only touches the service if it points into installDir.</summary>
        internal static string RemoveAppGuardService(string installDir)
        {
            if (!AppGuardServiceOwnedBy(installDir)) return null;
            try { StopAppGuardService(installDir); }
            catch (Exception ex) { return "Service: " + AppGuardServiceName + " (" + ex.Message + ")"; }
            string output;
            if (RunSc("delete " + AppGuardServiceName, out output) != 0)
                return "Service: " + AppGuardServiceName + " (" + output.Trim() + ")";
            return null;
        }

        /// <summary>Stops remaining product session hosts; their supervised proxies end with them.</summary>
        internal static void StopProductProcesses(string installDir)
        {
            string expected = Path.Combine(installDir, AppGuardExeName);
            foreach (Process p in Process.GetProcesses())
            {
                using (p)
                {
                    string image = null;
                    try { image = p.MainModule.FileName; } catch { }
                    if (!string.Equals(image, expected, StringComparison.OrdinalIgnoreCase)) continue;
                    try { p.Kill(); p.WaitForExit(5000); } catch { }
                }
            }
        }

        /// <summary>Removes machine state the service wrote. User-provided protected proxy files are kept.</summary>
        internal static void RemoveAppGuardMachineState(List<string> failures)
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MihomoKillSwitch");
            if (!Directory.Exists(dir)) return;
            foreach (string name in new[] { "app-policy.json", "mode-interlock.json" })
            {
                string policy = Path.Combine(dir, name);
                try { if (File.Exists(policy)) File.Delete(policy); } catch { failures.Add(policy); }
            }
            foreach (string sub in new[] { "pending", "protected-run" })
            {
                string p = Path.Combine(dir, sub);
                try { if (Directory.Exists(p)) Directory.Delete(p, true); } catch { failures.Add(p); }
            }
            try { if (Directory.GetFileSystemEntries(dir).Length == 0) Directory.Delete(dir, false); } catch { }
        }

        private static InvalidOperationException ProtectionStatusUnavailable(uint errorCode)
        {
            string message = L10n.IsZh
                ? "无法确认断线保护状态，安装已暂停。请检查托盘状态后重试。"
                : "Setup could not verify the kill switch state and has paused. Check the tray and retry.";
            return new InvalidOperationException(message + " (WFP 0x" + errorCode.ToString("X8") + ")");
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, int dwFlags);

        internal static void StopRunningTrayForInstallDir(string installDir)
        {
            string escapedDir = installDir.TrimEnd('\\').Replace("'", "''");
            string script = "$ErrorActionPreference='Stop'; $pat = [regex]::Escape('" + escapedDir + "') + '\\\\(?:TrayEntry|Clash-Kill-Switch)\\.ps1'; " +
                "$procs = @(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine -match $pat }); " +
                "foreach ($pr in $procs) { Stop-Process -Id $pr.ProcessId -Force -ErrorAction Stop }; " +
                "Start-Sleep -Milliseconds 300; " +
                "$rem = @(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine -match $pat }); " +
                "if ($rem.Count -gt 0) { throw 'Failed to stop running tray process for target directory.' }";
            string enc = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
            using (Process p = Process.Start(new ProcessStartInfo
            {
                FileName = SystemPsExe,
                Arguments = "-NoProfile -NonInteractive -EncodedCommand " + enc,
                WindowStyle = ProcessWindowStyle.Hidden,
                CreateNoWindow = true,
                UseShellExecute = false
            }))
            {
                if (p == null || !p.WaitForExit(10000) || p.ExitCode != 0)
                    throw new InvalidOperationException("Could not cleanly stop the running tray process for " + installDir);
            }
        }

        private static bool ShortcutPointsInside(string lnkPath, string installDir)
        {
            if (!File.Exists(lnkPath)) return false;
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                object shell = Activator.CreateInstance(shellType);
                try
                {
                    object sc = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                    Type scType = sc.GetType();
                    string tgt = (scType.InvokeMember("TargetPath", BindingFlags.GetProperty, null, sc, null) as string) ?? "";
                    string arg = (scType.InvokeMember("Arguments", BindingFlags.GetProperty, null, sc, null) as string) ?? "";
                    Marshal.FinalReleaseComObject(sc);
                    return tgt.IndexOf(installDir, StringComparison.OrdinalIgnoreCase) >= 0 ||
                           arg.IndexOf(installDir, StringComparison.OrdinalIgnoreCase) >= 0;
                }
                finally { Marshal.FinalReleaseComObject(shell); }
            }
            catch { return false; }
        }

        private static void RunUninstallEntry()
        {
            string installDir = null;
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(UninstallRegPath))
            {
                if (key != null) installDir = key.GetValue("InstallLocation") as string;
            }
            if (string.IsNullOrEmpty(installDir) || !Directory.Exists(installDir) || !File.Exists(Path.Combine(installDir, "install-manifest.txt")))
            {
                MessageBox.Show(L10n.UninstallNoReceipt, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            SetupForm.ValidateProtectedTarget(installDir);
            if (MessageBox.Show(L10n.UninstallAsk, L10n.UninstallTitle, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;

            string workerDir = SetupForm.ValidateProtectedTarget(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "MihomoKillSwitch-Uninstall-" + Guid.NewGuid().ToString("N").Substring(0, 8)));
            if (Directory.Exists(workerDir))
                throw new InvalidOperationException("Unexpected existing uninstall worker directory.");
            Directory.CreateDirectory(workerDir);
            SetupForm.ApplyProtectedAcl(workerDir);
            string workerExe = Path.Combine(workerDir, "mks-uninst.exe");
            File.Copy(Assembly.GetExecutingAssembly().Location, workerExe, true);
            SetupForm.ClearUninstallerReadOnly(workerExe);
            Process.Start(new ProcessStartInfo
            {
                FileName = workerExe,
                Arguments = "--uninstall-worker \"" + installDir + "\"",
                UseShellExecute = false
            });
        }

        private static void RunUninstallWorker(string argInstallDir)
        {
            try { PerformUninstall(argInstallDir); }
            finally
            {
                string selfExe = Assembly.GetExecutingAssembly().Location;
                string selfDir = Path.GetDirectoryName(selfExe);
                if (!string.IsNullOrEmpty(selfDir) &&
                    Path.GetFileName(selfExe).Equals("mks-uninst.exe", StringComparison.OrdinalIgnoreCase) &&
                    Path.GetFileName(selfDir).StartsWith("MihomoKillSwitch-Uninstall-", StringComparison.OrdinalIgnoreCase))
                {
                    bool fileScheduled = MoveFileEx(selfExe, null, 4);
                    bool dirScheduled = MoveFileEx(selfDir, null, 4);
                    if (!fileScheduled || !dirScheduled)
                        MessageBox.Show("Could not schedule cleanup of the temporary uninstall worker:\n" + selfDir,
                            L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
        }

        // Keep the protocol handler installed as long as an account may still select it.
        private static void CheckWebLinkRegistrations(string installDir)
        {
            if (!File.Exists(Path.Combine(installDir, "ClaudeWebLinkDispatcher.exe"))) return;

            const string handler = "MihomoKillSwitch.WebLinkDispatcher.Url";
            const string browserChoice = @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\";
            using (var profiles = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
            {
                if (profiles == null) throw new InvalidOperationException("Windows user profiles could not be checked.");
                foreach (string sid in profiles.GetSubKeyNames())
                {
                    using (var profile = profiles.OpenSubKey(sid))
                    {
                        string home = profile == null ? null : profile.GetValue("ProfileImagePath") as string;
                        if (!String.IsNullOrEmpty(home) &&
                            File.Exists(Path.Combine(home, @"AppData\Local\MihomoKillSwitch\WebLinks.registered")))
                            throw BrowserRegistrationInUse();
                    }
                }
            }

            foreach (string sid in Registry.Users.GetSubKeyNames())
            {
                if (!sid.StartsWith("S-1-", StringComparison.Ordinal) || sid.EndsWith("_Classes", StringComparison.Ordinal)) continue;
                foreach (string scheme in new[] { "http", "https" })
                {
                    foreach (string style in new[] { "UserChoiceLatest", "UserChoice" })
                    {
                        using (var choice = Registry.Users.OpenSubKey(sid + "\\" + browserChoice + scheme + "\\" + style))
                        {
                            string progId = choice == null ? null : choice.GetValue("ProgId") as string;
                            if (String.IsNullOrEmpty(progId)) continue;
                            if (String.Equals(progId, handler, StringComparison.OrdinalIgnoreCase)) throw BrowserRegistrationInUse();
                            break;
                        }
                    }
                }
            }
        }

        private static InvalidOperationException BrowserRegistrationInUse()
        {
            return new InvalidOperationException(L10n.IsZh
                ? "仍有 Windows 账户注册了 Claude 外链分派。请登录该账户，将 HTTP 和 HTTPS 恢复给 Edge，然后运行 Manage-Dispatcher.ps1 -Action Remove，再重试卸载。"
                : "A Windows account still has Claude link routing registered. Sign into that account, restore HTTP and HTTPS to Edge, then run Manage-Dispatcher.ps1 -Action Remove before uninstalling.");
        }
        private static string[] ReadOwnedUninstallNames(string[] entries)
        {
            string[] names = Array.ConvertAll(entries, entry =>
                string.IsNullOrWhiteSpace(entry) ? "" : Path.GetFileName(entry.Trim()));
            if (!Array.Exists(names, name => !string.IsNullOrEmpty(name) &&
                !string.Equals(name, "install-manifest.txt", StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("The install manifest contains no owned files.", "entries");
            return names;
        }

        private static void PerformUninstall(string argInstallDir)
        {
            System.Threading.Thread.Sleep(500);
            string hklmDir = null;
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(UninstallRegPath))
            {
                if (key != null) hklmDir = key.GetValue("InstallLocation") as string;
            }
            if (string.IsNullOrEmpty(hklmDir) || string.IsNullOrEmpty(argInstallDir) ||
                !string.Equals(Path.GetFullPath(argInstallDir).TrimEnd('\\'), Path.GetFullPath(hklmDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show(L10n.UninstallNoReceipt, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            string installDir = SetupForm.ValidateProtectedTarget(hklmDir);
            string manifestPath = Path.Combine(installDir, "install-manifest.txt");
            if (!Directory.Exists(installDir) || !File.Exists(manifestPath))
            {
                MessageBox.Show(L10n.UninstallNoReceipt, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            string[] ownedFiles;
            string[] ownedNames;
            try
            {
                ownedFiles = File.ReadAllLines(manifestPath);
                ownedNames = ReadOwnedUninstallNames(ownedFiles);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException) && !(ex is UnauthorizedAccessException) && !(ex is ArgumentException))
                    throw;
                MessageBox.Show(L10n.UninstallNoReceipt, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            List<string> failures = new List<string>();
            bool globalRulesPresent, appRulesPresent;
            try
            {
                CheckAppGuardServiceLocation(installDir);
                try { CheckWebLinkRegistrations(installDir); }
                catch (UnauthorizedAccessException ex)
                {
                    throw new InvalidOperationException("Windows web link registrations could not be checked. No files were removed.", ex);
                }
                catch (System.Security.SecurityException ex)
                {
                    throw new InvalidOperationException("Windows web link registrations could not be checked. No files were removed.", ex);
                }
                globalRulesPresent = ReadWfpSublayerActive() || ReadModeProtectionPolicyActive();
                appRulesPresent = ReadAppProtectionObjectsPresent() || ReadPackageTagPoliciesPresent() || ReadOwnedDnsRoutePresent();
            }
            catch (InvalidOperationException ex)
            {
                MessageBox.Show(ex.Message, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            if (appRulesPresent)
            {
                MessageBox.Show(L10n.IsZh
                    ? "应用保护仍处于开启状态，已拒绝卸载，原有规则保留。请先在托盘「应用保护」中关闭，或以管理员身份运行：\n\"" + Path.Combine(installDir, AppGuardExeName) + "\" --emergency-remove\n然后重试卸载。"
                    : "Application Protection is still enabled, so uninstall stopped and kept its rules. Disable it on the tray's App Protection tab, or run as administrator:\n\"" + Path.Combine(installDir, AppGuardExeName) + "\" --emergency-remove\nThen retry uninstall.",
                    L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (globalRulesPresent)
            {
                MessageBox.Show(L10n.IsZh
                    ? "全局或规则保护仍处于开启状态，已暂停卸载。请先关闭需要防直连的应用，在托盘中关闭模式保护，再重试卸载。"
                    : "Global or Rule protection is active. Close apps that must not connect directly, turn off mode protection in the tray, then retry uninstall.",
                    L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (Directory.Exists(Path.Combine(installDir, "protected", "ClaudeFirefox")) &&
                File.Exists(Path.Combine(installDir, "Install-ClaudeFirefox.ps1")))
            {
                try { RunFirefoxMaintenance(installDir, "-Uninstall"); }
                catch (Exception)
                {
                    MessageBox.Show(L10n.IsZh
                        ? "专用 Firefox 未能卸载。请退出专用 Firefox 后重试，或在 Windows 已安装应用中卸载这一份 Firefox。"
                        : "Dedicated Firefox could not be removed. Close it and retry, or remove this copy from Windows Installed Apps.",
                        L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }
            StopRunningTrayForInstallDir(installDir);
            string serviceFailure = RemoveAppGuardService(installDir);
            if (serviceFailure != null)
            {
                MessageBox.Show(serviceFailure, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            StopProductProcesses(installDir);

            // Only remove ClashKillSwitch-AutoStart if its XML points to this installDir
            try
            {
                ProcessStartInfo qInfo = new ProcessStartInfo
                {
                    FileName = SchtasksExe,
                    Arguments = "/Query /TN \"ClashKillSwitch-AutoStart\" /XML",
                    RedirectStandardOutput = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using (Process qp = Process.Start(qInfo))
                {
                    string xml = qp.StandardOutput.ReadToEnd();
                    qp.WaitForExit(4000);
                    if (qp.ExitCode == 0 && xml.IndexOf(installDir, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        using (Process dp = Process.Start(new ProcessStartInfo
                        {
                            FileName = SchtasksExe,
                            Arguments = "/Delete /TN \"ClashKillSwitch-AutoStart\" /F",
                            WindowStyle = ProcessWindowStyle.Hidden,
                            CreateNoWindow = true,
                            UseShellExecute = false
                        }))
                        {
                            if (!dp.WaitForExit(4000) || dp.ExitCode != 0)
                                failures.Add("ScheduledTask: ClashKillSwitch-AutoStart");
                        }
                    }
                }
            }
            catch { }

            foreach (string lnk in new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "Mihomo 断线保护.lnk"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "Mihomo Kill Switch.lnk")
            })
            {
                if (ShortcutPointsInside(lnk, installDir))
                {
                    try { File.Delete(lnk); } catch { failures.Add(lnk); }
                }
            }

            string smDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Mihomo Kill Switch");
            if (Directory.Exists(smDir))
            {
                foreach (string lnk in Directory.GetFiles(smDir, "*.lnk"))
                {
                    if (ShortcutPointsInside(lnk, installDir))
                    {
                        try { File.Delete(lnk); } catch { failures.Add(lnk); }
                    }
                }
                try { if (Directory.GetFileSystemEntries(smDir).Length == 0) Directory.Delete(smDir, false); } catch { }
            }

            foreach (string name in ownedNames)
            {
                if (string.IsNullOrEmpty(name)) continue;
                if (string.Equals(name, "install-manifest.txt", StringComparison.OrdinalIgnoreCase)) continue;
                string fp = Path.Combine(installDir, name);
                if (File.Exists(fp))
                {
                    try
                    {
                        if (string.Equals(name, SetupForm.UninstallerFileName, StringComparison.OrdinalIgnoreCase))
                            SetupForm.ClearUninstallerReadOnly(fp);
                        File.Delete(fp);
                    }
                    catch { failures.Add(fp); }
                }
            }

            RemoveAppGuardMachineState(failures);

            if (failures.Count > 0)
            {
                MessageBox.Show("Uninstall incomplete (receipt and manifest preserved for retry):\n" + string.Join("\n", failures.ToArray()), L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try { File.Delete(manifestPath); } catch { failures.Add(manifestPath); }
            if (failures.Count > 0)
            {
                MessageBox.Show("Uninstall incomplete (receipt and manifest preserved for retry):\n" + string.Join("\n", failures.ToArray()), L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                Registry.LocalMachine.DeleteSubKeyTree(UninstallRegPath, true);
            }
            catch (Exception regEx)
            {
                string restoreErr = "";
                try { File.WriteAllLines(manifestPath, ownedFiles); }
                catch (Exception wEx) { restoreErr = "\nAlso failed to restore manifest: " + wEx.Message; }
                MessageBox.Show("Failed to remove uninstall registry key: " + regEx.Message + restoreErr, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try { if (Directory.GetFileSystemEntries(installDir).Length == 0) Directory.Delete(installDir, false); } catch { }
            MessageBox.Show(L10n.UninstallDone, L10n.UninstallTitle, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
