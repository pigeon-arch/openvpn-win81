using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Windows.Forms;

class MainForm : Form
{
    TextBox path = new TextBox();
    TextBox log = new TextBox();
    Button browse = new Button();
    Button toggle = new Button();
    Label status = new Label();
    NotifyIcon tray = new NotifyIcon();
    Process vpn;
    TcpClient client;
    StreamWriter writer;
    string secretFile;
    string user;
    readonly object sendLock = new object();

    MainForm()
    {
        Text = "OpenVPN for Windows 8.1";
        ClientSize = new Size(640, 420);
        MinimumSize = new Size(480, 300);
        Icon = SystemIcons.Shield;

        path.SetBounds(12, 14, 420, 23);
        path.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        browse.Text = "Browse...";
        browse.SetBounds(440, 12, 90, 27);
        browse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        toggle.Text = "Connect";
        toggle.SetBounds(538, 12, 90, 27);
        toggle.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        status.Text = "Disconnected";
        status.SetBounds(12, 46, 616, 20);
        log.Multiline = true;
        log.ReadOnly = true;
        log.ScrollBars = ScrollBars.Vertical;
        log.SetBounds(12, 72, 616, 336);
        log.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
        Controls.AddRange(new Control[] { path, browse, toggle, status, log });

        browse.Click += delegate
        {
            using (var dialog = new OpenFileDialog())
            {
                dialog.Filter = "OpenVPN config (*.ovpn;*.conf)|*.ovpn;*.conf";
                if (dialog.ShowDialog(this) == DialogResult.OK) path.Text = dialog.FileName;
            }
        };
        toggle.Click += delegate
        {
            if (vpn == null) Connect();
            else Disconnect();
        };

        tray.Icon = Icon;
        tray.Text = "OpenVPN";
        tray.DoubleClick += delegate
        {
            Show();
            WindowState = FormWindowState.Normal;
            tray.Visible = false;
        };
        Resize += delegate
        {
            if (WindowState != FormWindowState.Minimized) return;
            tray.Visible = true;
            Hide();
        };
        FormClosing += delegate
        {
            tray.Visible = false;
            Process running = vpn;
            if (running == null) return;
            Disconnect();
            try { if (!running.WaitForExit(5000)) running.Kill(); }
            catch (InvalidOperationException) { }
            DeleteSecret();
        };
    }

    void Connect()
    {
        string exe = Path.Combine(Application.StartupPath, "openvpn.exe");
        if (!File.Exists(exe) || !File.Exists(path.Text))
        {
            MessageBox.Show(this, "Choose a config file, and keep this program in the same folder as openvpn.exe.");
            return;
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        string secret = Guid.NewGuid().ToString("N");
        secretFile = Path.GetTempFileName();
        File.WriteAllText(secretFile, secret + "\n");

        var config = Path.GetFullPath(path.Text);
        var info = new ProcessStartInfo(exe);
        info.Arguments = "--config \"" + config + "\" --management 127.0.0.1 " + port
            + " \"" + secretFile + "\" --management-query-passwords --management-hold";
        info.WorkingDirectory = Path.GetDirectoryName(config);
        info.UseShellExecute = false;
        info.CreateNoWindow = true;
        info.RedirectStandardOutput = true;
        info.RedirectStandardError = true;

        var process = new Process();
        process.StartInfo = info;
        process.EnableRaisingEvents = true;
        process.OutputDataReceived += (s, e) => Append(e.Data);
        process.ErrorDataReceived += (s, e) => Append(e.Data);
        process.Exited += (s, e) => Ui(() =>
        {
            vpn = null;
            writer = null;
            if (client != null) client.Close();
            DeleteSecret();
            toggle.Text = "Connect";
            toggle.Enabled = true;
            path.Enabled = browse.Enabled = true;
            status.Text = "Disconnected";
        });

        log.Clear();
        try { process.Start(); }
        catch (Exception ex)
        {
            DeleteSecret();
            MessageBox.Show(this, ex.Message);
            return;
        }
        vpn = process;
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        toggle.Text = "Disconnect";
        path.Enabled = browse.Enabled = false;
        status.Text = "Connecting...";

        var thread = new Thread(() => Manage(process, port, secret));
        thread.IsBackground = true;
        thread.Start();
    }

    void Manage(Process process, int port, string secret)
    {
        try
        {
            TcpClient tcp = null;
            while (tcp == null)
            {
                if (process.HasExited) return;
                try { tcp = new TcpClient("127.0.0.1", port); }
                catch (SocketException) { Thread.Sleep(200); }
            }
            client = tcp;
            var reader = new StreamReader(tcp.GetStream());
            writer = new StreamWriter(tcp.GetStream(), new UTF8Encoding(false));
            Send(secret);
            Send("state on");
            Send("hold release");

            string line;
            while ((line = reader.ReadLine()) != null)
            {
                if (line.StartsWith(">STATE:"))
                {
                    string[] parts = line.Substring(7).Split(',');
                    if (parts.Length > 1) Ui(() => status.Text = parts[1]);
                }
                else if (line.StartsWith(">HOLD:")) Send("hold release");
                else if (line.StartsWith(">PASSWORD:Need '")) Answer(line);
                else if (line.StartsWith(">PASSWORD:Verification Failed")) Append("Login was rejected.");
            }
        }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }

    void Answer(string line)
    {
        int start = line.IndexOf('\'') + 1;
        string realm = line.Substring(start, line.IndexOf('\'', start) - start);
        bool needsUser = line.Contains("username/password");
        Invoke((Action)(() =>
        {
            user = null;
            if (needsUser)
            {
                user = Ask(realm + " username", false);
                if (user == null) { Disconnect(); return; }
            }
            string password = Ask(realm + " password", true);
            if (password == null) { Disconnect(); return; }
            if (needsUser) Send("username " + Quote(realm) + " " + Quote(user));
            Send("password " + Quote(realm) + " " + Quote(password));
        }));
    }

    static string Quote(string value)
    {
        return "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
    }

    string Ask(string title, bool hidden)
    {
        using (var dialog = new Form())
        {
            dialog.Text = title;
            dialog.ClientSize = new Size(300, 90);
            dialog.FormBorderStyle = FormBorderStyle.FixedDialog;
            dialog.StartPosition = FormStartPosition.CenterScreen;
            dialog.MaximizeBox = dialog.MinimizeBox = false;
            var box = new TextBox();
            box.SetBounds(12, 16, 276, 23);
            box.UseSystemPasswordChar = hidden;
            var ok = new Button();
            ok.Text = "OK";
            ok.DialogResult = DialogResult.OK;
            ok.SetBounds(198, 52, 90, 27);
            dialog.Controls.AddRange(new Control[] { box, ok });
            dialog.AcceptButton = ok;
            return dialog.ShowDialog() == DialogResult.OK ? box.Text : null;
        }
    }

    void Send(string command)
    {
        lock (sendLock)
        {
            if (writer == null) return;
            try
            {
                writer.Write(command + "\n");
                writer.Flush();
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }
    }

    void Disconnect()
    {
        if (vpn == null) return;
        toggle.Enabled = false;
        status.Text = "Disconnecting...";
        if (writer != null) Send("signal SIGTERM");
        else try { vpn.Kill(); }
        catch (InvalidOperationException) { }
    }

    void DeleteSecret()
    {
        if (secretFile != null) File.Delete(secretFile);
        secretFile = null;
    }

    void Append(string text)
    {
        if (text == null) return;
        Ui(() =>
        {
            if (log.TextLength > 100000) log.Clear();
            log.AppendText(text + Environment.NewLine);
        });
    }

    void Ui(Action action)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try { BeginInvoke(action); }
        catch (InvalidOperationException) { }
    }

    [STAThread]
    static void Main()
    {
        Application.EnableVisualStyles();
        Application.Run(new MainForm());
    }
}
