using System.Diagnostics;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace EnclaveScanner;

static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}

sealed class MainForm : Form
{
    static readonly Color Bg = Color.FromArgb(7, 17, 33);
    static readonly Color Card = Color.FromArgb(13, 29, 52);
    static readonly Color Blue = Color.FromArgb(30, 144, 255);
    static readonly Color Green = Color.FromArgb(0, 229, 160);
    static readonly Color Txt = Color.FromArgb(222, 236, 247);
    static readonly Color Muted = Color.FromArgb(120, 145, 170);

    readonly TextBox code = new();
    readonly CheckBox consent = new();
    readonly Button start = new();
    readonly ProgressBar bar = new();
    readonly Label status = new();
    readonly RichTextBox log = new();
    readonly List<Finding> all = new();

    public MainForm()
    {
        Text = "Enclave Scanner";
        ClientSize = new Size(800, 600);
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        BackColor = Bg;
        ForeColor = Txt;
        Font = new Font("Segoe UI", 9.5f);

        var title = new Label { Text = "ENCLAVE SCANNER", Font = new Font("Segoe UI", 22, FontStyle.Bold), ForeColor = Green, AutoSize = true, Location = new Point(24, 16) };
        var sub = new Label { Text = "Verificação anti-cheat para SA-MP", ForeColor = Blue, AutoSize = true, Location = new Point(28, 62) };

        var lc = new Label { Text = "Código da sessão (informado pelo staff)", ForeColor = Muted, AutoSize = true, Location = new Point(28, 96) };
        code.Location = new Point(28, 118);
        code.Size = new Size(220, 28);
        code.Font = new Font("Consolas", 13, FontStyle.Bold);
        code.BackColor = Card; code.ForeColor = Green; code.BorderStyle = BorderStyle.FixedSingle;
        code.CharacterCasing = CharacterCasing.Upper; code.MaxLength = 12;

        consent.Text = "Autorizo o Enclave Scanner a verificar arquivos do GTA/SA-MP, pastas Downloads/Desktop/Lixeira, processos, a memória do gta_sa.exe e rastros de execução do Windows, e a enviar o relatório (inclui nome do PC e do usuário) ao staff do servidor.";
        consent.Location = new Point(28, 156);
        consent.Size = new Size(744, 44);
        consent.ForeColor = Txt;

        start.Text = "INICIAR VERIFICAÇÃO";
        start.Location = new Point(28, 208);
        start.Size = new Size(220, 38);
        start.FlatStyle = FlatStyle.Flat;
        start.FlatAppearance.BorderColor = Green;
        start.BackColor = Card; start.ForeColor = Green;
        start.Font = new Font("Segoe UI", 10, FontStyle.Bold);
        start.Cursor = Cursors.Hand;
        start.Click += async (_, _) => await StartScan();

        bar.Location = new Point(28, 262);
        bar.Size = new Size(744, 10);
        bar.Style = ProgressBarStyle.Continuous;

        status.Location = new Point(28, 278);
        status.Size = new Size(744, 20);
        status.ForeColor = Blue;
        status.Text = "Aguardando início.";

        log.Location = new Point(28, 304);
        log.Size = new Size(744, 252);
        log.ReadOnly = true;
        log.BackColor = Card; log.ForeColor = Txt;
        log.BorderStyle = BorderStyle.None;
        log.Font = new Font("Consolas", 9);

        var foot = new Label { Text = "Enclave Scanner v1.0 • Feito por Taldo Gb", ForeColor = Muted, AutoSize = true, Location = new Point(28, 570) };

        Controls.AddRange(new Control[] { title, sub, lc, code, consent, start, bar, status, log, foot });
    }

    async Task StartScan()
    {
        if (code.Text.Trim().Length < 4) { MessageBox.Show("Digite o código da sessão que o staff te passou.", "Enclave Scanner"); return; }
        if (!consent.Checked) { MessageBox.Show("Marque a autorização para continuar.", "Enclave Scanner"); return; }

        start.Enabled = false; code.Enabled = false; consent.Enabled = false;
        log.Clear(); all.Clear(); bar.Value = 0;

        var sc = new Scanner
        {
            OwnHash = SafeOwnHash(),
            Progress = (p, s) => UI(() => { bar.Value = Math.Clamp(p, 0, 100); status.Text = s + "..."; }),
            Found = f => { lock (all) all.Add(f); UI(() => Append(f)); },
            AskFolder = () => (string?)Invoke(new Func<string?>(() =>
            {
                using var d = new FolderBrowserDialog { Description = "Selecione a pasta do GTA San Andreas" };
                return d.ShowDialog() == DialogResult.OK ? d.SelectedPath : null;
            }))
        };

        await Task.Run(sc.Run);

        List<Finding> list; lock (all) list = all.ToList();
        var verdict = Verdict(list);
        var report = BuildReport(code.Text.Trim(), verdict, list);

        string savedAt = "";
        try
        {
            savedAt = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), $"EnclaveScanner_{code.Text.Trim()}.txt");
            File.WriteAllText(savedAt, report, Encoding.UTF8);
        }
        catch { }

        status.Text = "Enviando relatório...";
        string sent;
        try { sent = await Upload(code.Text.Trim(), verdict, list, report); }
        catch (Exception ex) { sent = "Falha no envio: " + ex.Message; }

        bar.Value = 100;
        status.Text = $"Concluído: {verdict}. {sent}";
        log.SelectionColor = Green;
        log.AppendText($"\n=== {verdict} ===\n{sent}\n");
        if (savedAt != "") log.AppendText($"Cópia salva em: {savedAt}\n");
        start.Enabled = true; code.Enabled = true; consent.Enabled = true;
    }

    void UI(Action a) => BeginInvoke(a);

    void Append(Finding f)
    {
        var color = f.Level switch
        {
            "FORTE" => Color.FromArgb(255, 90, 90),
            "SUSPEITO" => Color.FromArgb(255, 200, 70),
            "ATENCAO" => Blue,
            _ => Muted
        };
        log.SelectionStart = log.TextLength;
        log.SelectionColor = color;
        log.AppendText($"[{f.Level}] {f.Category}: {f.Detail}\n");
        log.ScrollToCaret();
    }

    static string Verdict(List<Finding> l)
    {
        if (l.Any(f => f.Level == "FORTE")) return "REPROVADO (evidência forte de cheat)";
        if (l.Any(f => f.Level == "SUSPEITO")) return "SUSPEITO (revisar achados)";
        if (l.Any(f => f.Level == "ATENCAO")) return "ATENÇÃO (conferir pontos listados)";
        return "LIMPO";
    }

    static string BuildReport(string code, string verdict, List<Finding> l)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ENCLAVE SCANNER - RELATÓRIO");
        sb.AppendLine($"Sessão: {code}");
        sb.AppendLine($"Data: {DateTime.Now:dd/MM/yyyy HH:mm:ss}");
        sb.AppendLine($"PC: {Environment.MachineName} | Usuário: {Environment.UserName}");
        sb.AppendLine($"RESULTADO: {verdict}");
        sb.AppendLine($"Forte: {l.Count(f => f.Level == "FORTE")} | Suspeito: {l.Count(f => f.Level == "SUSPEITO")} | Atenção: {l.Count(f => f.Level == "ATENCAO")}");
        sb.AppendLine(new string('=', 60));
        foreach (var lvl in new[] { "FORTE", "SUSPEITO", "ATENCAO", "INFO" })
        {
            var items = l.Where(f => f.Level == lvl).ToList();
            if (items.Count == 0) continue;
            sb.AppendLine($"\n## {lvl} ({items.Count})");
            foreach (var g in items.GroupBy(f => f.Category))
            {
                sb.AppendLine($"[{g.Key}]");
                foreach (var f in g) sb.AppendLine("  - " + f.Detail);
            }
        }
        sb.AppendLine("\nFeito por Taldo Gb");
        return sb.ToString();
    }

    static async Task<string> Upload(string code, string verdict, List<Finding> f, string report)
    {
        if (string.IsNullOrWhiteSpace(Rules.WorkerUrl)) return "Envio desativado; relatório salvo no Desktop.";
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        var json = JsonSerializer.Serialize(new { code, machine = Environment.MachineName, verdict, findings = f, report });
        var res = await http.PostAsync(Rules.WorkerUrl, new StringContent(json, Encoding.UTF8, "application/json"));
        return res.IsSuccessStatusCode ? "Relatório enviado ao staff." : $"Falha no envio (HTTP {(int)res.StatusCode}).";
    }

    static string SafeOwnHash()
    {
        try { var p = Environment.ProcessPath; return p == null ? "" : Scanner.Sha256(p); } catch { return ""; }
    }
}
