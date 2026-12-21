using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

namespace EnclaveScanner;

record Finding(string Level, string Category, string Detail);

sealed class Scanner
{
    public Action<int, string> Progress = (_, _) => { };
    public Action<Finding> Found = _ => { };
    public Func<string?> AskFolder = () => null;
    public readonly List<Finding> Findings = new();
    public string GtaDir = "";
    public string OwnHash = "";

    void Add(string level, string cat, string detail)
    {
        var f = new Finding(level, cat, detail);
        lock (Findings) Findings.Add(f);
        Found(f);
    }

    public void Run()
    {
        var steps = new (string Name, Action Do)[]
        {
            ("Localizando GTA / SA-MP", FindGta),
            ("Verificando integridade dos arquivos", CheckIntegrity),
            ("Varrendo a pasta do GTA", ScanGtaFolder),
            ("Varrendo Downloads, Desktop e Lixeira", ScanUserFolders),
            ("Analisando processos e módulos", ScanProcesses),
            ("Varrendo a memória do gta_sa.exe", ScanMemory),
            ("Analisando o registro do Windows", ScanRegistry),
            ("Analisando Prefetch", ScanPrefetch),
            ("Verificando sinais de ocultação", ScanHiding),
        };
        for (int i = 0; i < steps.Length; i++)
        {
            Progress(i * 100 / steps.Length, steps[i].Name);
            try { steps[i].Do(); }
            catch (Exception ex) { Add("INFO", "Erro interno", $"{steps[i].Name}: {ex.Message}"); }
        }
        Progress(100, "Concluído");
    }

    // ---------- 1. localizar o GTA ----------
    void FindGta()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\SAMP");
            if (k?.GetValue("gta_sa_exe") is string exe && File.Exists(exe)) GtaDir = Path.GetDirectoryName(exe)!;
        }
        catch { }

        if (GtaDir == "")
            foreach (var p in Process.GetProcessesByName("gta_sa"))
            {
                try { GtaDir = Path.GetDirectoryName(p.MainModule!.FileName)!; break; } catch { }
            }

        if (GtaDir == "")
        {
            var pf = new[] { @"C:\Games\GTA San Andreas", @"C:\GTA San Andreas", @"C:\Program Files (x86)\Rockstar Games\GTA San Andreas" };
            foreach (var d in pf) if (File.Exists(Path.Combine(d, "gta_sa.exe"))) { GtaDir = d; break; }
        }

        if (GtaDir == "")
        {
            var picked = AskFolder();
            if (!string.IsNullOrEmpty(picked) && Directory.Exists(picked)) GtaDir = picked;
        }

        if (GtaDir == "") Add("ATENCAO", "GTA", "Pasta do GTA San Andreas não encontrada.");
        else Add("INFO", "GTA", $"Pasta do GTA: {GtaDir}");
    }

    // ---------- 2. integridade ----------
    void CheckIntegrity()
    {
        if (OwnHash != "") Add("INFO", "Scanner", $"Hash SHA-256 deste scanner: {OwnHash}");
        if (GtaDir == "") return;
        foreach (var name in new[] { "gta_sa.exe", "samp.dll", "samp.exe" })
        {
            var path = Path.Combine(GtaDir, name);
            if (!File.Exists(path)) { Add("ATENCAO", "Integridade", $"{name} não existe na pasta do GTA."); continue; }
            var h = Sha256(path);
            if (Rules.KnownHashes.TryGetValue(name, out var good))
            {
                if (!good.Equals(h, StringComparison.OrdinalIgnoreCase))
                    Add("FORTE", "Integridade", $"{name} foi modificado (hash {h}).");
                else Add("INFO", "Integridade", $"{name} original.");
            }
            else Add("INFO", "Integridade", $"{name} SHA-256: {h}");
        }
    }

    // ---------- 3. pasta do GTA ----------
    void ScanGtaFolder()
    {
        if (GtaDir == "") return;
        var opt = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
        var contentExt = new HashSet<string> { ".asi", ".cleo", ".cs", ".dll", ".exe", ".lua", ".sf" };

        foreach (var file in Directory.EnumerateFiles(GtaDir, "*", opt))
        {
            var name = Path.GetFileName(file);
            var ext = Path.GetExtension(file).ToLowerInvariant();
            var rel = Path.GetRelativePath(GtaDir, file);

            ClassifyName(name, rel, "Pasta do GTA");

            try
            {
                var fi = new FileInfo(file);
                if ((fi.Attributes & FileAttributes.Hidden) != 0 && (ext is ".exe" or ".dll" or ".asi"))
                    Add("ATENCAO", "Pasta do GTA", $"Arquivo executável oculto: {rel}");

                if (Array.IndexOf(Rules.PluginExt, ext) >= 0 && !Rules.Allowed.Contains(name))
                    Add("ATENCAO", "Pasta do GTA", $"Plugin/script fora da lista permitida: {rel} ({fi.Length / 1024} KB, modificado {fi.LastWriteTime:dd/MM/yyyy HH:mm})");

                if (Array.IndexOf(Rules.DisguiseExt, ext) >= 0 && IsPe(file))
                    Add("FORTE", "Pasta do GTA", $"Executável disfarçado como {ext}: {rel}");

                if (contentExt.Contains(ext) && fi.Length < 40L * 1024 * 1024)
                {
                    var hits = ScanBytes(File.ReadAllBytes(file), Rules.Tools);
                    foreach (var h in hits) Add("FORTE", "Pasta do GTA", $"Assinatura \"{h}\" dentro de {rel}");
                }
            }
            catch { }
        }
    }

    // ---------- 4. pastas do usuário e lixeira ----------
    void ScanUserFolders()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var roots = new[]
        {
            Path.Combine(user, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + @"\Temp",
        };
        var exts = new HashSet<string> { ".exe", ".dll", ".asi", ".cleo", ".zip", ".rar", ".7z", ".ahk", ".cs", ".lua" };
        foreach (var r in roots.Distinct()) Walk(r, 0, exts);

        // Lixeira: arquivos $I guardam o caminho original
        foreach (var dir in SafeDirs(@"C:\$Recycle.Bin"))
            foreach (var f in SafeFiles(dir, "$I*"))
                try
                {
                    var b = File.ReadAllBytes(f);
                    if (b.Length < 30) continue;
                    int start = BitConverter.ToInt64(b, 0) == 2 ? 28 : 24;
                    var path = Encoding.Unicode.GetString(b, start, b.Length - start).TrimEnd('\0');
                    ClassifyName(Path.GetFileName(path), path, "Lixeira");
                }
                catch { }
    }

    void Walk(string dir, int depth, HashSet<string> exts)
    {
        if (depth > 4 || !Directory.Exists(dir)) return;
        foreach (var f in SafeFiles(dir, "*"))
            if (exts.Contains(Path.GetExtension(f).ToLowerInvariant()))
                ClassifyName(Path.GetFileName(f), f, "Arquivos do usuário");
        foreach (var d in SafeDirs(dir)) Walk(d, depth + 1, exts);
    }

    // ---------- 5. processos e módulos ----------
    void ScanProcesses()
    {
        foreach (var p in Process.GetProcesses())
        {
            string title = "";
            try { title = p.MainWindowTitle; } catch { }
            var key = $"{p.ProcessName} {title}";
            ClassifyName(key, $"Processo em execução: {p.ProcessName} (PID {p.Id})", "Processos");
        }

        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        foreach (var name in new[] { "gta_sa", "samp" })
            foreach (var p in Process.GetProcessesByName(name))
            {
                try
                {
                    foreach (ProcessModule m in p.Modules)
                    {
                        var path = m.FileName ?? "";
                        var mn = m.ModuleName ?? "";
                        var tool = Rules.MatchTool(mn + " " + path);
                        if (tool != null) { Add("FORTE", "Módulos", $"{name}.exe carregou {path} (assinatura \"{tool}\")"); continue; }
                        bool inWin = path.StartsWith(win, StringComparison.OrdinalIgnoreCase);
                        bool inGta = GtaDir != "" && path.StartsWith(GtaDir, StringComparison.OrdinalIgnoreCase);
                        if (!inWin && !inGta) Add("SUSPEITO", "Módulos", $"{name}.exe carregou módulo de fora do Windows/GTA: {path}");
                        else if (inGta && mn.EndsWith(".asi", StringComparison.OrdinalIgnoreCase) && !Rules.Allowed.Contains(mn))
                            Add("ATENCAO", "Módulos", $"Plugin .asi carregado: {mn}");
                    }
                }
                catch (Exception ex) { Add("ATENCAO", "Módulos", $"Não foi possível listar módulos de {name}.exe: {ex.Message}"); }
            }
    }

    // ---------- 6. memória ----------
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, UIntPtr addr, byte[] buf, UIntPtr size, out UIntPtr read);
    [DllImport("kernel32.dll")] static extern UIntPtr VirtualQueryEx(IntPtr h, UIntPtr addr, out MBI mbi, UIntPtr len);

    [StructLayout(LayoutKind.Sequential)]
    struct MBI
    {
        public UIntPtr BaseAddress, AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public UIntPtr RegionSize;
        public uint State, Protect, Type;
    }

    void ScanMemory()
    {
        var procs = Process.GetProcessesByName("gta_sa");
        if (procs.Length == 0)
        {
            Add("ATENCAO", "Memória", "gta_sa.exe fechado: a memória NÃO foi verificada. Peça ao jogador para abrir o jogo e refazer o scan.");
            return;
        }

        var all = Rules.Tools.Concat(Rules.Generic).ToArray();
        var pats = all.Select(s =>
        {
            var l = s.ToLowerInvariant();
            return (Name: s, Ascii: Encoding.ASCII.GetBytes(l), Wide: Encoding.Unicode.GetBytes(l));
        }).ToArray();

        var p = procs[0];
        var h = OpenProcess(0x0410, false, p.Id); // QUERY_INFORMATION | VM_READ
        if (h == IntPtr.Zero) { Add("ATENCAO", "Memória", "Sem permissão para ler o gta_sa.exe (execute como administrador)."); return; }

        var counts = new Dictionary<string, int>();
        const int Chunk = 4 * 1024 * 1024, Overlap = 64;
        var buf = new byte[Chunk + Overlap];
        ulong addr = 0;
        long scanned = 0;
        int mbiSize = Marshal.SizeOf<MBI>();

        try
        {
            while (VirtualQueryEx(h, (UIntPtr)addr, out var mbi, (UIntPtr)mbiSize) != UIntPtr.Zero)
            {
                ulong b = (ulong)mbi.BaseAddress, size = (ulong)mbi.RegionSize;
                ulong next = b + size;
                if (next <= addr) break;
                addr = next;

                bool readable = mbi.State == 0x1000 && mbi.Protect != 0 && (mbi.Protect & 0x101) == 0;
                if (readable && size <= 512UL * 1024 * 1024)
                {
                    for (ulong off = 0; off < size; off += Chunk)
                    {
                        int want = (int)Math.Min((ulong)(Chunk + Overlap), size - off);
                        if (!ReadProcessMemory(h, (UIntPtr)(b + off), buf, (UIntPtr)want, out var rd) && (ulong)rd == 0) continue;
                        int n = (int)(ulong)rd;
                        scanned += n;
                        for (int i = 0; i < n; i++) { var c = buf[i]; if (c >= 'A' && c <= 'Z') buf[i] = (byte)(c + 32); }
                        var span = new ReadOnlySpan<byte>(buf, 0, n);
                        foreach (var pt in pats)
                        {
                            int c1 = CountIn(span, pt.Ascii), c2 = CountIn(span, pt.Wide);
                            if (c1 + c2 > 0) counts[pt.Name] = counts.GetValueOrDefault(pt.Name) + c1 + c2;
                        }
                    }
                }
                if (addr > 0xFFFFFFFFUL) break;
            }
        }
        finally { CloseHandle(h); }

        Add("INFO", "Memória", $"gta_sa.exe (PID {p.Id}): {scanned / (1024 * 1024)} MB analisados.");
        foreach (var kv in counts)
        {
            if (Array.IndexOf(Rules.Tools, kv.Key) >= 0)
                Add("FORTE", "Memória", $"Assinatura de cheat \"{kv.Key}\" na memória do gta_sa.exe ({kv.Value} ocorrências).");
            else
                Add("ATENCAO", "Memória", $"Termo \"{kv.Key}\" na memória do gta_sa.exe ({kv.Value} ocorrências). Pode ser só texto de chat: confira.");
        }
    }

    static int CountIn(ReadOnlySpan<byte> data, byte[] pat)
    {
        int count = 0, pos = 0;
        while (pos <= data.Length - pat.Length)
        {
            int i = data.Slice(pos).IndexOf(pat);
            if (i < 0) break;
            count++;
            pos += i + pat.Length;
        }
        return count;
    }

    // ---------- 7. registro ----------
    void ScanRegistry()
    {
        // UserAssist (nomes em ROT13)
        using (var ua = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"))
            if (ua != null)
                foreach (var g in ua.GetSubKeyNames())
                {
                    using var c = ua.OpenSubKey(g + @"\Count");
                    if (c == null) continue;
                    foreach (var v in c.GetValueNames())
                        ClassifyName(Rot13(v), "UserAssist: " + Rot13(v), "Registro");
                }

        DumpValues(Registry.CurrentUser, @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", "MuiCache");
        DumpValues(Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "AppCompat");
        DumpValues(Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", "AppCompat");

        // BAM: execuções recentes por usuário
        using var bam = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings");
        if (bam != null)
            foreach (var sid in bam.GetSubKeyNames()) DumpValues(bam, sid, "BAM");
    }

    void DumpValues(RegistryKey root, string path, string label)
    {
        try
        {
            using var k = root.OpenSubKey(path);
            if (k == null) return;
            foreach (var v in k.GetValueNames()) ClassifyName(v, $"{label}: {v}", "Registro");
        }
        catch { }
    }

    // ---------- 8. Prefetch ----------
    void ScanPrefetch()
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        if (!Directory.Exists(dir)) { Add("ATENCAO", "Prefetch", "Pasta Prefetch inexistente (desativado ou apagado)."); return; }
        var files = SafeFiles(dir, "*.pf").ToList();
        if (files.Count < 10) Add("ATENCAO", "Prefetch", $"Prefetch quase vazio ({files.Count} arquivos): pode ter sido limpo.");
        foreach (var f in files)
        {
            var info = new FileInfo(f);
            ClassifyName(info.Name, $"Prefetch: {info.Name} (último uso {info.LastWriteTime:dd/MM/yyyy HH:mm})", "Prefetch");
        }
    }

    // ---------- 9. ocultação ----------
    void ScanHiding()
    {
        foreach (var svc in new[] { "DPS", "PcaSvc", "SysMain", "EventLog", "bam" })
        {
            try
            {
                using var s = new ServiceController(svc);
                if (s.Status != ServiceControllerStatus.Running)
                    Add("SUSPEITO", "Ocultação", $"Serviço {svc} está {s.Status} (usado para registrar execuções).");
            }
            catch { }
        }

        CheckLogClear("Security", 1102);
        CheckLogClear("System", 104);

        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
            var info = $"{k?.GetValue("SystemManufacturer")} {k?.GetValue("SystemProductName")}".ToLowerInvariant();
            foreach (var vm in new[] { "vmware", "virtualbox", "qemu", "innotek", "virtual machine", "kvm" })
                if (info.Contains(vm)) { Add("SUSPEITO", "Ocultação", $"Máquina virtual detectada: {info.Trim()}"); break; }
        }
        catch { }

        var up = TimeSpan.FromMilliseconds(Environment.TickCount64);
        Add("INFO", "Sistema", $"Windows ligado há {(int)up.TotalHours}h{up.Minutes:00}. PC: {Environment.MachineName}, usuário: {Environment.UserName}.");
    }

    void CheckLogClear(string log, int id)
    {
        try
        {
            var q = new EventLogQuery(log, PathType.LogName, $"*[System[(EventID={id})]]");
            using var r = new EventLogReader(q);
            for (var e = r.ReadEvent(); e != null; e = r.ReadEvent())
                if (e.TimeCreated is DateTime t && t > DateTime.Now.AddDays(-30))
                    Add("SUSPEITO", "Ocultação", $"Log de eventos '{log}' foi limpo em {t:dd/MM/yyyy HH:mm}.");
        }
        catch { }
    }

    // ---------- utilidades ----------
    void ClassifyName(string nameForMatch, string display, string cat)
    {
        var tool = Rules.MatchTool(nameForMatch);
        if (tool != null) { Add("FORTE", cat, $"{display} (assinatura \"{tool}\")"); return; }
        var gen = Rules.MatchGeneric(nameForMatch);
        if (gen != null) { Add("SUSPEITO", cat, $"{display} (termo \"{gen}\")"); return; }
        var weak = Rules.MatchWeak(nameForMatch);
        if (weak != null) Add("SUSPEITO", cat, $"{display} (ferramenta \"{weak}\")");
    }

    static List<string> ScanBytes(byte[] data, string[] patterns)
    {
        var lower = (byte[])data.Clone();
        for (int i = 0; i < lower.Length; i++) { var c = lower[i]; if (c >= 'A' && c <= 'Z') lower[i] = (byte)(c + 32); }
        var hits = new List<string>();
        foreach (var s in patterns)
        {
            var l = s.ToLowerInvariant();
            if (CountIn(lower, Encoding.ASCII.GetBytes(l)) > 0 || CountIn(lower, Encoding.Unicode.GetBytes(l)) > 0) hits.Add(s);
        }
        return hits;
    }

    static bool IsPe(string path)
    {
        try
        {
            using var fs = File.OpenRead(path);
            return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z';
        }
        catch { return false; }
    }

    public static string Sha256(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    static string Rot13(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
        {
            if (c >= 'a' && c <= 'z') sb.Append((char)((c - 'a' + 13) % 26 + 'a'));
            else if (c >= 'A' && c <= 'Z') sb.Append((char)((c - 'A' + 13) % 26 + 'A'));
            else sb.Append(c);
        }
        return sb.ToString();
    }

    static IEnumerable<string> SafeFiles(string dir, string pattern)
    {
        try { return Directory.EnumerateFiles(dir, pattern).ToList(); } catch { return Array.Empty<string>(); }
    }

    static IEnumerable<string> SafeDirs(string dir)
    {
        try { return Directory.EnumerateDirectories(dir).ToList(); } catch { return Array.Empty<string>(); }
    }
}
