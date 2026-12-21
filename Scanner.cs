using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

namespace EnclaveScanner;

record Finding(string Level, string Category, string Detail, string Path = "", int Install = -1);
record Install(int Id, string Name, string Path, bool Running);
record InvItem(int I, string P, long S, long M, string C);
record ExecItem(string Source, string Path, long When);
record DelItem(string Name, string Reason, long When, string Drive);
record RecItem(string Path, long Size, long When);

sealed class Scanner
{
    public Action<int, string> Progress = (_, _) => { };
    public Action<Finding> Found = _ => { };
    public Func<string?> AskFolder = () => null;
    public readonly List<Finding> Findings = new();
    public readonly List<Install> Installs = new();
    public readonly List<InvItem> Inventory = new();
    public readonly List<ExecItem> Execs = new();
    public readonly List<DelItem> Deleted = new();
    public readonly List<RecItem> Recycle = new();
    public string OwnHash = "";

    void Add(string level, string cat, string detail, string path = "", int inst = -1)
    {
        var f = new Finding(level, cat, detail, path, inst);
        lock (Findings) Findings.Add(f);
        Found(f);
    }

    public void Run()
    {
        var steps = new (string Name, Action Do)[]
        {
            ("Procurando todas as pastas do GTA", FindInstalls),
            ("Inventariando arquivos de cada GTA", ScanInstalls),
            ("Varrendo Downloads, Desktop e Lixeira", ScanUserFolders),
            ("Analisando processos e módulos", ScanProcesses),
            ("Varrendo a memória do gta_sa.exe", ScanMemory),
            ("Analisando o registro do Windows", ScanRegistry),
            ("Analisando Prefetch", ScanPrefetch),
            ("Lendo o histórico de arquivos apagados", ScanUsn),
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

    // ---------- 1. todas as instalações do GTA ----------
    void AddInstall(string dir)
    {
        try { dir = Path.GetFullPath(dir).TrimEnd('\\'); } catch { return; }
        if (Installs.Any(x => x.Path.Equals(dir, StringComparison.OrdinalIgnoreCase))) return;
        bool running = false;
        foreach (var p in Process.GetProcessesByName("gta_sa"))
            try { if (string.Equals(Path.GetDirectoryName(p.MainModule!.FileName), dir, StringComparison.OrdinalIgnoreCase)) running = true; } catch { }
        var name = new DirectoryInfo(dir).Name;
        Installs.Add(new Install(Installs.Count, name, dir, running));
    }

    static bool IsGtaDir(string d) =>
        File.Exists(Path.Combine(d, "gta_sa.exe")) || File.Exists(Path.Combine(d, "samp.dll")) || File.Exists(Path.Combine(d, "samp.exe"));

    void FindInstalls()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\SAMP");
            if (k?.GetValue("gta_sa_exe") is string exe && File.Exists(exe)) AddInstall(Path.GetDirectoryName(exe)!);
        }
        catch { }
        foreach (var p in Process.GetProcessesByName("gta_sa"))
            try { AddInstall(Path.GetDirectoryName(p.MainModule!.FileName)!); } catch { }

        var skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "Windows", "$Recycle.Bin", "System Volume Information", "Windows.old", "WindowsApps", "node_modules", ".git", "WinSxS", "Recovery", "$WinREAgent" };
        var sw = Stopwatch.StartNew();
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
            Search(drive.RootDirectory.FullName, 0, 6, skip, sw);
        }

        if (Installs.Count == 0)
        {
            var picked = AskFolder();
            if (!string.IsNullOrEmpty(picked) && Directory.Exists(picked)) AddInstall(picked);
        }
        if (Installs.Count == 0) Add("ATENCAO", "GTA", "Nenhuma pasta do GTA San Andreas encontrada.");
        foreach (var i in Installs) Add("INFO", "GTA", $"GTA #{i.Id + 1}: {i.Name} ({i.Path}){(i.Running ? " [em execução]" : "")}", i.Path, i.Id);
    }

    void Search(string dir, int depth, int max, HashSet<string> skip, Stopwatch sw)
    {
        if (depth > max || sw.Elapsed.TotalSeconds > 120) return;
        if (IsGtaDir(dir)) { AddInstall(dir); return; }
        foreach (var d in SafeDirs(dir))
        {
            if (skip.Contains(Path.GetFileName(d))) continue;
            Search(d, depth + 1, max, skip, sw);
        }
    }

    // ---------- 2. inventário e verificação de cada GTA ----------
    void ScanInstalls()
    {
        var contentExt = new HashSet<string> { ".asi", ".cleo", ".cs", ".dll", ".exe", ".lua", ".sf" };
        var opt = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };

        foreach (var inst in Installs)
        {
            Progress(15 + inst.Id * 20 / Math.Max(1, Installs.Count), $"Inventariando GTA {inst.Id + 1}/{Installs.Count}: {inst.Name}");
            foreach (var name in new[] { "gta_sa.exe", "samp.dll", "samp.exe" })
            {
                var pth = Path.Combine(inst.Path, name);
                if (!File.Exists(pth)) { Add("ATENCAO", "Integridade", $"{name} não existe nesta pasta.", pth, inst.Id); continue; }
                var h = Sha256(pth);
                if (Rules.KnownHashes.TryGetValue(name, out var good) && !good.Equals(h, StringComparison.OrdinalIgnoreCase))
                    Add("FORTE", "Integridade", $"{name} foi modificado (SHA-256 {h}).", pth, inst.Id);
            }

            foreach (var file in Directory.EnumerateFiles(inst.Path, "*", opt))
            {
                try
                {
                    var fi = new FileInfo(file);
                    var ext = fi.Extension.ToLowerInvariant();
                    var rel = Path.GetRelativePath(inst.Path, file).Replace('\\', '/');
                    string crc = "";
                    if (Rules.CrcExt.Contains(ext) && fi.Length < 80L * 1024 * 1024) crc = Crc32File(file);
                    Inventory.Add(new InvItem(inst.Id, rel, fi.Length, new DateTimeOffset(fi.LastWriteTime).ToUnixTimeSeconds(), crc));

                    if ((fi.Attributes & FileAttributes.Hidden) != 0 && ext is ".exe" or ".dll" or ".asi")
                        Add("ATENCAO", "Pasta do GTA", $"Executável oculto: {rel}", file, inst.Id);
                    if (Array.IndexOf(Rules.DisguiseExt, ext) >= 0 && IsPe(file))
                        Add("FORTE", "Pasta do GTA", $"Executável disfarçado como {ext}: {rel}", file, inst.Id);
                    if (contentExt.Contains(ext) && fi.Length < 40L * 1024 * 1024)
                        foreach (var h in ScanBytes(File.ReadAllBytes(file), Rules.Tools))
                            Add("FORTE", "Pasta do GTA", $"Assinatura \"{h}\" dentro de {rel}", file, inst.Id);
                }
                catch { }
            }
        }
    }

    // ---------- 3. pastas do usuário e lixeira ----------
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

        foreach (var dir in SafeDirs(@"C:\$Recycle.Bin"))
            foreach (var f in SafeFiles(dir, "$I*"))
                try
                {
                    var b = File.ReadAllBytes(f);
                    if (b.Length < 30) continue;
                    bool v2 = BitConverter.ToInt64(b, 0) == 2;
                    long size = BitConverter.ToInt64(b, 8);
                    long ft = BitConverter.ToInt64(b, 16);
                    int start = v2 ? 28 : 24;
                    var path = Encoding.Unicode.GetString(b, start, b.Length - start).TrimEnd('\0');
                    long when = ft > 0 ? new DateTimeOffset(DateTime.FromFileTimeUtc(ft)).ToUnixTimeSeconds() : 0;
                    Recycle.Add(new RecItem(path, size, when));
                    ClassifyName(Path.GetFileName(path), "Lixeira: " + path, "Lixeira");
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

    // ---------- 4. processos e módulos ----------
    void ScanProcesses()
    {
        foreach (var p in Process.GetProcesses())
        {
            string title = "";
            try { title = p.MainWindowTitle; } catch { }
            ClassifyName($"{p.ProcessName} {title}", $"Processo em execução: {p.ProcessName} (PID {p.Id})", "Processos");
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
                        if (tool != null) { Add("FORTE", "Módulos", $"{name}.exe carregou {path} (assinatura \"{tool}\")", path); continue; }
                        bool inWin = path.StartsWith(win, StringComparison.OrdinalIgnoreCase);
                        bool inGta = Installs.Any(i => path.StartsWith(i.Path, StringComparison.OrdinalIgnoreCase));
                        if (!inWin && !inGta) Add("SUSPEITO", "Módulos", $"{name}.exe carregou módulo de fora do Windows/GTA: {path}", path);
                        else if (inGta && mn.EndsWith(".asi", StringComparison.OrdinalIgnoreCase) && !Rules.Allowed.Contains(mn))
                            Add("ATENCAO", "Módulos", $"Plugin .asi carregado fora da lista: {mn}", path);
                    }
                }
                catch (Exception ex) { Add("ATENCAO", "Módulos", $"Não foi possível listar módulos de {name}.exe: {ex.Message}"); }
            }
    }

    // ---------- 5. memória ----------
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
        var h = OpenProcess(0x0410, false, p.Id);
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

    // ---------- 6. registro (execuções) ----------
    void ScanRegistry()
    {
        using (var ua = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"))
            if (ua != null)
                foreach (var g in ua.GetSubKeyNames())
                {
                    using var c = ua.OpenSubKey(g + @"\Count");
                    if (c == null) continue;
                    foreach (var v in c.GetValueNames())
                    {
                        var name = Rot13(v);
                        long when = 0;
                        try
                        {
                            if (c.GetValue(v) is byte[] bytes && bytes.Length >= 68)
                            {
                                long ft = BitConverter.ToInt64(bytes, 60);
                                if (ft > 0) when = new DateTimeOffset(DateTime.FromFileTimeUtc(ft)).ToUnixTimeSeconds();
                            }
                        }
                        catch { }
                        Execs.Add(new ExecItem("UserAssist", name, when));
                        ClassifyName(name, "UserAssist: " + name, "Registro");
                    }
                }

        DumpValues(Registry.CurrentUser, @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", "MuiCache");
        DumpValues(Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "AppCompat");
        DumpValues(Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", "AppCompat");

        using var bam = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings");
        if (bam != null)
            foreach (var sid in bam.GetSubKeyNames())
            {
                using var k = bam.OpenSubKey(sid);
                if (k == null) continue;
                foreach (var v in k.GetValueNames())
                {
                    if (!v.Contains('\\')) continue;
                    long when = 0;
                    try
                    {
                        if (k.GetValue(v) is byte[] b && b.Length >= 8)
                        {
                            long ft = BitConverter.ToInt64(b, 0);
                            if (ft > 0) when = new DateTimeOffset(DateTime.FromFileTimeUtc(ft)).ToUnixTimeSeconds();
                        }
                    }
                    catch { }
                    Execs.Add(new ExecItem("BAM", v, when));
                    ClassifyName(v, "BAM: " + v, "Registro");
                }
            }
    }

    void DumpValues(RegistryKey root, string path, string label)
    {
        try
        {
            using var k = root.OpenSubKey(path);
            if (k == null) return;
            foreach (var v in k.GetValueNames())
            {
                if (!v.Contains('\\') && !v.Contains('.')) continue;
                Execs.Add(new ExecItem(label, v, 0));
                ClassifyName(v, $"{label}: {v}", "Registro");
            }
        }
        catch { }
    }

    // ---------- 7. Prefetch ----------
    void ScanPrefetch()
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        if (!Directory.Exists(dir)) { Add("ATENCAO", "Prefetch", "Pasta Prefetch inexistente (desativado ou apagado)."); return; }
        var files = SafeFiles(dir, "*.pf").ToList();
        if (files.Count < 10) Add("ATENCAO", "Prefetch", $"Prefetch quase vazio ({files.Count} arquivos): pode ter sido limpo.");
        foreach (var f in files)
        {
            var info = new FileInfo(f);
            Execs.Add(new ExecItem("Prefetch", info.Name, new DateTimeOffset(info.LastWriteTime).ToUnixTimeSeconds()));
            ClassifyName(info.Name, $"Prefetch: {info.Name} (último uso {info.LastWriteTime:dd/MM/yyyy HH:mm})", "Prefetch");
        }
    }

    // ---------- 8. histórico de apagados (USN Journal) ----------
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr inBuf, int inSize, IntPtr outBuf, int outSize, out int ret, IntPtr ov);

    [StructLayout(LayoutKind.Sequential)]
    struct USN_JOURNAL_DATA { public ulong UsnJournalID; public long FirstUsn, NextUsn, LowestValidUsn, MaxUsn; public ulong MaximumSize, AllocationDelta; }
    [StructLayout(LayoutKind.Sequential)]
    struct READ_USN { public long StartUsn; public uint ReasonMask, ReturnOnlyOnClose; public ulong Timeout, BytesToWaitFor, UsnJournalID; }

    void ScanUsn()
    {
        var wanted = new HashSet<string> { ".exe", ".dll", ".asi", ".cleo", ".cs", ".lua", ".sf", ".ahk", ".bat", ".zip", ".rar", ".7z", ".sys" };
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
            var letter = drive.Name.Substring(0, 2);
            var h = CreateFile(@"\\.\" + letter, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == new IntPtr(-1)) continue;
            IntPtr q = Marshal.AllocHGlobal(Marshal.SizeOf<USN_JOURNAL_DATA>());
            IntPtr rq = Marshal.AllocHGlobal(Marshal.SizeOf<READ_USN>());
            const int BufSize = 1 << 20;
            IntPtr buf = Marshal.AllocHGlobal(BufSize);
            try
            {
                if (!DeviceIoControl(h, 0x000900f4, IntPtr.Zero, 0, q, Marshal.SizeOf<USN_JOURNAL_DATA>(), out _, IntPtr.Zero)) continue;
                var jd = Marshal.PtrToStructure<USN_JOURNAL_DATA>(q);
                var read = new READ_USN { StartUsn = jd.FirstUsn, ReasonMask = 0xFFFFFFFF, UsnJournalID = jd.UsnJournalID };
                while (true)
                {
                    Marshal.StructureToPtr(read, rq, false);
                    if (!DeviceIoControl(h, 0x000900bb, rq, Marshal.SizeOf<READ_USN>(), buf, BufSize, out int ret, IntPtr.Zero) || ret <= 8) break;
                    long nextUsn = Marshal.ReadInt64(buf);
                    int off = 8;
                    while (off < ret)
                    {
                        int len = Marshal.ReadInt32(buf, off);
                        if (len <= 0) break;
                        uint reason = (uint)Marshal.ReadInt32(buf, off + 40);
                        long ts = Marshal.ReadInt64(buf, off + 32);
                        int nlen = Marshal.ReadInt16(buf, off + 56), noff = Marshal.ReadInt16(buf, off + 58);
                        var fname = Marshal.PtrToStringUni(buf + off + noff, nlen / 2) ?? "";
                        bool del = (reason & 0x200) != 0, ren = (reason & 0x1000) != 0;
                        if ((del || ren) && (wanted.Contains(Path.GetExtension(fname).ToLowerInvariant()) || Rules.MatchTool(fname) != null || Rules.MatchGeneric(fname) != null))
                        {
                            long when = ts > 0 ? new DateTimeOffset(DateTime.FromFileTimeUtc(ts)).ToUnixTimeSeconds() : 0;
                            Deleted.Add(new DelItem(fname, del ? "apagado" : "renomeado", when, letter));
                        }
                        off += len;
                    }
                    if (nextUsn <= read.StartUsn) break;
                    read.StartUsn = nextUsn;
                }
            }
            catch { }
            finally { if (Deleted.Count > 4000) Deleted.RemoveRange(0, Deleted.Count - 4000); Marshal.FreeHGlobal(q); Marshal.FreeHGlobal(rq); Marshal.FreeHGlobal(buf); CloseHandle(h); }
        }
        if (Deleted.Count == 0) Add("ATENCAO", "Apagados", "Histórico de apagados (USN Journal) vazio ou indisponível: pode ter sido limpo.");
        else Add("INFO", "Apagados", $"{Deleted.Count} registros de arquivos apagados/renomeados lidos do USN Journal.");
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
        if (OwnHash != "") Add("INFO", "Scanner", $"Hash SHA-256 deste scanner: {OwnHash}");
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
        try { using var fs = File.OpenRead(path); return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z'; }
        catch { return false; }
    }

    public static string Sha256(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    static readonly uint[] CrcTable = MakeTable();
    static uint[] MakeTable()
    {
        var t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }

    static string Crc32File(string path)
    {
        uint crc = 0xFFFFFFFFu;
        var buf = new byte[1 << 20];
        using var fs = File.OpenRead(path);
        int n;
        while ((n = fs.Read(buf, 0, buf.Length)) > 0)
            for (int i = 0; i < n; i++) crc = CrcTable[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
        return (~crc).ToString("x8");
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
