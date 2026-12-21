namespace EnclaveScanner;

/// <summary>Regras de detecção do scanner. A lista de arquivos permitidos fica no painel (Worker).</summary>
static class Rules
{
    // Endereço do Worker que recebe o relatório (termina com /report). Vazio = só salva no Desktop.
    public const string WorkerUrl = "https://encalve-scanner.gabrielneves77k.workers.dev/report";

    // Ferramentas de cheat/injeção conhecidas: achado = evidência forte.
    public static readonly string[] Tools =
    {
        "nextcord", "sobeit", "s0beit", "rakbot", "raksamp", "extremeinjector", "extreme injector",
        "xenos injector", "ghinjector", "dllinjector", "sampcheat", "samp cheat", "blasthack", "cheat engine", "cheatengine"
    };

    // Termos genéricos: em nome de arquivo/processo = suspeito; na memória = atenção (pode ser texto de chat).
    public static readonly string[] Generic =
    {
        "aimbot", "aimhack", "wallhack", "triggerbot", "silentaim", "silent aim", "speedhack", "autoaim",
        "norecoil", "no recoil", "rapid fire", "rapidfire", "fly hack", "flyhack", "teleport hack",
        "weapon hack", "god mode", "godmode", "auto cbug", "infinite run", "air walk", "car fly"
    };

    // Ferramentas dual-use (nome de arquivo, processo, registro). Não entram na varredura de memória.
    public static readonly string[] Weak =
    {
        "processhacker", "process hacker", "autohotkey", "injector", "x64dbg", "ollydbg", "dumper"
    };

    // Programas que só dão atenção quando estão EM EXECUÇÃO durante a SS.
    public static readonly string[] Plugins = { ".asi", ".cleo", ".cs", ".lua", ".sf" };

    // Módulos/plugins permitidos (nome em minúsculas) para a checagem de módulos carregados.
    public static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase)
    {
        "modloader.asi", "moonloader.asi", "cleo.asi", "sampfuncs.asi", "sampvoice.asi", "silentpatchsa.asi",
        "crashes.asi", "booster.asi", "colormod.asi", "fastload.asi", "fpsboost.asi", "limitpeds.asi",
        "optimizednametags.asi", "realskybox.sa.asi", "framerateVigilante.sa.asi", "rundll32exefix.asi",
        "fix.black_roads.asi", "refreshratefixbydarkp1xel32.asi"
    };

    // Hashes SHA-256 oficiais (nome em minúsculas -> hash). Opcional: o painel já confere o CRC32 dos permitidos.
    public static readonly Dictionary<string, string> KnownHashes = new();

    // Extensões que não deveriam conter um executável (renomeação para esconder).
    public static readonly string[] DisguiseExt =
        { ".txt", ".png", ".jpg", ".jpeg", ".dat", ".ini", ".cfg", ".bin", ".tmp", ".log", ".bmp" };

    // Extensões cujo CRC32 é calculado no inventário (o painel compara com a pasta permitida).
    public static readonly HashSet<string> CrcExt = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".asi", ".cleo", ".cs", ".lua", ".sf", ".bat", ".sh", ".luac", ".sa" };

    public static string? MatchTool(string s) => Find(s, Tools);
    public static string? MatchGeneric(string s) => Find(s, Generic);
    public static string? MatchWeak(string s) => Find(s, Weak);

    static string? Find(string s, string[] list)
    {
        var l = s.ToLowerInvariant();
        foreach (var k in list) if (l.Contains(k)) return k;
        return null;
    }
}
