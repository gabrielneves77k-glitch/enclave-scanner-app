namespace EnclaveScanner;

/// <summary>Todas as regras de detecção ficam aqui. Edite as listas para ampliar.</summary>
static class Rules
{
    // URL do seu Cloudflare Worker que recebe o relatório (deixe vazio para só salvar no Desktop).
    public const string WorkerUrl = "https://encalve-scanner.gabrielneves77k.workers.dev/report";

    // Nomes de ferramentas de cheat/injeção: achado = evidência forte.
    public static readonly string[] Tools =
    {
        "nextcord", "sobeit", "rakbot", "raksamp", "extremeinjector", "extreme injector",
        "xenos injector", "ghinjector", "dllinjector", "sampcheat", "samp cheat", "sampmenu"
    };

    // Termos genéricos: em nome de arquivo/processo = suspeito; na memória = atenção (pode ser texto de chat).
    public static readonly string[] Generic =
    {
        "aimbot", "wallhack", "triggerbot", "silentaim", "silent aim", "speedhack", "autoaim", "norecoil"
    };

    // Ferramentas dual-use (nome de arquivo, processo, registro). Não entram na varredura de memória.
    public static readonly string[] Weak =
    {
        "cheatengine", "cheat engine", "processhacker", "process hacker", "autohotkey",
        "injector", "x64dbg", "ollydbg", "sampfuncs", "dumper"
    };

    // Extensões de scripts/plugins que merecem atenção dentro da pasta do GTA.
    public static readonly string[] PluginExt = { ".asi", ".cleo", ".cs", ".lua", ".sf" };

    // Arquivos permitidos pelo servidor (nome em minúsculas). Acrescente os mods liberados.
    public static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase)
    {
        "modloader.asi", "vorbisfile.dll", "vorbis.dll", "vorbishooked.dll", "ogg.dll",
        "binkw32.dll", "eax.dll", "mss32.dll", "samp.dll", "d3d9.dll"
    };

    // Hashes SHA-256 oficiais (nome do arquivo em minúsculas -> hash). Preencha para detectar arquivos modificados.
    public static readonly Dictionary<string, string> KnownHashes = new();

    // Extensões que não deveriam conter um executável (renomeação para esconder).
    public static readonly string[] DisguiseExt =
        { ".txt", ".png", ".jpg", ".jpeg", ".dat", ".ini", ".cfg", ".bin", ".tmp", ".log", ".bmp" };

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
