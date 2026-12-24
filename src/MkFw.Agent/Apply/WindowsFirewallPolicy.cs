using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace MkFw.Agent.Apply;

/// <summary>Файрвол Windows: выключить локальной политикой и вернуть как было (ADR-0008).</summary>
public interface IWindowsFirewallPolicy
{
    void TurnOff();

    void Restore();
}

/// <summary>
/// Локальная политика (PolicyStore=localhost), то же, что <c>Set-NetFirewallProfile -PolicyStore localhost</c>.
/// Доменная политика сильнее: если она держит файрвол включённым, он останется включён — это видно в снимке профилей.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsFirewallPolicy(string dataDir) : IWindowsFirewallPolicy
{
    private const ushort Off = 0;
    private const ushort NotConfigured = 2;

    private string StatePath => Path.Combine(dataDir, "windows-firewall.json");

    public void TurnOff()
    {
        var now = Read();
        if (now.Count == 0)
        {
            throw new InvalidOperationException("профили файрвола в локальной политике не найдены");
        }

        // прежнее состояние — до первой правки и только один раз
        if (!File.Exists(StatePath))
        {
            Directory.CreateDirectory(dataDir);
            var tmp = StatePath + ".tmp";
            File.WriteAllText(tmp, AgentJson.SerializeDetail(now.ToDictionary(
                p => p.Key, p => (string?)p.Value.ToString(CultureInfo.InvariantCulture))));
            File.Move(tmp, StatePath);
        }

        if (now.Values.All(v => v == Off))
        {
            Refresh(); // прошлый запуск мог записать, но не обновить
            return;
        }

        Write(_ => Off);
    }

    public void Restore()
    {
        if (!File.Exists(StatePath))
        {
            return;
        }

        var before = System.Text.Json.JsonSerializer.Deserialize(
            File.ReadAllText(StatePath), AgentJson.TypeInfo<Dictionary<string, string?>>(AgentJson.Detail)) ?? [];
        Write(name => before.TryGetValue(name, out var v)
                      && ushort.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
            ? n
            : NotConfigured);
        File.Delete(StatePath);
    }

    private static Dictionary<string, ushort> Read()
    {
        var map = new Dictionary<string, ushort>(StringComparer.Ordinal);
        using var searcher = Searcher();
        foreach (var o in searcher.Get())
        {
            using (o)
            {
                map[o["Name"]?.ToString() ?? ""] = Convert.ToUInt16(o["Enabled"], CultureInfo.InvariantCulture);
            }
        }

        return map;
    }

    private static void Write(Func<string, ushort> valueFor)
    {
        using var searcher = Searcher();
        foreach (var o in searcher.Get())
        {
            using var profile = (ManagementObject)o;
            profile["Enabled"] = valueFor(profile["Name"]?.ToString() ?? "");
            profile.Put(new PutOptions { Context = LocalPolicy() });
        }

        Refresh();
    }

    private static void Refresh()
    {
        if (!RefreshPolicyEx(true, 1))
        {
            throw new InvalidOperationException("политика записана, но не обновлена: ошибка " + Marshal.GetLastPInvokeError());
        }
    }

    private static ManagementObjectSearcher Searcher() =>
        new(new ManagementScope(@"root\StandardCimv2"),
            new ObjectQuery("SELECT * FROM MSFT_NetFirewallProfile"),
            new System.Management.EnumerationOptions { Context = LocalPolicy() });

    private static ManagementNamedValueCollection LocalPolicy() => new() { { "PolicyStore", "localhost" } };

    [LibraryImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RefreshPolicyEx([MarshalAs(UnmanagedType.Bool)] bool machine, uint options);
}