using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Configuration;
using MkFw.Agent.Apply;
using MkFw.Agent.Configuration;
using MkFw.Agent.Monitoring;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;

namespace MkFw.Agent;

/// <summary>
/// <c>mkfw-agent selfcheck</c>: проверка опубликованного файла. Только чтение.
/// </summary>
public static class AgentSelfCheck
{
    /// <summary>Подмена проверки в тестах: имя пункта → результат.</summary>
    public static Func<string, CheckResult?>? TestOverride;

    public static int Run(string[] args)
    {
        var offline = args.Any(a => string.Equals(a, "--offline", StringComparison.OrdinalIgnoreCase));
        var results = new List<CheckResult>();
        results.Add(RunOne("json", CheckJsonRoundtrip));
        results.Add(RunOne("hashes", CheckHashes));
        results.Add(RunOne("tls", CheckTls));
        results.Add(RunOne("bind", CheckBind));

        if (!offline)
        {
            if (OperatingSystem.IsWindows())
            {
                results.Add(RunOne("com-firewall", CheckWindowsCom));
                results.Add(RunOne("wfp", CheckWfp));
                results.Add(RunOne("wmi-profile", CheckWmiProfile));
                results.Add(RunOne("wmi-rule", CheckWmiRule));
                results.Add(RunOne("ports", CheckWindowsPorts));
                results.Add(RunOne("etw", CheckEtw));
                results.Add(Skip("linux-firewalld", "пункт только для Linux"));
                results.Add(Skip("linux-nft", "пункт только для Linux"));
                results.Add(Skip("linux-ports", "пункт только для Linux"));
            }
            else if (OperatingSystem.IsLinux())
            {
                results.Add(Skip("com-firewall", "пункт только для Windows"));
                results.Add(Skip("wfp", "пункт только для Windows"));
                results.Add(Skip("wmi-profile", "пункт только для Windows"));
                results.Add(Skip("wmi-rule", "пункт только для Windows"));
                results.Add(Skip("ports", "пункт только для Windows"));
                results.Add(Skip("etw", "пункт только для Windows"));
                results.Add(RunOne("linux-firewalld", CheckLinuxFirewalld));
                results.Add(RunOne("linux-nft", CheckLinuxNft));
                results.Add(RunOne("linux-ports", CheckLinuxPorts));
            }
            else
            {
                results.Add(Skip("os", "неизвестная ОС"));
            }
        }

        var fail = false;
        foreach (var r in results)
        {
            Console.WriteLine($"{r.Status} {r.Name}: {r.Reason}");
            if (r.Status == "FAIL")
            {
                fail = true;
            }
        }

        return fail ? 1 : 0;
    }

    private static CheckResult RunOne(string name, Func<CheckResult> body)
    {
        var forced = TestOverride?.Invoke(name);
        if (forced is not null)
        {
            return forced;
        }

        try
        {
            return body();
        }
        catch (Exception ex)
        {
            return Fail(name, ex.GetType().Name + ": " + ex.Message);
        }
    }

    internal static CheckResult CheckJsonRoundtrip()
    {
        var seen = new HashSet<Type>();
        foreach (var sample in AgentJsonSamples.All())
        {
            var type = sample.GetType();
            seen.Add(type);
            var contracts = ContractsFor(type).ToList();
            if (contracts.Count == 0)
            {
                return Fail("json", "тип не в контексте: " + type.FullName);
            }

            foreach (var info in contracts)
            {
                var json = System.Text.Json.JsonSerializer.Serialize(sample, info);
                var back = System.Text.Json.JsonSerializer.Deserialize(json, info);
                if (json.Length <= 2 || back is null
                    || System.Text.Json.JsonSerializer.Serialize(back, info) != json)
                {
                    return Fail("json", "туда-обратно не совпало: " + type.Name);
                }
            }
        }

        var missed = AgentJson.RegisteredTypes.FirstOrDefault(t => !seen.Contains(t));
        if (missed is not null)
        {
            return Fail("json", "нет образца для типа: " + missed.FullName);
        }

        // разбор готового текста: круг «пусто → пусто» выше такую поломку не заметит
        var desired = AgentJson.DeserializeApi<DesiredStateDto>(
            """{"version":7,"hash":"h","rules":[{"kind":"host","direction":"In","family":"ipv4","action":"Block","protocol":"TCP","port":"22"}]}""");
        if (desired is not { Version: 7, Hash: "h", Rules.Count: 1 } || desired.Rules[0].Port != "22"
            || desired.Rules[0].Action != "Block")
        {
            return Fail("json", "desired state разобран неверно");
        }

        return Ok("json", "типов " + seen.Count);
    }

    private static IEnumerable<System.Text.Json.Serialization.Metadata.JsonTypeInfo> ContractsFor(Type type)
    {
        foreach (var opts in new[] { AgentJson.Api, AgentJson.Store, AgentJson.State, AgentJson.Hash, AgentJson.Detail, AgentJson.Config })
        {
            if (opts.TryGetTypeInfo(type, out var info))
            {
                yield return info;
            }
        }
    }

    internal static CheckResult CheckHashes()
    {
        foreach (var (name, actual, expected) in AgentHashBaselines.All())
        {
            if (!string.Equals(actual, expected, StringComparison.Ordinal))
            {
                return Fail("hashes", name + " ожидалось " + expected + " получено " + actual);
            }
        }

        return Ok("hashes", "эталоны 0.13.8 совпали");
    }

    internal static CheckResult CheckTls()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=mkfw-selfcheck", ecdsa, HashAlgorithmName.SHA256);
        var csr = req.CreateSigningRequestPem();
        if (string.IsNullOrWhiteSpace(csr) || !csr.Contains("BEGIN CERTIFICATE REQUEST", StringComparison.Ordinal))
        {
            return Fail("tls", "CSR пуст");
        }

        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var pem = cert.ExportCertificatePem();
        using var loaded = X509Certificate2.CreateFromPem(pem);
        if (loaded.Thumbprint != cert.Thumbprint)
        {
            return Fail("tls", "PEM не загрузился");
        }

        return Ok("tls", "ECDSA CSR + PEM");
    }

    internal static CheckResult CheckBind()
    {
        var json = """
            {
              "MkFwAgent": {
                "ServerUrl": "https://example.local:8444",
                "TrustCaPath": "ca.pem",
                "DataDir": "data",
                "CaFingerprintSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
              }
            }
            """;
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var cfg = new ConfigurationBuilder().AddJsonStream(stream).Build();
        // тем же путём, что Program.cs: Configure<T> + DI
        var services = new ServiceCollection();
        services.Configure<AgentOptions>(cfg.GetSection(AgentOptions.SectionName));
        using var provider = services.BuildServiceProvider();
        var opts = provider.GetRequiredService<Microsoft.Extensions.Options.IOptions<AgentOptions>>().Value;
        if (opts.ServerUrl != "https://example.local:8444"
            || opts.DataDir != "data"
            || opts.TrustCaPath != "ca.pem")
        {
            return Fail("bind", "поля AgentOptions не совпали");
        }

        return Ok("bind", "agent.json → AgentOptions");
    }

    private static CheckResult CheckWindowsCom()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Skip("com-firewall", "не Windows");
        }

        // те же вызовы, что в работе: полный снимок с профилями
        var payload = WindowsFirewallReader.Collect(null).Firewall;
        var rules = (payload.Rules ?? []).Where(r => r.ProfileOrZone != WindowsFirewallReader.WfpZone).ToList();
        var total = LegacyWindowsRules.CountAll();
        var profiles = payload.DetailJson?.Split("\"defaultInbound\"").Length - 1;
        if (profiles != 3 || total <= 0 || rules.Count != total)
        {
            return Fail("com-firewall", "профилей " + profiles + ", прочитано правил " + rules.Count + " из " + total);
        }

        var named = rules.Count(r => !string.IsNullOrWhiteSpace(r.Name));
        var ports = rules.Count(r => !string.IsNullOrWhiteSpace(r.LocalPorts));
        var known = rules.Count(r => r.Direction is "In" or "Out" && r.Action is "Allow" or "Block");
        return named == 0 || ports == 0 || known == 0
            ? Fail("com-firewall", "поля правил не читаются: имён " + named + ", портов " + ports + ", действий " + known)
            : Ok("com-firewall", "профилей 3, правил " + total + ", с именем " + named + ", с портами " + ports);
    }

    private static CheckResult CheckWfp()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Skip("wfp", "не Windows");
        }

        if (!Environment.IsPrivilegedProcess)
        {
            return Skip("wfp", "нужны права администратора");
        }

        var all = WfpPacketFilter.CountAll();
        return all > 0
            ? Ok("wfp", "фильтров " + all + ", своих " + new WfpPacketFilter().List().Count)
            : Fail("wfp", "фильтров 0");
    }

    private static CheckResult CheckWmiProfile()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Skip("wmi-profile", "не Windows");
        }

        var allow = WindowsFirewallReader.ProbeAllowLocalFirewallRules(null);
        return allow is null
            ? Fail("wmi-profile", "MSFT_NetFirewallProfile не читается")
            : Ok("wmi-profile", "локальные правила разрешены: " + (allow.Value ? "да" : "нет"));
    }

    private static CheckResult CheckWmiRule()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Skip("wmi-rule", "не Windows");
        }

        var n = WindowsFirewallReader.LoadGpoSources(null).Count;
        return n > 0 ? Ok("wmi-rule", "источников правил " + n) : Fail("wmi-rule", "MSFT_NetFirewallRule не читается");
    }

    private static CheckResult CheckWindowsPorts()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Skip("ports", "не Windows");
        }

        var ports = WindowsListeningPorts.Collect(null);
        if (ports.Count == 0)
        {
            return Fail("ports", "портов 0");
        }

        var withSvc = ports.Count(p => !string.IsNullOrWhiteSpace(p.Service));
        return withSvc == 0
            ? Fail("ports", "портов " + ports.Count + ", имена служб не определены")
            : Ok("ports", "портов " + ports.Count + ", со службой " + withSvc);
    }

    private static CheckResult CheckEtw()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Skip("etw", "не Windows");
        }

        // права проверяем заранее: под администратором любой сбой — поломка, а не «нет прав»
        if (!Environment.IsPrivilegedProcess)
        {
            return Skip("etw", "нужны права администратора");
        }

        const string session = "MkFw-SelfCheck-ETW";
        Microsoft.Diagnostics.Tracing.Session.TraceEventSession? s = null;
        try
        {
            s = new Microsoft.Diagnostics.Tracing.Session.TraceEventSession(session);
            s.EnableKernelProvider(Microsoft.Diagnostics.Tracing.Parsers.KernelTraceEventParser.Keywords.NetworkTCPIP);
            var got = 0;
            s.Source.Kernel.TcpIpConnect += _ => Interlocked.Increment(ref got);
            s.Source.Kernel.TcpIpAccept += _ => Interlocked.Increment(ref got);
            var loop = Task.Run(() => s.Source.Process());
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (Volatile.Read(ref got) == 0 && DateTime.UtcNow < deadline)
            {
                TouchLoopback();
                Thread.Sleep(50);
            }

            s.Source.StopProcessing();
            try { loop.Wait(TimeSpan.FromSeconds(2)); } catch { /* */ }

            if (got <= 0)
            {
                return Fail("etw", "событий 0 за 10 с");
            }

            return Ok("etw", "событий " + got);
        }
        finally
        {
            try { s?.Dispose(); } catch { /* */ }
        }
    }

    /// <summary>Соединение с самим собой, чтобы ETW было что показать.</summary>
    private static void TouchLoopback()
    {
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        using var client = new System.Net.Sockets.TcpClient();
        client.Connect((System.Net.IPEndPoint)listener.LocalEndpoint);
        using var accepted = listener.AcceptTcpClient();
    }

    private static CheckResult CheckLinuxFirewalld()
    {
        var snap = FirewalldDBusCollector.TryCollect(null);
        if (snap is null)
        {
            // firewalld работает, а D-Bus не прочитан — поломка, а не «пропущено»
            var (code, stdout, _) = ProcessRunner.Run("firewall-cmd", ["--state"], TimeSpan.FromSeconds(15));
            return code == 0 && stdout.Contains("running", StringComparison.Ordinal)
                ? Fail("linux-firewalld", "firewalld работает, но чтение по D-Bus не удалось")
                : Skip("linux-firewalld", "firewalld не запущен или не установлен");
        }

        var detail = snap.Firewall.DetailJson ?? "";
        return !detail.Contains("\"defaultZone\":\"", StringComparison.Ordinal)
            ? Fail("linux-firewalld", "нет зон")
            : Ok("linux-firewalld", "правил " + (snap.Firewall.Rules?.Count ?? 0));
    }

    private static CheckResult CheckLinuxNft()
    {
        if (ProcessRunner.Run("nft", ["--version"], TimeSpan.FromSeconds(15)).ExitCode != 0)
        {
            return Skip("linux-nft", "nft не установлен");
        }

        if (!Environment.IsPrivilegedProcess)
        {
            return Skip("linux-nft", "нужны права root");
        }

        var json = new ProcessNftReader().ListRulesetJson();
        if (string.IsNullOrWhiteSpace(json))
        {
            return Fail("linux-nft", "nft -j list ruleset не прочитан");
        }

        using var doc = System.Text.Json.JsonDocument.Parse(json);
        return doc.RootElement.TryGetProperty("nftables", out var items)
            ? Ok("linux-nft", "элементов " + items.GetArrayLength())
            : Fail("linux-nft", "нет раздела nftables");
    }

    private static CheckResult CheckLinuxPorts()
    {
        var ports = LinuxListeningPorts.Collect(null);
        return ports.Count > 0
            ? Ok("linux-ports", "портов " + ports.Count)
            : Fail("linux-ports", "портов 0");
    }

    private static CheckResult Ok(string name, string reason) => new("OK", name, reason);
    private static CheckResult Fail(string name, string reason) => new("FAIL", name, reason);
    private static CheckResult Skip(string name, string reason) => new("SKIP", name, reason);

    public sealed record CheckResult(string Status, string Name, string Reason);
}
