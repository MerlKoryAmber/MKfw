namespace MkFw.Agent.Apply;

/// <summary>Абстракция nft для применения таблицы mkfw и тестов commit-confirmed.</summary>
public interface INftCmd
{
    /// <summary><c>nft --version</c> — nft установлен.</summary>
    bool IsAvailable();

    /// <summary><c>nft -f -</c> со stdin = скрипт.</summary>
    (int ExitCode, string Stdout, string Stderr) ApplyFile(string nftScript, TimeSpan timeout);

    /// <summary><c>nft -j list table inet mkfw</c>; пусто — таблицы нет, сбой чтения — исключение.</summary>
    string ListMkFwTableJson(TimeSpan timeout);

    /// <summary>Строка версии nft: от неё зависит вид печати таблицы.</summary>
    string Version() => string.Empty;

    /// <summary><c>nft delete table inet mkfw</c>; отсутствие таблицы — ок.</summary>
    (int ExitCode, string Stdout, string Stderr) DeleteMkFwTable(TimeSpan timeout);

    /// <summary><c>nft -j list ruleset</c> (чтение DNAT).</summary>
    string ListRulesetJson(TimeSpan timeout);

    /// <summary>Пробросы портов контейнеров. По умолчанию — из nft -j.</summary>
    IReadOnlyList<MkFw.Contracts.Apply.ContainerPortMap> ListContainerPorts(TimeSpan timeout) =>
        MkFw.Contracts.Apply.ContainerDnatParser.Parse(ListRulesetJson(timeout));
}

public sealed class ProcessNftCmd : INftCmd
{
    public bool IsAvailable()
    {
        if (!Monitoring.AllowedAgentCommands.IsAllowed("nft", ["--version"]))
        {
            return false;
        }

        var (code, stdout, _) = Monitoring.ProcessRunner.Run(
            "nft", ["--version"], TimeSpan.FromSeconds(5));
        return code == 0 && !string.IsNullOrWhiteSpace(stdout);
    }

    public string Version()
    {
        if (!Monitoring.AllowedAgentCommands.IsAllowed("nft", ["--version"]))
        {
            return string.Empty;
        }

        var (code, stdout, _) = Monitoring.ProcessRunner.Run("nft", ["--version"], TimeSpan.FromSeconds(5));
        return code == 0 ? stdout.Trim() : string.Empty;
    }

    public (int ExitCode, string Stdout, string Stderr) ApplyFile(string nftScript, TimeSpan timeout)
    {
        if (!Monitoring.AllowedAgentCommands.IsAllowed("nft", ["-f", "-"]))
        {
            throw new InvalidOperationException("Команда nft -f - вне белого списка.");
        }

        return Monitoring.ProcessRunner.Run("nft", ["-f", "-"], timeout, stdin: nftScript);
    }

    public string ListMkFwTableJson(TimeSpan timeout)
    {
        string[] args = ["-j", "list", "table", "inet", "mkfw"];
        if (!Monitoring.AllowedAgentCommands.IsAllowed("nft", args))
        {
            throw new InvalidOperationException("Команда nft list table вне белого списка.");
        }

        var (code, stdout, stderr) = Monitoring.ProcessRunner.Run("nft", args, timeout);
        if (code != 0)
        {
            // таблицы нет
            if (stderr.Contains("No such file", StringComparison.OrdinalIgnoreCase)
                || stderr.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
                || stderr.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return string.Empty;
            }

            throw new NftCmdException(string.IsNullOrWhiteSpace(stderr) ? $"код {code}" : stderr.Trim());
        }

        return stdout;
    }

    public (int ExitCode, string Stdout, string Stderr) DeleteMkFwTable(TimeSpan timeout)
    {
        string[] args = ["delete", "table", "inet", "mkfw"];
        if (!Monitoring.AllowedAgentCommands.IsAllowed("nft", args))
        {
            throw new InvalidOperationException("Команда nft delete table вне белого списка.");
        }

        var result = Monitoring.ProcessRunner.Run("nft", args, timeout);
        if (result.ExitCode != 0
            && (result.Stderr.Contains("No such file", StringComparison.OrdinalIgnoreCase)
                || result.Stderr.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
                || result.Stderr.Contains("not found", StringComparison.OrdinalIgnoreCase)))
        {
            return (0, result.Stdout, result.Stderr);
        }

        return result;
    }

    public string ListRulesetJson(TimeSpan timeout)
    {
        if (!Monitoring.AllowedAgentCommands.IsAllowed("nft", ["-j", "list", "ruleset"]))
        {
            return string.Empty;
        }

        var (code, stdout, _) = Monitoring.ProcessRunner.Run(
            "nft", ["-j", "list", "ruleset"], timeout);
        return code == 0 ? stdout : string.Empty;
    }

    /// <summary>
    /// nft -j + iptables-save -t nat: docker через iptables-nft в nft -j не показывает адрес DNAT (лаба 13.12).
    /// Один источник и для снимка, и для применения.
    /// </summary>
    public IReadOnlyList<MkFw.Contracts.Apply.ContainerPortMap> ListContainerPorts(TimeSpan timeout)
    {
        var fromIptables = new List<MkFw.Contracts.Apply.ContainerPortMap>();
        foreach (var tool in new[] { "iptables-save", "ip6tables-save" })
        {
            if (!Monitoring.AllowedAgentCommands.IsAllowed(tool, ["-t", "nat"])) continue;
            try
            {
                var (code, stdout, _) = Monitoring.ProcessRunner.Run(tool, ["-t", "nat"], timeout);
                if (code == 0) fromIptables.AddRange(MkFw.Contracts.Apply.ContainerDnatParser.ParseIptablesSave(stdout));
            }
            catch
            {
                // нет iptables-save — только nft
            }
        }

        return MkFw.Contracts.Apply.ContainerDnatParser.Merge(
            MkFw.Contracts.Apply.ContainerDnatParser.Parse(ListRulesetJson(timeout)), fromIptables);
    }
}

public sealed class NftCmdException(string message) : Exception(message);
