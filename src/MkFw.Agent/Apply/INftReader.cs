namespace MkFw.Agent.Apply;

/// <summary>Чтение nft ruleset (JSON) для DNAT и проверки цепочек контейнеров.</summary>
public interface INftReader
{
    /// <summary>Вывод <c>nft -j list ruleset</c>; пусто при ошибке.</summary>
    string ListRulesetJson();
}

public sealed class ProcessNftReader : INftReader
{
    public string ListRulesetJson()
    {
        if (!Monitoring.AllowedAgentCommands.IsAllowed("nft", ["-j", "list", "ruleset"]))
        {
            return string.Empty;
        }

        var (code, stdout, _) = Monitoring.ProcessRunner.Run(
            "nft",
            ["-j", "list", "ruleset"],
            TimeSpan.FromSeconds(15));
        return code == 0 ? stdout : string.Empty;
    }
}
