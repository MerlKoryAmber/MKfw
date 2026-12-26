using System.Text;
using System.Text.RegularExpressions;
using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Audit;

/// <summary>Человекочитаемое отображение записей журнала (§21, ТЗ audit-ui).</summary>
public static partial class AuditDisplay
{
    public static string ActorRu(string? actor, string? target, IReadOnlyDictionary<Guid, string> hostNames)
    {
        var a = (actor ?? "").Trim();
        if (a is "system" or "система")
        {
            return "система";
        }

        if (string.Equals(a, "agent", StringComparison.OrdinalIgnoreCase))
        {
            if (TryHostName(target, hostNames, out var name))
            {
                return "агент " + name;
            }

            return "агент";
        }

        return string.IsNullOrEmpty(a) ? "—" : a;
    }

    public static (string Text, string? Href, string? Title) TargetDisplay(
        string? target,
        string action,
        IReadOnlyDictionary<Guid, string> hostNames)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return ("—", null, null);
        }

        var t = target.Trim();
        if (SettingRegistry.TryGet(t, out var def))
        {
            return ($"Настройка «{def.DisplayNameRu}»", null, t);
        }

        if (Guid.TryParse(t, out var id))
        {
            if (hostNames.TryGetValue(id, out var name))
            {
                return (name, $"/hosts/{id:D}", t);
            }

            return ("хост (удалён)", null, t);
        }

        if (t.EndsWith(" (удалён)", StringComparison.Ordinal))
        {
            return (t, null, null);
        }

        // токен / пользователь / прочее — как есть
        _ = action;
        return (t, null, null);
    }

    public static string ValueRu(string? value, string action)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "—";
        }

        var v = value.Trim();

        // уже человекочитаемое (новые записи)
        if (!LooksTechnical(v))
        {
            return v;
        }

        // legacy: v2:hash / Applied: … / MonitorOnly / rich rule
        if (Regex.IsMatch(v, @"^v\d+:", RegexOptions.CultureInvariant))
        {
            var m = Regex.Match(v, @"^v(\d+):");
            return m.Success ? $"Запрошено применение версии {m.Groups[1].Value}" : "Запрошено применение";
        }

        if (v.StartsWith("Cleared", StringComparison.OrdinalIgnoreCase))
        {
            return "Снято";
        }

        if (TryMapMode(v, out var modeRu))
        {
            return modeRu;
        }

        if (v.StartsWith("Applied", StringComparison.OrdinalIgnoreCase))
        {
            return "Применено";
        }

        if (v.StartsWith("RolledBack", StringComparison.OrdinalIgnoreCase)
            || v.StartsWith("Rejected", StringComparison.OrdinalIgnoreCase))
        {
            return FormatLegacyStatus(v);
        }

        if (v.Contains("rule ", StringComparison.Ordinal) || v.Contains("zone:", StringComparison.Ordinal))
        {
            return SanitizeLegacyDiff(v);
        }

        _ = action;
        return SanitizeLegacyDiff(v);
    }

    public static IReadOnlyList<string> SplitLines(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text == "—")
        {
            return [text ?? "—"];
        }

        return text.Replace("; ", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    public static string ModeRu(HostMode mode) => mode switch
    {
        HostMode.Enforce => "Применять",
        _ => "Только наблюдение",
    };

    public static string ModeRu(string? mode) =>
        string.Equals(mode, "Enforce", StringComparison.OrdinalIgnoreCase) ? "Применять" : "Только наблюдение";

    public static string ApplyResultRu(string status, long version, string? error)
    {
        var err = string.IsNullOrWhiteSpace(error) ? null : error.Trim();
        if (string.Equals(status, nameof(Contracts.Apply.ApplyResultStatus.Applied), StringComparison.OrdinalIgnoreCase)
            || string.Equals(status, "Applied", StringComparison.OrdinalIgnoreCase))
        {
            return $"Применено (версия {version})";
        }

        if (string.Equals(status, nameof(Contracts.Apply.ApplyResultStatus.Cleared), StringComparison.OrdinalIgnoreCase)
            || string.Equals(status, "Cleared", StringComparison.OrdinalIgnoreCase))
        {
            return "Снято";
        }

        if (string.Equals(status, nameof(Contracts.Apply.ApplyResultStatus.RolledBack), StringComparison.OrdinalIgnoreCase)
            || string.Equals(status, "RolledBack", StringComparison.OrdinalIgnoreCase))
        {
            return err is null
                ? $"Откат (версия {version})"
                : $"Откат: {err} (версия {version})";
        }

        if (string.Equals(status, nameof(Contracts.Apply.ApplyResultStatus.Rejected), StringComparison.OrdinalIgnoreCase)
            || string.Equals(status, "Rejected", StringComparison.OrdinalIgnoreCase))
        {
            return err is null
                ? $"Отклонено агентом (версия {version})"
                : $"Отклонено агентом: {err} (версия {version})";
        }

        return err is null ? status : $"{status}: {err}";
    }

    public static string DriftEventRu(Contracts.Agent.DriftEventDto e, DateTimeOffset first, DateTimeOffset last)
    {
        static string Msk(DateTimeOffset at) => at.ToOffset(TimeSpan.FromHours(3))
            .ToString("dd.MM.yyyy HH:mm", System.Globalization.CultureInfo.InvariantCulture);

        var what = e.Kind switch
        {
            Contracts.Agent.DriftEventKinds.Removed => "Правила сняты или изменены на хосте"
                + (e.Missing > 0 ? $", не хватает: {e.Missing}" : "") + (e.Extra > 0 ? $", лишних: {e.Extra}" : ""),
            Contracts.Agent.DriftEventKinds.Restored => "Правила возвращены агентом",
            Contracts.Agent.DriftEventKinds.RestoreFailed => "Вернуть правила не удалось",
            Contracts.Agent.DriftEventKinds.Resolved => "Правила снова на месте, вернул не агент",
            _ => "Событие с правилами",
        };
        var detail = string.IsNullOrWhiteSpace(e.Detail) ? "" : ": " + Agents.Apply.DriftText.Clip(e.Detail.Trim(), 1000).TrimEnd('.');
        var when = e.Count > 1 ? $"{Msk(first)} – {Msk(last)} МСК, раз: {e.Count}" : $"{Msk(first)} МСК";
        return $"{what}{detail}. {when}{(e.Offline ? ", без связи с сервером" : "")}";
    }

    public static string ApplyRequestedRu(long version, int ruleCount) =>
        $"Запрошено применение версии {version}: правил {ruleCount}";

    public static string HostRuleRu(HostRule r)
    {
        var act = r.Action == HostRuleAction.Deny ? "Запретить" : "Разрешить";
        var proto = r.Protocol switch
        {
            HostRuleProtocol.Udp => "UDP",
            HostRuleProtocol.Icmp => "ICMP",
            HostRuleProtocol.Any => "Любой",
            _ => "TCP",
        };
        var ports = string.IsNullOrWhiteSpace(r.Ports) ? "" : " " + r.Ports;
        var remote = string.IsNullOrWhiteSpace(r.RemoteAddresses)
            ? ""
            : " из " + r.RemoteAddresses.Replace(ApplyConstants.OwnSubnetMacro, "своя подсеть", StringComparison.Ordinal);
        return $"{act} вход {proto}{ports}{remote}";
    }

    private static bool TryHostName(string? target, IReadOnlyDictionary<Guid, string> hostNames, out string name)
    {
        name = "";
        if (!Guid.TryParse(target, out var id))
        {
            return false;
        }

        return hostNames.TryGetValue(id, out name!);
    }

    private static bool LooksTechnical(string v) =>
        v.Contains("v2:", StringComparison.Ordinal)
        || Regex.IsMatch(v, @"^v\d+:")
        || v.Contains("Applied", StringComparison.Ordinal)
        || v.Contains("RolledBack", StringComparison.Ordinal)
        || v.Contains("Rejected", StringComparison.Ordinal)
        || v.Contains("Cleared →", StringComparison.Ordinal)
        || v.Contains("MonitorOnly", StringComparison.Ordinal)
        || v.Contains("Enforce", StringComparison.Ordinal)
        || v.Contains("zone:docker", StringComparison.OrdinalIgnoreCase)
        || v.Contains("доп.:", StringComparison.Ordinal)
        || (v.Contains("rule family=", StringComparison.Ordinal) && v.Contains('→'));

    private static bool TryMapMode(string v, out string ru)
    {
        if (string.Equals(v, "MonitorOnly", StringComparison.OrdinalIgnoreCase))
        {
            ru = "Только наблюдение";
            return true;
        }

        if (string.Equals(v, "Enforce", StringComparison.OrdinalIgnoreCase))
        {
            ru = "Применять";
            return true;
        }

        ru = "";
        return false;
    }

    private static string FormatLegacyStatus(string v)
    {
        var m = StatusErrorRegex().Match(v);
        if (!m.Success)
        {
            return v.StartsWith("RolledBack", StringComparison.OrdinalIgnoreCase) ? "Откат" : "Отклонено агентом";
        }

        var status = m.Groups[1].Value;
        var err = m.Groups[2].Value.Trim();
        if (err is "" or ":")
        {
            err = "";
        }

        if (err.StartsWith(':'))
        {
            err = err[1..].Trim();
        }

        return status.StartsWith("Roll", StringComparison.OrdinalIgnoreCase)
            ? (string.IsNullOrEmpty(err) ? "Откат" : "Откат: " + err)
            : (string.IsNullOrEmpty(err) ? "Отклонено агентом" : "Отклонено агентом: " + err);
    }

    private static string SanitizeLegacyDiff(string v)
    {
        var sb = new StringBuilder(v.Length);
        sb.Append(v.Replace("доп.:", "", StringComparison.Ordinal));
        return sb.ToString();
    }

    [GeneratedRegex(@"^(Applied|RolledBack|Rejected)(.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StatusErrorRegex();
}
