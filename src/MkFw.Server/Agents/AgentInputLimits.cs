using MkFw.Contracts.Agent;

namespace MkFw.Server.Agents;

/// <summary>Пределы длины полей от агента (аудит 1b, M9): SQLite не обрезает строки.</summary>
public static class AgentInputLimits
{
    public const int Token = 128;
    public const int MachineId = 128;
    public const int Hostname = 253;
    public const int OsText = 200;
    public const int AgentVersion = 64;
    public const int IpCount = 64;
    public const int IpLength = 64;
    public const int CsrPem = 16 * 1024;

    public static void EnsureEnroll(EnrollRequest r)
    {
        Check(r.Token, Token, "token");
        Check(r.MachineId, MachineId, "machineId");
        Check(r.Hostname, Hostname, "hostname");
        Check(r.OsName, OsText, "osName");
        Check(r.OsVersion, OsText, "osVersion");
        Check(r.AgentVersion, AgentVersion, "agentVersion");
        Check(r.CsrPem, CsrPem, "csrPem");
        CheckIps(r.IpAddresses);
    }

    public static void EnsurePoll(PollRequest r)
    {
        if (string.IsNullOrWhiteSpace(r.Hostname))
        {
            throw new AgentProtocolException("Пустое имя хоста.");
        }

        Check(r.Hostname, Hostname, "hostname");
        Check(r.OsName, OsText, "osName");
        Check(r.OsVersion, OsText, "osVersion");
        Check(r.AgentVersion, AgentVersion, "agentVersion");
        CheckIps(r.IpAddresses);
    }

    public static void EnsureDrift(DriftReportRequest r)
    {
        if (r.Missing is null || r.Extra is null || r.Events is null
            || r.Missing.Count > DriftReportRequest.MaxRules
            || r.Extra.Count > DriftReportRequest.MaxRules
            || r.Events.Count > DriftReportRequest.MaxEvents)
        {
            throw new AgentProtocolException("Слишком длинный отчёт о правилах.");
        }

        Check(r.Note, 1024, "note");
        Check(r.Error, 1024, "error");
        foreach (var e in r.Events)
        {
            Check(e.Detail, 1024, "detail");
        }

        foreach (var x in r.Missing.Concat(r.Extra))
        {
            Check(x.Name, 1024, "name");
            Check(x.Extra, 1024, "extra");
            Check(x.LocalPorts, 1024, "localPorts");
            Check(x.RemoteAddresses, 1024, "remoteAddresses");
        }
    }

    public static void EnsureCsr(string? csrPem) => Check(csrPem, CsrPem, "csrPem");

    private static void CheckIps(IReadOnlyCollection<string>? ips)
    {
        if (ips is null)
        {
            return;
        }

        if (ips.Count > IpCount || ips.Any(x => x is null || x.Length > IpLength))
        {
            throw new AgentProtocolException("Слишком длинный список адресов.");
        }
    }

    private static void Check(string? value, int max, string field)
    {
        if (value is not null && value.Length > max)
        {
            throw new AgentProtocolException($"Поле {field} длиннее {max} символов.");
        }
    }
}