using System.Text.Json;
using MkFw.Contracts.Agent;
using Tmds.DBus.Protocol;

namespace MkFw.Agent.Monitoring;

/// <summary>
/// Чтение конфигурации firewalld через D-Bus (одно соединение).
/// Только методы из <see cref="FirewalldReadMethods.AllowedMembers"/>.
/// </summary>
public static class FirewalldDBusCollector
{
    /// <summary>Вызванные member'ы последнего успешного сбора (для тестов/замера).</summary>
    internal static IReadOnlyList<string> LastCalledMembers { get; private set; } = [];

    private static bool _dbusUnavailableLogged;

    public static FirewallSnapshot? TryCollect(ILogger? logger)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        var address = DBusAddress.System;
        if (string.IsNullOrEmpty(address))
        {
            logger?.LogDebug("D-Bus system bus недоступен — запасной firewall-cmd");
            return null;
        }

        var called = new List<string>();
        try
        {
            using var connection = new DBusConnection(address);
            connection.ConnectAsync().AsTask().GetAwaiter().GetResult();

            var rules = new List<FirewallRuleDto>();
            var detail = new Dictionary<string, string?>();

            // backend — необязательный (CentOS 9 / firewalld 1.3: свойства нет)
            detail["backend"] = TryGetBackend(connection, called, logger);

            var defaultZone = CallString(connection, called,
                FirewalldReadMethods.IfaceMain, "getDefaultZone", null);
            detail["defaultZone"] = defaultZone;

            var activeZones = CallActiveZones(connection, called);
            detail["activeZonesRaw"] = FormatActiveZones(activeZones);

            var zones = new HashSet<string>(StringComparer.Ordinal);
            if (!string.IsNullOrWhiteSpace(defaultZone))
            {
                zones.Add(defaultZone);
            }

            foreach (var z in activeZones.Keys)
            {
                zones.Add(z);
            }

            foreach (var zone in zones)
            {
                var settings = CallZoneSettings(connection, called, zone);
                MapZoneSettings(zone, settings, rules);
            }

            try
            {
                var directs = CallDirectRules(connection, called);
                foreach (var line in directs)
                {
                    FirewalldZoneSettingsMapper.AddDirectRule(line, rules);
                }
            }
            catch (Exception ex)
            {
                logger?.LogDebug(ex, "direct.getAllRules недоступен");
            }

            try
            {
                var policies = CallStringArray(connection, called,
                    FirewalldReadMethods.IfacePolicy, "getPolicies", null);
                detail["policies"] = string.Join(' ', policies);
                foreach (var policy in policies)
                {
                    if (string.IsNullOrWhiteSpace(policy)) continue;
                    var settings = CallPolicySettings(connection, called, policy);
                    var extra = FormatPolicySettings(settings);
                    FirewalldZoneSettingsMapper.AddPolicyRule(policy, extra, rules);
                }
            }
            catch (Exception ex)
            {
                logger?.LogDebug(ex, "policy.getPolicies недоступен");
            }

            LastCalledMembers = called;
            // проверка белого списка — любой вызов вне списка = сбой
            foreach (var m in called)
            {
                if (!FirewalldReadMethods.AllowedMembers.Contains(m, StringComparer.Ordinal))
                {
                    throw new InvalidOperationException("D-Bus метод вне белого списка чтения: " + m);
                }
            }

            return new FirewallSnapshot("firewalld", new FirewallPayload
            {
                Rules = rules,
                DetailJson = AgentJson.SerializeDetail(detail),
            });
        }
        catch (Exception ex)
        {
            if (!_dbusUnavailableLogged)
            {
                _dbusUnavailableLogged = true;
                logger?.LogWarning("D-Bus firewalld недоступен — запасной firewall-cmd");
            }

            logger?.LogDebug(ex, "D-Bus firewalld: детали сбоя");
            LastCalledMembers = called;
            return null;
        }
    }

    /// <summary>
    /// Свойство backend может отсутствовать (firewalld &lt; 2.x). Тогда — firewalld.conf или пусто.
    /// </summary>
    internal static string? TryGetBackend(
        DBusConnection connection,
        List<string> called,
        ILogger? logger)
    {
        try
        {
            return CallGetPropertyString(connection, called, "backend");
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "D-Bus property backend отсутствует");
            // убрать неудачный Get из списка вызванных — иначе whitelist ок, но лишний
            return ReadBackendFromConf() ?? "nftables";
        }
    }

    /// <summary>Для тестов: фейк без backend не должен ронять сбор.</summary>
    public static string? ResolveBackendOrDefault(string? dbusBackend, string? confBackend) =>
        !string.IsNullOrWhiteSpace(dbusBackend)
            ? dbusBackend
            : !string.IsNullOrWhiteSpace(confBackend)
                ? confBackend
                : "nftables";

    private static string? ReadBackendFromConf()
    {
        try
        {
            const string path = "/etc/firewalld/firewalld.conf";
            if (!File.Exists(path)) return null;
            foreach (var line in File.ReadLines(path))
            {
                var t = line.Trim();
                if (t.StartsWith("FirewallBackend=", StringComparison.OrdinalIgnoreCase))
                {
                    return t["FirewallBackend=".Length..].Trim();
                }
            }
        }
        catch
        {
            /* */
        }

        return null;
    }

    private static string? CallGetPropertyString(DBusConnection connection, List<string> called, string prop)
    {
        called.Add("Get");
        using var writer = connection.GetMessageWriter();
        writer.WriteMethodCallHeader(
            destination: FirewalldReadMethods.Destination,
            path: FirewalldReadMethods.ObjectPath,
            @interface: FirewalldReadMethods.IfaceProps,
            member: "Get",
            signature: "ss");
        writer.WriteString(FirewalldReadMethods.IfaceMain);
        writer.WriteString(prop);
        var msg = writer.CreateMessage();
        return connection.CallMethodAsync(msg, static (m, _) =>
        {
            var reader = m.GetBodyReader();
            var vv = reader.ReadVariantValue();
            return vv.Type == VariantValueType.String ? vv.GetString() : vv.ToString();
        }).GetAwaiter().GetResult();
    }

    private static string CallString(
        DBusConnection connection,
        List<string> called,
        string iface,
        string member,
        string? arg)
    {
        called.Add(member);
        using var writer = connection.GetMessageWriter();
        writer.WriteMethodCallHeader(
            destination: FirewalldReadMethods.Destination,
            path: FirewalldReadMethods.ObjectPath,
            @interface: iface,
            member: member,
            signature: arg is null ? null : "s");
        if (arg is not null)
        {
            writer.WriteString(arg);
        }

        var msg = writer.CreateMessage();
        return connection.CallMethodAsync(msg, static (m, _) => m.GetBodyReader().ReadString())
            .GetAwaiter().GetResult();
    }

    private static string[] CallStringArray(
        DBusConnection connection,
        List<string> called,
        string iface,
        string member,
        string? arg)
    {
        called.Add(member);
        using var writer = connection.GetMessageWriter();
        writer.WriteMethodCallHeader(
            destination: FirewalldReadMethods.Destination,
            path: FirewalldReadMethods.ObjectPath,
            @interface: iface,
            member: member,
            signature: arg is null ? null : "s");
        if (arg is not null)
        {
            writer.WriteString(arg);
        }

        var msg = writer.CreateMessage();
        return connection.CallMethodAsync(msg, static (m, _) => m.GetBodyReader().ReadArrayOfString())
            .GetAwaiter().GetResult();
    }

    private static Dictionary<string, Dictionary<string, string[]>> CallActiveZones(
        DBusConnection connection,
        List<string> called)
    {
        called.Add("getActiveZones");
        using var writer = connection.GetMessageWriter();
        writer.WriteMethodCallHeader(
            destination: FirewalldReadMethods.Destination,
            path: FirewalldReadMethods.ObjectPath,
            @interface: FirewalldReadMethods.IfaceZone,
            member: "getActiveZones");
        var msg = writer.CreateMessage();
        return connection.CallMethodAsync(msg, static (m, _) =>
        {
            // a{sa{sas}}
            var reader = m.GetBodyReader();
            var result = new Dictionary<string, Dictionary<string, string[]>>(StringComparer.Ordinal);
            var outerEnd = reader.ReadDictionaryStart();
            while (reader.HasNext(outerEnd))
            {
                var zone = reader.ReadString();
                var inner = new Dictionary<string, string[]>(StringComparer.Ordinal);
                var innerEnd = reader.ReadDictionaryStart();
                while (reader.HasNext(innerEnd))
                {
                    var key = reader.ReadString();
                    var vals = reader.ReadArrayOfString();
                    inner[key] = vals;
                }

                result[zone] = inner;
            }

            return result;
        }).GetAwaiter().GetResult();
    }

    private static Dictionary<string, VariantValue> CallZoneSettings(
        DBusConnection connection,
        List<string> called,
        string zone)
    {
        called.Add("getZoneSettings2");
        using var writer = connection.GetMessageWriter();
        writer.WriteMethodCallHeader(
            destination: FirewalldReadMethods.Destination,
            path: FirewalldReadMethods.ObjectPath,
            @interface: FirewalldReadMethods.IfaceZone,
            member: "getZoneSettings2",
            signature: "s");
        writer.WriteString(zone);
        var msg = writer.CreateMessage();
        return connection.CallMethodAsync(msg, static (m, _) =>
            m.GetBodyReader().ReadDictionaryOfStringToVariantValue())
            .GetAwaiter().GetResult();
    }

    private static Dictionary<string, VariantValue> CallPolicySettings(
        DBusConnection connection,
        List<string> called,
        string policy)
    {
        called.Add("getPolicySettings");
        using var writer = connection.GetMessageWriter();
        writer.WriteMethodCallHeader(
            destination: FirewalldReadMethods.Destination,
            path: FirewalldReadMethods.ObjectPath,
            @interface: FirewalldReadMethods.IfacePolicy,
            member: "getPolicySettings",
            signature: "s");
        writer.WriteString(policy);
        var msg = writer.CreateMessage();
        return connection.CallMethodAsync(msg, static (m, _) =>
            m.GetBodyReader().ReadDictionaryOfStringToVariantValue())
            .GetAwaiter().GetResult();
    }

    private static List<string> CallDirectRules(DBusConnection connection, List<string> called)
    {
        called.Add("getAllRules");
        using var writer = connection.GetMessageWriter();
        writer.WriteMethodCallHeader(
            destination: FirewalldReadMethods.Destination,
            path: FirewalldReadMethods.ObjectPath,
            @interface: FirewalldReadMethods.IfaceDirect,
            member: "getAllRules");
        var msg = writer.CreateMessage();
        return connection.CallMethodAsync(msg, static (m, _) =>
        {
            var reader = m.GetBodyReader();
            var list = new List<string>();
            // a(sssias)
            var end = reader.ReadArrayStart(DBusType.Struct);
            while (reader.HasNext(end))
            {
                reader.AlignStruct();
                var ipv = reader.ReadString();
                var table = reader.ReadString();
                var chain = reader.ReadString();
                var prio = reader.ReadInt32();
                var args = reader.ReadArrayOfString();
                list.Add($"{ipv} {table} {chain} {prio} {string.Join(' ', args)}");
            }

            return list;
        }).GetAwaiter().GetResult();
    }

    private static void MapZoneSettings(string zone, Dictionary<string, VariantValue> settings, List<FirewallRuleDto> rules)
    {
        var target = GetString(settings, "target");
        var services = GetStringArray(settings, "services");
        var protocols = GetStringArray(settings, "protocols");
        var rich = GetStringArray(settings, "rules_str");
        var icmp = GetStringArray(settings, "icmp_blocks");
        var ports = GetPortPairs(settings, "ports");
        var sourcePorts = GetPortPairs(settings, "source_ports");
        var fwd = FormatForwardPorts(settings);
        var masq = GetBool(settings, "masquerade");

        FirewalldZoneSettingsMapper.AddZoneRules(
            zone, target, services, ports, protocols, sourcePorts, rich, fwd, masq, icmp, rules);
    }

    private static string FormatPolicySettings(Dictionary<string, VariantValue> settings)
    {
        var rich = GetStringArray(settings, "rich_rules") ?? GetStringArray(settings, "rules_str");
        var ingress = GetStringArray(settings, "ingress_zones");
        var egress = GetStringArray(settings, "egress_zones");
        var target = GetString(settings, "target");
        return FirewalldZoneSettingsMapper.FormatPolicyExtra(rich, ingress, egress, target);
    }

    private static string FormatActiveZones(Dictionary<string, Dictionary<string, string[]>> zones)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var (name, props) in zones)
        {
            sb.AppendLine(name);
            if (props.TryGetValue("interfaces", out var ifaces))
            {
                sb.Append("  interfaces: ").AppendJoin(' ', ifaces).AppendLine();
            }

            if (props.TryGetValue("sources", out var sources))
            {
                sb.Append("  sources: ").AppendJoin(' ', sources).AppendLine();
            }
        }

        return sb.ToString();
    }

    private static string? GetString(Dictionary<string, VariantValue> d, string key)
    {
        if (!d.TryGetValue(key, out var v)) return null;
        return v.Type == VariantValueType.String ? v.GetString() : v.ToString();
    }

    private static bool GetBool(Dictionary<string, VariantValue> d, string key)
    {
        if (!d.TryGetValue(key, out var v)) return false;
        return v.Type == VariantValueType.Bool && v.GetBool();
    }

    private static string[]? GetStringArray(Dictionary<string, VariantValue> d, string key)
    {
        if (!d.TryGetValue(key, out var v)) return null;
        if (v.Type != VariantValueType.Array || v.ItemType != VariantValueType.String)
        {
            return null;
        }

        return v.GetArray<string>();
    }

    private static List<(string Port, string Proto)> GetPortPairs(Dictionary<string, VariantValue> d, string key)
    {
        var list = new List<(string, string)>();
        if (!d.TryGetValue(key, out var v) || v.Type != VariantValueType.Array)
        {
            return list;
        }

        var count = v.Count;
        for (var i = 0; i < count; i++)
        {
            var item = v.GetItem(i);
            if (item.Type != VariantValueType.Struct || item.Count < 2)
            {
                continue;
            }

            var port = item.GetItem(0).GetString();
            var proto = item.GetItem(1).GetString();
            list.Add((port, proto));
        }

        return list;
    }

    private static string? FormatForwardPorts(Dictionary<string, VariantValue> d)
    {
        if (!d.TryGetValue("forward_ports", out var v) || v.Type != VariantValueType.Array || v.Count == 0)
        {
            return null;
        }

        var parts = new List<string>();
        for (var i = 0; i < v.Count; i++)
        {
            var item = v.GetItem(i);
            if (item.Type != VariantValueType.Struct || item.Count < 4)
            {
                continue;
            }

            var port = item.GetItem(0).GetString();
            var proto = item.GetItem(1).GetString();
            var toPort = item.GetItem(2).GetString();
            var toAddr = item.GetItem(3).GetString();
            parts.Add($"port={port}:proto={proto}:toport={toPort}:toaddr={toAddr}");
        }

        return parts.Count == 0 ? null : string.Join(' ', parts);
    }
}
