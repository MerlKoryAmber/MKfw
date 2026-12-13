using MkFw.Server.Auth.Ad;

namespace MkFw.Tests;

/// <summary>In-memory LDAP для тестов входа AD без dc-01.</summary>
public sealed class FakeLdapClient : ILdapClient
{
    public TimeSpan? Delay { get; set; }

    public bool ThrowUnavailable { get; set; }

    public string? ServiceBindIdentity { get; set; } = "CN=svc,DC=example,DC=local";

    public string? ServiceBindPassword { get; set; } = "svc-secret";

    public List<FakeLdapUser> Users { get; } = [];

    public List<FakeLdapGroup> Groups { get; } = [];

    /// <summary>Все identity, с которыми вызывали Bind (для проверки «без fallback»).</summary>
    public List<string> BindIdentities { get; } = [];

    public int BindCallCount => BindIdentities.Count;

    /// <summary>Вызывается после успешного пользовательского bind (для симуляции гонки provision).</summary>
    public Func<FakeLdapUser, Task>? AfterUserBindAsync { get; set; }

    /// <summary>Последний фильтр поиска пользователей (проверка UAC в фильтре).</summary>
    public string? LastUserSearchFilter { get; private set; }

    public async Task<LdapBindResult> BindAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default)
    {
        BindIdentities.Add(request.BindIdentity);

        if (ThrowUnavailable)
        {
            return new LdapBindResult
            {
                Succeeded = false,
                ErrorMessageRu = "Сервер каталога недоступен или не отвечает.",
            };
        }

        if (string.IsNullOrEmpty(request.BindPassword))
        {
            return new LdapBindResult
            {
                Succeeded = false,
                ErrorMessageRu = "Пустой пароль запрещён (анонимный bind не допускается).",
            };
        }

        if (string.Equals(request.BindIdentity, ServiceBindIdentity, StringComparison.OrdinalIgnoreCase)
            && request.BindPassword == ServiceBindPassword)
        {
            return new LdapBindResult { Succeeded = true };
        }

        // Пользовательский bind — только по DN. Отключённых не режем здесь:
        // исключение UAC должно быть в фильтре поиска (иначе тест тавтология).
        var user = Users.FirstOrDefault(u =>
            string.Equals(u.Dn, request.BindIdentity, StringComparison.OrdinalIgnoreCase));

        if (user is not null && user.Password == request.BindPassword)
        {
            if (AfterUserBindAsync is not null)
            {
                await AfterUserBindAsync(user).ConfigureAwait(false);
            }

            return new LdapBindResult { Succeeded = true };
        }

        return new LdapBindResult
        {
            Succeeded = false,
            ErrorMessageRu = "Неверный логин или пароль (отклонено каталогом).",
        };
    }

    public async Task<LdapSearchResult> SearchAsync(LdapSearchRequest request, CancellationToken cancellationToken = default)
    {
        if (Delay is not null)
        {
            await Task.Delay(Delay.Value, cancellationToken).ConfigureAwait(false);
        }

        if (ThrowUnavailable)
        {
            return new LdapSearchResult
            {
                Succeeded = false,
                ErrorMessageRu = "Сервер каталога недоступен или не отвечает.",
            };
        }

        var bind = await BindAsync(request.Connection, cancellationToken).ConfigureAwait(false);
        if (!bind.Succeeded)
        {
            return new LdapSearchResult { Succeeded = false, ErrorMessageRu = bind.ErrorMessageRu };
        }

        var filter = request.Filter ?? "";
        var entries = new List<LdapEntry>();
        // Исключаем disabled ТОЛЬКО если фильтр явно содержит UAC bit 2 — как настоящий LDAP.
        var excludeDisabled = filter.Contains("userAccountControl:1.2.840.113556.1.4.803:=2", StringComparison.Ordinal);

        if (filter.Contains("objectClass=group", StringComparison.OrdinalIgnoreCase)
            && filter.Contains("member:", StringComparison.OrdinalIgnoreCase))
        {
            var idx = filter.IndexOf(":=", StringComparison.Ordinal);
            var dnPart = idx >= 0 ? filter[(idx + 2)..].TrimEnd(')') : "";
            var user = Users.FirstOrDefault(u => string.Equals(u.Dn, dnPart, StringComparison.OrdinalIgnoreCase));
            if (user is not null)
            {
                foreach (var g in Groups.Where(g => g.MemberDns.Contains(user.Dn, StringComparer.OrdinalIgnoreCase)
                                                    || user.MemberOf.Contains(g.Dn, StringComparer.OrdinalIgnoreCase)
                                                    || user.MemberOf.Contains(g.Cn, StringComparer.OrdinalIgnoreCase)))
                {
                    entries.Add(ToGroupEntry(g));
                }
            }
        }
        else if (filter.Contains("objectClass=group", StringComparison.OrdinalIgnoreCase))
        {
            entries.AddRange(Groups.Select(ToGroupEntry));
        }
        else
        {
            LastUserSearchFilter = filter;
            foreach (var u in Users)
            {
                if (excludeDisabled && u.IsDisabled)
                {
                    continue;
                }

                var escaped = LdapFilterEscape.Escape(u.SamAccountName);
                if (filter.Contains(escaped, StringComparison.OrdinalIgnoreCase)
                    || filter.Contains(u.SamAccountName, StringComparison.OrdinalIgnoreCase))
                {
                    entries.Add(ToUserEntry(u));
                }
            }
        }

        return new LdapSearchResult { Succeeded = true, Entries = entries };
    }

    private static LdapEntry ToUserEntry(FakeLdapUser u)
    {
        var attrs = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["sAMAccountName"] = [u.SamAccountName],
            ["displayName"] = [u.DisplayName],
            ["cn"] = [u.DisplayName],
            ["memberOf"] = u.MemberOf.ToList(),
        };
        return new LdapEntry { Dn = u.Dn, Attributes = attrs };
    }

    private static LdapEntry ToGroupEntry(FakeLdapGroup g) => new()
    {
        Dn = g.Dn,
        Attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["cn"] = [g.Cn],
            ["distinguishedName"] = [g.Dn],
        },
    };
}

public sealed class FakeLdapUser
{
    public required string SamAccountName { get; init; }
    public required string Dn { get; init; }
    public required string Password { get; init; }
    public string DisplayName { get; init; } = "";
    public List<string> MemberOf { get; init; } = [];
    public bool IsDisabled { get; set; }
}

public sealed class FakeLdapGroup
{
    public required string Cn { get; init; }
    public required string Dn { get; init; }
    public List<string> MemberDns { get; init; } = [];
}
