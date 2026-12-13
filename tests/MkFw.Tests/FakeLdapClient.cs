using MkFw.Server.Auth.Ad;

namespace MkFw.Tests;

/// <summary>In-memory LDAP для тестов входа AD без dc-01.</summary>
public sealed class FakeLdapClient : ILdapClient
{
    public const string DefaultDomainSid = "S-1-5-21-1111111111-2222222222-3333333333";

    public TimeSpan? Delay { get; set; }

    public bool ThrowUnavailable { get; set; }

    public HashSet<string> UnavailableHosts { get; } = new(StringComparer.OrdinalIgnoreCase);

    public string? ServiceBindIdentity { get; set; } = "CN=svc,DC=example,DC=local";

    public string? ServiceBindPassword { get; set; } = "svc-secret";

    public string DomainSid { get; set; } = DefaultDomainSid;

    public string DomainFqdn { get; set; } = "example.local";

    public string NetBiosName { get; set; } = "EXAMPLE";

    public string ConfigurationNamingContext { get; set; } = "CN=Configuration,DC=example,DC=local";

    public string BaseDn { get; set; } = "DC=example,DC=local";

    public List<FakeLdapUser> Users { get; } = [];

    public List<FakeLdapGroup> Groups { get; } = [];

    public List<string> BindIdentities { get; } = [];

    public List<string> BindHosts { get; } = [];

    public int BindCallCount => BindIdentities.Count;

    public Func<FakeLdapUser, Task>? AfterUserBindAsync { get; set; }

    public string? LastUserSearchFilter { get; private set; }

    public string? LastGroupSearchFilter { get; private set; }

    /// <summary>Если задан — Search с SizeLimit&gt;0 и превышением вернёт SizeLimitExceeded.</summary>
    public bool SimulateSizeLimitExceeded { get; set; }

    public string? WhoAmIOverride { get; set; }

    public async Task<LdapBindResult> BindAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default)
    {
        BindIdentities.Add(request.BindIdentity);
        BindHosts.Add(request.Host);

        if (ThrowUnavailable || UnavailableHosts.Contains(request.Host))
        {
            return new LdapBindResult
            {
                Succeeded = false,
                Unavailable = true,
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

        var user = FindUserByBindIdentity(request.BindIdentity);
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
            Unavailable = false,
            ErrorMessageRu = "Неверный логин или пароль (отклонено каталогом).",
        };
    }

    public Task<LdapWhoAmIResult> WhoAmIAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default)
    {
        if (ThrowUnavailable || UnavailableHosts.Contains(request.Host))
        {
            return Task.FromResult(new LdapWhoAmIResult
            {
                Succeeded = false,
                Unavailable = true,
                ErrorMessageRu = "Сервер каталога недоступен или не отвечает.",
            });
        }

        if (!string.IsNullOrWhiteSpace(WhoAmIOverride))
        {
            return Task.FromResult(new LdapWhoAmIResult { Succeeded = true, AuthzId = WhoAmIOverride });
        }

        var user = FindUserByBindIdentity(request.BindIdentity);
        if (user is null)
        {
            return Task.FromResult(new LdapWhoAmIResult
            {
                Succeeded = false,
                ErrorMessageRu = "Who Am I: учётка не найдена.",
            });
        }

        // Как реальный AD: u:NETBIOS\sAMAccountName (не dn:).
        return Task.FromResult(new LdapWhoAmIResult
        {
            Succeeded = true,
            AuthzId = "u:" + NetBiosName + "\\" + user.SamAccountName,
        });
    }

    public async Task<LdapSearchResult> SearchAsync(LdapSearchRequest request, CancellationToken cancellationToken = default)
    {
        if (Delay is not null)
        {
            await Task.Delay(Delay.Value, cancellationToken).ConfigureAwait(false);
        }

        if (ThrowUnavailable || UnavailableHosts.Contains(request.Connection.Host))
        {
            return new LdapSearchResult
            {
                Succeeded = false,
                Unavailable = true,
                ErrorMessageRu = "Сервер каталога недоступен или не отвечает.",
            };
        }

        var bind = await BindAsync(request.Connection, cancellationToken).ConfigureAwait(false);
        if (!bind.Succeeded)
        {
            return new LdapSearchResult
            {
                Succeeded = false,
                Unavailable = bind.Unavailable,
                ErrorMessageRu = bind.ErrorMessageRu,
            };
        }

        var filter = request.Filter ?? "";
        var baseDn = request.BaseDn ?? "";

        // RootDSE
        if (request.Scope == LdapSearchScopeKind.Base && string.IsNullOrEmpty(baseDn)
            && filter.Contains("objectClass=*", StringComparison.Ordinal))
        {
            return Ok(new LdapEntry
            {
                Dn = "",
                Attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["configurationNamingContext"] = [ConfigurationNamingContext],
                },
            });
        }

        // Domain object (Base DN) — objectSid
        if (request.Scope == LdapSearchScopeKind.Base
            && string.Equals(baseDn, BaseDn, StringComparison.OrdinalIgnoreCase)
            && filter.Contains("objectClass=*", StringComparison.Ordinal)
            && request.Attributes.Any(a => a.Equals("objectSid", StringComparison.OrdinalIgnoreCase)))
        {
            return Ok(new LdapEntry
            {
                Dn = BaseDn,
                Attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["objectSid"] = [DomainSid],
                },
            });
        }

        // Partitions / crossRef NetBIOS
        if (baseDn.StartsWith("CN=Partitions,", StringComparison.OrdinalIgnoreCase)
            && filter.Contains("crossRef", StringComparison.OrdinalIgnoreCase))
        {
            if (filter.Contains(LdapFilterEscape.Escape(BaseDn), StringComparison.OrdinalIgnoreCase)
                || filter.Contains(BaseDn, StringComparison.OrdinalIgnoreCase))
            {
                return Ok(new LdapEntry
                {
                    Dn = "CN=" + NetBiosName + "," + baseDn,
                    Attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["nETBIOSName"] = [NetBiosName],
                    },
                });
            }

            return Ok();
        }

        // tokenGroups base search on user DN
        if (request.Scope == LdapSearchScopeKind.Base
            && request.Attributes.Any(a => a.Equals("tokenGroups", StringComparison.OrdinalIgnoreCase)))
        {
            var user = Users.FirstOrDefault(u => string.Equals(u.Dn, baseDn, StringComparison.OrdinalIgnoreCase));
            if (user is null)
            {
                return Ok();
            }

            return Ok(new LdapEntry
            {
                Dn = user.Dn,
                Attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["tokenGroups"] = user.TokenGroupSids.ToList(),
                },
            });
        }

        // Group search (picker / nested / by SID)
        if (filter.Contains("objectCategory=group", StringComparison.OrdinalIgnoreCase)
            || (filter.Contains("objectClass=group", StringComparison.OrdinalIgnoreCase)
                && !filter.Contains("objectClass=user", StringComparison.OrdinalIgnoreCase)))
        {
            LastGroupSearchFilter = filter;
            var entries = new List<LdapEntry>();
            foreach (var g in Groups)
            {
                if (!GroupMatchesFilter(g, filter))
                {
                    continue;
                }

                entries.Add(ToGroupEntry(g));
            }

            if (SimulateSizeLimitExceeded && request.SizeLimit > 0 && entries.Count > request.SizeLimit)
            {
                return new LdapSearchResult
                {
                    Succeeded = false,
                    Unavailable = false,
                    ErrorMessageRu = $"Найдено больше {request.SizeLimit} — уточните запрос.",
                };
            }

            return new LdapSearchResult
            {
                Succeeded = true,
                Entries = request.SizeLimit > 0 ? entries.Take(request.SizeLimit).ToList() : entries,
            };
        }

        // User search (в т.ч. по objectSid)
        LastUserSearchFilter = filter;
        var excludeDisabled = filter.Contains("userAccountControl:1.2.840.113556.1.4.803:=2", StringComparison.Ordinal);
        var userEntries = new List<LdapEntry>();
        foreach (var u in Users)
        {
            if (excludeDisabled && u.IsDisabled)
            {
                continue;
            }

            if (!UserMatchesFilter(u, filter))
            {
                continue;
            }

            userEntries.Add(ToUserEntry(u));
        }

        return new LdapSearchResult
        {
            Succeeded = true,
            Entries = request.SizeLimit > 0 ? userEntries.Take(request.SizeLimit).ToList() : userEntries,
        };
    }

    private FakeLdapUser? FindUserByBindIdentity(string identity)
    {
        // DN
        var byDn = Users.FirstOrDefault(u => string.Equals(u.Dn, identity, StringComparison.OrdinalIgnoreCase));
        if (byDn is not null)
        {
            return byDn;
        }

        // UPN
        if (identity.Contains('@'))
        {
            return Users.FirstOrDefault(u =>
                string.Equals(u.UserPrincipalName, identity, StringComparison.OrdinalIgnoreCase));
        }

        // DOMAIN\sam
        var slash = identity.IndexOf('\\');
        if (slash >= 0)
        {
            var sam = identity[(slash + 1)..];
            return Users.FirstOrDefault(u =>
                string.Equals(u.SamAccountName, sam, StringComparison.OrdinalIgnoreCase));
        }

        return Users.FirstOrDefault(u =>
            string.Equals(u.SamAccountName, identity, StringComparison.OrdinalIgnoreCase));
    }

    private static bool UserMatchesFilter(FakeLdapUser u, string filter)
    {
        if (filter.Contains("objectSid=", StringComparison.OrdinalIgnoreCase))
        {
            if (filter.Contains(u.ObjectSid, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var hex = SidCodec.ToLdapFilterHex(u.ObjectSid);
            return hex is not null && filter.Contains(hex, StringComparison.OrdinalIgnoreCase);
        }

        if (filter.Contains("userPrincipalName=", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(u.UserPrincipalName))
            {
                return false;
            }

            var esc = LdapFilterEscape.Escape(u.UserPrincipalName);
            return filter.Contains(esc, StringComparison.OrdinalIgnoreCase)
                   || filter.Contains(u.UserPrincipalName, StringComparison.OrdinalIgnoreCase);
        }

        var samEsc = LdapFilterEscape.Escape(u.SamAccountName);
        return filter.Contains(samEsc, StringComparison.OrdinalIgnoreCase)
               || filter.Contains(u.SamAccountName, StringComparison.OrdinalIgnoreCase);
    }

    private static bool GroupMatchesFilter(FakeLdapGroup g, string filter)
    {
        // objectSid= hex form or plain SID in filter (fake uses plain in BuildObjectSidFilter hex)
        if (filter.Contains("objectSid=", StringComparison.OrdinalIgnoreCase))
        {
            // Protocols builds \XX hex; also accept plain SID for simplicity in unit tests calling Resolve
            if (filter.Contains(g.Sid, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // match hex-encoded SID bytes loosely via SID string rebuild is heavy; Fake stores Sid as text —
            // AdAuthService BuildObjectSidFilter uses binary hex. Decode: if any \HH sequence, compare rebuilt.
            var hex = SidCodec.ToLdapFilterHex(g.Sid);
            if (hex is not null && filter.Contains(hex, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // wildcard cn / sAMAccountName search
        if (filter.Contains("cn=*", StringComparison.OrdinalIgnoreCase)
            || filter.Contains("sAMAccountName=*", StringComparison.OrdinalIgnoreCase))
        {
            // extract *q* fragments after escaping — compare against cn/sam
            var q = ExtractWildcardQuery(filter);
            if (q is null)
            {
                return true;
            }

            return g.Cn.Contains(q, StringComparison.OrdinalIgnoreCase)
                   || g.SamAccountName.Contains(q, StringComparison.OrdinalIgnoreCase);
        }

        // bare list (objectClass=group) for TestConnection
        return true;
    }

    private static string? ExtractWildcardQuery(string filter)
    {
        // cn=*q* or sAMAccountName=*q* — q already escaped in filter
        const string marker = "=*";
        var i = filter.IndexOf(marker, StringComparison.Ordinal);
        if (i < 0)
        {
            return null;
        }

        var start = i + marker.Length;
        var end = filter.IndexOf('*', start);
        if (end < 0)
        {
            return null;
        }

        var esc = filter[start..end];
        return UnescapeLdapFilter(esc);
    }

    private static string UnescapeLdapFilter(string value)
    {
        // reverse of LdapFilterEscape for common cases used in tests
        return value
            .Replace("\\2a", "*", StringComparison.OrdinalIgnoreCase)
            .Replace("\\28", "(", StringComparison.OrdinalIgnoreCase)
            .Replace("\\29", ")", StringComparison.OrdinalIgnoreCase)
            .Replace("\\5c", "\\", StringComparison.OrdinalIgnoreCase)
            .Replace("\\00", "\0", StringComparison.OrdinalIgnoreCase)
            .Replace("\\2f", "/", StringComparison.OrdinalIgnoreCase);
    }

    private static LdapSearchResult Ok(params LdapEntry[] entries) =>
        new() { Succeeded = true, Entries = entries };

    private static LdapEntry ToUserEntry(FakeLdapUser u)
    {
        var attrs = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["sAMAccountName"] = [u.SamAccountName],
            ["displayName"] = [u.DisplayName],
            ["cn"] = [u.DisplayName],
            ["objectSid"] = [u.ObjectSid],
        };
        if (!string.IsNullOrWhiteSpace(u.UserPrincipalName))
        {
            attrs["userPrincipalName"] = [u.UserPrincipalName];
        }

        return new LdapEntry { Dn = u.Dn, Attributes = attrs };
    }

    private static LdapEntry ToGroupEntry(FakeLdapGroup g) => new()
    {
        Dn = g.Dn,
        Attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["cn"] = [g.Cn],
            ["sAMAccountName"] = [g.SamAccountName],
            ["description"] = [g.Description],
            ["distinguishedName"] = [g.Dn],
            ["objectSid"] = [g.Sid],
        },
    };
}

public sealed class FakeLdapUser
{
    public required string SamAccountName { get; init; }
    public required string Dn { get; init; }
    public required string Password { get; init; }
    public string DisplayName { get; init; } = "";
    public string? UserPrincipalName { get; init; }
    public string ObjectSid { get; set; } = FakeLdapClient.DefaultDomainSid + "-1101";
    public List<string> TokenGroupSids { get; init; } = [];
    /// <summary>Устарело для роли; оставлено для совместимости старых тестов — роли идут из TokenGroupSids.</summary>
    public List<string> MemberOf { get; init; } = [];
    public bool IsDisabled { get; set; }
}

public sealed class FakeLdapGroup
{
    public required string Cn { get; init; }
    public required string Dn { get; init; }
    public string Sid { get; set; } = FakeLdapClient.DefaultDomainSid + "-2001";
    public string SamAccountName { get; set; } = "";
    public string Description { get; set; } = "";
    public List<string> MemberDns { get; init; } = [];
}
