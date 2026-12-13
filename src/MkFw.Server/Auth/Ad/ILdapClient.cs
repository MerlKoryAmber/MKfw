namespace MkFw.Server.Auth.Ad;

/// <summary>Абстракция LDAP для тестов (фейк) и продакшена (DirectoryServices.Protocols).</summary>
public interface ILdapClient
{
    Task<LdapBindResult> BindAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default);

    Task<LdapSearchResult> SearchAsync(LdapSearchRequest request, CancellationToken cancellationToken = default);

    /// <summary>LDAP Who Am I (OID 1.3.6.1.4.1.4203.1.11.3) на соединении после bind.</summary>
    Task<LdapWhoAmIResult> WhoAmIAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default);
}

public enum LdapSearchScopeKind
{
    Subtree = 0,
    Base = 1,
    OneLevel = 2,
}

public sealed class LdapConnectionRequest
{
    public required string Host { get; init; }

    public required int Port { get; init; }

    public required bool UseSsl { get; init; }

    public required bool ValidateCertificate { get; init; }

    /// <summary>Каталог PEM CA для libldap (Linux). Пусто — системный дефолт настройки.</summary>
    public string? TrustedCertificatesDirectory { get; init; }

    public required int TimeoutSeconds { get; init; }

    /// <summary>DN / UPN / DOMAIN\user для bind.</summary>
    public required string BindIdentity { get; init; }

    public required string BindPassword { get; init; }
}

public sealed class LdapBindResult
{
    public bool Succeeded { get; init; }

    public string? ErrorMessageRu { get; init; }

    /// <summary>Каталог недоступен / таймаут (не путать с неверным паролем).</summary>
    public bool Unavailable { get; init; }
}

public sealed class LdapWhoAmIResult
{
    public bool Succeeded { get; init; }

    public string? ErrorMessageRu { get; init; }

    public bool Unavailable { get; init; }

    /// <summary>Ответ Who Am I: «dn:…» или «u:DOMAIN\sam».</summary>
    public string? AuthzId { get; init; }
}

public sealed class LdapSearchRequest
{
    public required LdapConnectionRequest Connection { get; init; }

    public required string BaseDn { get; init; }

    public required string Filter { get; init; }

    public IReadOnlyList<string> Attributes { get; init; } = [];

    public int SizeLimit { get; init; } = 50;

    public LdapSearchScopeKind Scope { get; init; } = LdapSearchScopeKind.Subtree;
}

public sealed class LdapSearchResult
{
    public bool Succeeded { get; init; }

    public string? ErrorMessageRu { get; init; }

    public bool Unavailable { get; init; }

    public IReadOnlyList<LdapEntry> Entries { get; init; } = [];
}

public sealed class LdapEntry
{
    public required string Dn { get; init; }

    public IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes { get; init; } =
        new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
}
