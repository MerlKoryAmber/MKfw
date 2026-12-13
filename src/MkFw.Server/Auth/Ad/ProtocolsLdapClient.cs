using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;

namespace MkFw.Server.Auth.Ad;

public sealed class ProtocolsLdapClient : ILdapClient
{
    public const string WhoAmIOid = "1.3.6.1.4.1.4203.1.11.3";

    public Task<LdapBindResult> BindAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default) =>
        Task.Run(() => BindCore(request), cancellationToken);

    public Task<LdapSearchResult> SearchAsync(LdapSearchRequest request, CancellationToken cancellationToken = default) =>
        Task.Run(() => SearchCore(request), cancellationToken);

    public Task<LdapWhoAmIResult> WhoAmIAsync(LdapConnectionRequest request, CancellationToken cancellationToken = default) =>
        Task.Run(() => WhoAmICore(request), cancellationToken);

    private static LdapBindResult BindCore(LdapConnectionRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.BindPassword))
        {
            return new LdapBindResult
            {
                Succeeded = false,
                ErrorMessageRu = "Пустой пароль запрещён (анонимный bind не допускается).",
            };
        }

        try
        {
            using var connection = CreateConnection(request);
            connection.Bind(new NetworkCredential(request.BindIdentity, request.BindPassword));
            return new LdapBindResult { Succeeded = true };
        }
        catch (Exception ex)
        {
            var (ru, unavailable) = ToRussianError(ex);
            return new LdapBindResult
            {
                Succeeded = false,
                ErrorMessageRu = ru,
                Unavailable = unavailable,
            };
        }
    }

    private static LdapWhoAmIResult WhoAmICore(LdapConnectionRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.BindPassword))
        {
            return new LdapWhoAmIResult
            {
                Succeeded = false,
                ErrorMessageRu = "Пустой пароль запрещён (анонимный bind не допускается).",
            };
        }

        try
        {
            using var connection = CreateConnection(request);
            connection.Bind(new NetworkCredential(request.BindIdentity, request.BindPassword));
            var extended = new ExtendedRequest(WhoAmIOid);
            var response = (ExtendedResponse)connection.SendRequest(extended);
            var authz = response.ResponseValue is { Length: > 0 }
                ? Encoding.UTF8.GetString(response.ResponseValue)
                : string.Empty;
            return new LdapWhoAmIResult { Succeeded = true, AuthzId = authz.Trim() };
        }
        catch (Exception ex)
        {
            var (ru, unavailable) = ToRussianError(ex);
            return new LdapWhoAmIResult
            {
                Succeeded = false,
                ErrorMessageRu = ru,
                Unavailable = unavailable,
            };
        }
    }

    private static LdapSearchResult SearchCore(LdapSearchRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Connection.BindPassword))
        {
            return new LdapSearchResult
            {
                Succeeded = false,
                ErrorMessageRu = "Пустой пароль запрещён (анонимный bind не допускается).",
            };
        }

        try
        {
            using var connection = CreateConnection(request.Connection);
            connection.Bind(new NetworkCredential(request.Connection.BindIdentity, request.Connection.BindPassword));

            var scope = request.Scope switch
            {
                LdapSearchScopeKind.Base => SearchScope.Base,
                LdapSearchScopeKind.OneLevel => SearchScope.OneLevel,
                _ => SearchScope.Subtree,
            };

            var search = new SearchRequest(
                request.BaseDn,
                request.Filter,
                scope,
                request.Attributes.Count == 0 ? null : request.Attributes.ToArray());
            if (request.SizeLimit > 0)
            {
                search.SizeLimit = request.SizeLimit;
            }

            var response = (SearchResponse)connection.SendRequest(search);
            var entries = new List<LdapEntry>();
            foreach (SearchResultEntry entry in response.Entries)
            {
                var attrs = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (DirectoryAttribute attr in entry.Attributes.Values)
                {
                    attrs[attr.Name] = LdapAttributeReader.ReadValues(attr);
                }

                entries.Add(new LdapEntry { Dn = entry.DistinguishedName, Attributes = attrs });
            }

            return new LdapSearchResult { Succeeded = true, Entries = entries };
        }
        catch (Exception ex)
        {
            var (ru, unavailable) = ToRussianError(ex, request.SizeLimit);
            return new LdapSearchResult
            {
                Succeeded = false,
                ErrorMessageRu = ru,
                Unavailable = unavailable,
            };
        }
    }

    private static LdapConnection CreateConnection(LdapConnectionRequest request)
    {
        var identifier = new LdapDirectoryIdentifier(request.Host, request.Port, fullyQualifiedDnsHostName: false, connectionless: false);
        var connection = new LdapConnection(identifier)
        {
            Timeout = TimeSpan.FromSeconds(Math.Clamp(request.TimeoutSeconds, 1, 120)),
            AuthType = AuthType.Basic,
            SessionOptions =
            {
                ProtocolVersion = 3,
                SecureSocketLayer = request.UseSsl,
            },
        };

        LdapTlsSetup.Configure(connection, request);
        return connection;
    }

    private static (string MessageRu, bool Unavailable) ToRussianError(Exception ex, int sizeLimit = 0) => ex switch
    {
        DirectoryOperationException dop when IsSizeLimitExceeded(dop) =>
            (SizeLimitMessage(sizeLimit), false),
        LdapException ldap when ldap.ErrorCode == 49 =>
            ("Неверный логин или пароль (отклонено каталогом).", false),
        LdapException ldap when ldap.ErrorCode is 81 or 91 =>
            ("Сервер каталога недоступен или не отвечает.", true),
        LdapException ldap when ldap.ErrorCode == 4 =>
            (SizeLimitMessage(sizeLimit), false),
        LdapException ldap =>
            ($"Ошибка LDAP ({ldap.ErrorCode}): {Sanitize(ldap.Message)}", false),
        OperationCanceledException =>
            ("Превышено время ожидания ответа каталога.", true),
        TimeoutException =>
            ("Превышено время ожидания ответа каталога.", true),
        _ =>
            ($"Не удалось связаться с каталогом: {Sanitize(ex.Message)}", true),
    };

    private static bool IsSizeLimitExceeded(DirectoryOperationException ex) =>
        ex.Response?.ResultCode == ResultCode.SizeLimitExceeded
        || ex.Message.Contains("SizeLimit", StringComparison.OrdinalIgnoreCase)
        || ex.Message.Contains("size limit", StringComparison.OrdinalIgnoreCase);

    private static string SizeLimitMessage(int sizeLimit) =>
        sizeLimit > 0
            ? $"Найдено больше {sizeLimit} — уточните запрос."
            : "Найдено слишком много записей — уточните запрос.";

    private static string Sanitize(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return "неизвестная ошибка";
        }

        return message.Length > 240 ? message[..240] + "…" : message;
    }
}
