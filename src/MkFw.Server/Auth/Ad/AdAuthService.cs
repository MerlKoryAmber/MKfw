using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Auth.Ad;

public interface IAdAuthService
{
    Task<bool> IsEnabledAsync(CancellationToken cancellationToken = default);

    Task<AdConnectionTestResult> TestConnectionAsync(
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default);

    Task<AdLoginTestResult> TestLoginAsync(
        string actorLogin,
        UserRole actorRole,
        string login,
        string password,
        string? sourceIp,
        CancellationToken cancellationToken = default);

    Task<AdAuthenticateResult> AuthenticateAsync(string login, string password, CancellationToken cancellationToken = default);

    /// <summary>Пересчёт роли AD-учётки сервисным bind (без пароля пользователя).</summary>
    Task<AdRoleRefreshResult> RefreshRoleAsync(User user, CancellationToken cancellationToken = default);
}

public sealed class AdAuthService(
    ISettingsService settings,
    ISettingSecretProtector secrets,
    ILdapClient ldap,
    MkFw.Server.Data.MkFwDbContext db,
    ILoginLockoutService lockout,
    MkFw.Server.Audit.IAuditService audit,
    ILogger<AdAuthService> logger) : IAdAuthService
{
    public const string NestedMemberOfOid = "1.2.840.113556.1.4.1941";
    public const string UnusablePasswordHash = "!";
    public const string AccountDisabledBitFilter = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))";

    public async Task<bool> IsEnabledAsync(CancellationToken cancellationToken = default) =>
        await settings.GetBoolAsync(SettingRegistry.AdEnabledKey, cancellationToken).ConfigureAwait(false);

    public async Task<AdConnectionTestResult> TestConnectionAsync(
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.SettingsEdit, cancellationToken)
            .ConfigureAwait(false);

        var cfg = await LoadConfigAsync(cancellationToken).ConfigureAwait(false);
        if (cfg.SecretDamaged)
        {
            return FailConn(SettingSecretProtector.DamagedMessageRu);
        }

        if (string.IsNullOrWhiteSpace(cfg.Server))
        {
            return FailConn("Укажите хост сервера AD.");
        }

        if (string.IsNullOrWhiteSpace(cfg.BindUser) || string.IsNullOrWhiteSpace(cfg.BindPassword))
        {
            return FailConn("Укажите сервисную учётку и пароль.");
        }

        if (string.IsNullOrWhiteSpace(cfg.BaseDn))
        {
            return FailConn("Укажите Base DN.");
        }

        var warnings = new List<string>();
        var reqCertEnv = Environment.GetEnvironmentVariable(LdapTlsSetup.LinuxReqCertEnv);
        if (!string.IsNullOrWhiteSpace(reqCertEnv))
        {
            warnings.Add(
                $"В окружении задана {LdapTlsSetup.LinuxReqCertEnv}={reqCertEnv.Trim()} — это влияет на native libldap вне настроек панели.");
        }

        if (!OperatingSystem.IsWindows() && !cfg.ValidateCertificate)
        {
            warnings.Add("На Linux проверка сертификата всегда включена; галка в настройках игнорируется.");
        }

        var conn = ToConnection(cfg, cfg.BindUser, cfg.BindPassword);
        var bind = await ldap.BindAsync(conn, cancellationToken).ConfigureAwait(false);
        if (!bind.Succeeded)
        {
            return FailConn(AppendWarnings(bind.ErrorMessageRu ?? "Не удалось подключиться.", warnings));
        }

        var search = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = conn,
            BaseDn = cfg.BaseDn,
            Filter = "(objectClass=group)",
            Attributes = ["cn"],
            SizeLimit = 200,
        }, cancellationToken).ConfigureAwait(false);

        if (!search.Succeeded)
        {
            return FailConn(AppendWarnings(search.ErrorMessageRu ?? "Поиск по Base DN не удался.", warnings));
        }

        var msg = $"Подключено, найдено групп: {search.Entries.Count}";
        return new AdConnectionTestResult
        {
            Succeeded = true,
            MessageRu = AppendWarnings(msg, warnings),
            GroupCount = search.Entries.Count,
        };
    }

    public async Task<AdLoginTestResult> TestLoginAsync(
        string actorLogin,
        UserRole actorRole,
        string login,
        string password,
        string? sourceIp,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.SettingsEdit, cancellationToken)
            .ConfigureAwait(false);

        var normalized = AdLoginNormalizer.Normalize(login);
        var lookupKey = string.IsNullOrWhiteSpace(normalized.LookupKey)
            ? normalized.SamAccountName
            : normalized.LookupKey;

        var lockState = await lockout.CheckAsync(lookupKey, sourceIp, cancellationToken).ConfigureAwait(false);
        if (lockState.IsLocked)
        {
            await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.AdTestLogin, lookupKey,
                    after: "отказ: блокировка перебора", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new AdLoginTestResult
            {
                Succeeded = false,
                MessageRu = "Учётная запись временно заблокирована. Попробуйте позже.",
            };
        }

        var auth = await AuthenticateCoreAsync(login, password, cancellationToken).ConfigureAwait(false);
        if (!auth.Succeeded)
        {
            var afterFail = await lockout.RecordFailureAsync(lookupKey, sourceIp, cancellationToken).ConfigureAwait(false);
            await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.AdTestLogin, lookupKey,
                    after: $"отказ: {auth.ErrorMessageRu ?? "неудача"}",
                    sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (afterFail.IsLocked)
            {
                await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.LoginLockout, lookupKey,
                        after: $"до {afterFail.LockedUntilUtc:u} (тест входа AD)",
                        sourceIp: sourceIp, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }

            return new AdLoginTestResult
            {
                Succeeded = false,
                MessageRu = auth.ErrorMessageRu ?? "Вход не удался.",
            };
        }

        await lockout.RecordSuccessAsync(lookupKey, sourceIp, cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.AdTestLogin, lookupKey,
                after: $"ок; роль {PanelPermissions.RoleDisplayRu(auth.Role!.Value)}; группа {auth.MatchedGroup}",
                sourceIp: sourceIp, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return new AdLoginTestResult
        {
            Succeeded = true,
            MessageRu = $"Роль «{PanelPermissions.RoleDisplayRu(auth.Role!.Value)}» по группе «{auth.MatchedGroup}».",
            Role = auth.Role,
            MatchedGroup = auth.MatchedGroup,
            DisplayName = auth.DisplayName,
            UserDn = auth.UserDn,
        };
    }

    public Task<AdAuthenticateResult> AuthenticateAsync(
        string login,
        string password,
        CancellationToken cancellationToken = default) =>
        AuthenticateCoreAsync(login, password, cancellationToken);

    public async Task<AdRoleRefreshResult> RefreshRoleAsync(User user, CancellationToken cancellationToken = default)
    {
        if (user.AuthSource != UserAuthSource.ActiveDirectory)
        {
            return new AdRoleRefreshResult { Succeeded = true, Role = user.Role, MatchedGroup = user.AdMappedGroup };
        }

        var enabled = await IsEnabledAsync(cancellationToken).ConfigureAwait(false);
        if (!enabled)
        {
            return new AdRoleRefreshResult
            {
                Succeeded = false,
                Unavailable = false,
                ErrorMessageRu = "Вход через AD выключен.",
            };
        }

        var cfg = await LoadConfigAsync(cancellationToken).ConfigureAwait(false);
        if (cfg.SecretDamaged)
        {
            return new AdRoleRefreshResult
            {
                Succeeded = false,
                Unavailable = false,
                ErrorMessageRu = SettingSecretProtector.DamagedMessageRu,
            };
        }

        if (string.IsNullOrWhiteSpace(cfg.BindPassword) || string.IsNullOrWhiteSpace(cfg.Server))
        {
            return new AdRoleRefreshResult { Succeeded = false, Unavailable = true, ErrorMessageRu = "AD не настроен." };
        }

        var conn = ToConnection(cfg, cfg.BindUser, cfg.BindPassword);
        var normalized = AdLoginNormalizer.Normalize(user.Login);
        var found = await FindUserAsync(cfg, conn, normalized.SamAccountName, cancellationToken).ConfigureAwait(false);
        if (!found.Succeeded)
        {
            return new AdRoleRefreshResult
            {
                Succeeded = false,
                Unavailable = found.Unavailable,
                ErrorMessageRu = found.ErrorMessageRu,
            };
        }

        if (found.Entry is null)
        {
            // нет записи / отключена фильтром UAC — не «каталог недоступен»
            return new AdRoleRefreshResult
            {
                Succeeded = true,
                Role = null,
                MatchedGroup = null,
                ErrorMessageRu = found.ErrorMessageRu ?? "Пользователь не найден в AD.",
            };
        }

        var groups = await LoadGroupsAsync(cfg, conn, found.Entry, cancellationToken).ConfigureAwait(false);
        if (groups.Unavailable)
        {
            return new AdRoleRefreshResult { Succeeded = false, Unavailable = true, ErrorMessageRu = groups.ErrorMessageRu };
        }

        if (!groups.Succeeded)
        {
            return new AdRoleRefreshResult
            {
                Succeeded = false,
                Unavailable = false,
                ErrorMessageRu = groups.ErrorMessageRu,
            };
        }

        var (role, matched) = AdGroupRoleMap.Resolve(groups.Groups, cfg.RoleMap);
        return new AdRoleRefreshResult
        {
            Succeeded = true,
            Role = role,
            MatchedGroup = matched,
            UserDn = found.Entry.Dn,
            DisplayName = ReadDisplayName(found.Entry, normalized.SamAccountName),
        };
    }

    private async Task<AdAuthenticateResult> AuthenticateCoreAsync(
        string login,
        string password,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return FailAuth("Пустой пароль запрещён.");
        }

        var enabled = await IsEnabledAsync(cancellationToken).ConfigureAwait(false);
        if (!enabled)
        {
            return FailAuth("Вход через AD выключен.");
        }

        var cfg = await LoadConfigAsync(cancellationToken).ConfigureAwait(false);
        if (cfg.SecretDamaged)
        {
            return FailAuth(SettingSecretProtector.DamagedMessageRu);
        }

        if (string.IsNullOrWhiteSpace(cfg.Server) || string.IsNullOrWhiteSpace(cfg.BaseDn)
            || string.IsNullOrWhiteSpace(cfg.BindUser) || string.IsNullOrWhiteSpace(cfg.BindPassword))
        {
            return FailAuth("Вход через AD не настроен.");
        }

        if (cfg.RoleMap.Count == 0)
        {
            return FailAuth("Не задано сопоставление групп AD с ролями.");
        }

        var normalized = AdLoginNormalizer.Normalize(login);
        if (string.IsNullOrWhiteSpace(normalized.SamAccountName))
        {
            return FailAuth("Укажите логин.");
        }

        var serviceConn = ToConnection(cfg, cfg.BindUser, cfg.BindPassword);
        var found = await FindUserAsync(cfg, serviceConn, normalized.SamAccountName, cancellationToken).ConfigureAwait(false);
        if (!found.Succeeded || found.Entry is null)
        {
            return FailAuth(found.ErrorMessageRu ?? "Пользователь не найден в каталоге.");
        }

        var userDn = found.Entry.Dn;
        // Только DN найденной записи — без fallback UPN / DOMAIN\sam.
        var userBind = await ldap.BindAsync(ToConnection(cfg, userDn, password), cancellationToken).ConfigureAwait(false);
        if (!userBind.Succeeded)
        {
            return FailAuth(userBind.ErrorMessageRu ?? "Неверный логин или пароль.");
        }

        var groups = await LoadGroupsAsync(cfg, serviceConn, found.Entry, cancellationToken).ConfigureAwait(false);
        if (!groups.Succeeded)
        {
            return FailAuth(groups.ErrorMessageRu ?? "Не удалось получить группы пользователя.");
        }

        var (role, matched) = AdGroupRoleMap.Resolve(groups.Groups, cfg.RoleMap);
        if (role is null)
        {
            return FailAuth("Нет сопоставленной группы AD — вход запрещён. Обратитесь к администратору.");
        }

        return new AdAuthenticateResult
        {
            Succeeded = true,
            Role = role,
            MatchedGroup = matched,
            UserDn = userDn,
            DisplayName = ReadDisplayName(found.Entry, normalized.SamAccountName),
            Login = normalized.SamAccountName,
            LookupKey = normalized.LookupKey,
        };
    }

    private async Task<FindUserResult> FindUserAsync(
        AdConfig cfg,
        LdapConnectionRequest serviceConn,
        string samAccountName,
        CancellationToken cancellationToken)
    {
        var filterTemplate = string.IsNullOrWhiteSpace(cfg.UserFilter)
            ? SettingRegistry.AdUserFilterDefault
            : cfg.UserFilter;
        var filterError = AdUserFilterValidator.Validate(filterTemplate);
        if (filterError is not null)
        {
            return new FindUserResult { Succeeded = false, ErrorMessageRu = filterError };
        }

        string filter;
        try
        {
            filter = string.Format(
                System.Globalization.CultureInfo.InvariantCulture,
                AdUserFilterValidator.EnsureWrapped(filterTemplate),
                LdapFilterEscape.Escape(samAccountName));
        }
        catch (FormatException)
        {
            return new FindUserResult
            {
                Succeeded = false,
                ErrorMessageRu = "Некорректный LDAP-фильтр пользователя (ошибка подстановки логина).",
            };
        }

        // Всегда исключаем отключённые учётки (даже при своём фильтре админа).
        filter = $"(&{filter}{AccountDisabledBitFilter})";

        var search = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = serviceConn,
            BaseDn = cfg.BaseDn,
            Filter = filter,
            Attributes = ["distinguishedName", "displayName", "cn", "sAMAccountName", "memberOf"],
            SizeLimit = 5,
        }, cancellationToken).ConfigureAwait(false);

        if (!search.Succeeded)
        {
            var unavailable = search.ErrorMessageRu?.Contains("недоступен", StringComparison.OrdinalIgnoreCase) == true
                || search.ErrorMessageRu?.Contains("ожидания", StringComparison.OrdinalIgnoreCase) == true;
            return new FindUserResult
            {
                Succeeded = false,
                Unavailable = unavailable,
                ErrorMessageRu = search.ErrorMessageRu,
            };
        }

        if (search.Entries.Count == 0)
        {
            return new FindUserResult { Succeeded = true, Entry = null, ErrorMessageRu = "Пользователь не найден в каталоге." };
        }

        if (search.Entries.Count > 1)
        {
            return new FindUserResult
            {
                Succeeded = false,
                ErrorMessageRu = "Найдено несколько учёток с таким логином — уточните фильтр AD.",
            };
        }

        return new FindUserResult { Succeeded = true, Entry = search.Entries[0] };
    }

    private async Task<GroupsResult> LoadGroupsAsync(
        AdConfig cfg,
        LdapConnectionRequest serviceConn,
        LdapEntry userEntry,
        CancellationToken cancellationToken)
    {
        var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (userEntry.Attributes.TryGetValue("memberOf", out var direct))
        {
            foreach (var g in direct)
            {
                groups.Add(g);
            }
        }

        var nestedFilter = $"(member:{NestedMemberOfOid}:={LdapFilterEscape.Escape(userEntry.Dn)})";
        var nested = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = serviceConn,
            BaseDn = cfg.BaseDn,
            Filter = $"(&(objectClass=group){nestedFilter})",
            Attributes = ["distinguishedName", "cn"],
            SizeLimit = 200,
        }, cancellationToken).ConfigureAwait(false);

        if (!nested.Succeeded)
        {
            if (groups.Count == 0)
            {
                return new GroupsResult
                {
                    Succeeded = false,
                    Unavailable = true,
                    ErrorMessageRu = nested.ErrorMessageRu ?? "Не удалось получить группы.",
                };
            }
        }
        else
        {
            foreach (var e in nested.Entries)
            {
                // В набор — только DN (CN — только при MatchByCn в сопоставлении через ExtractCn).
                groups.Add(e.Dn);
            }
        }

        return new GroupsResult { Succeeded = true, Groups = groups.ToList() };
    }

    private async Task<AdConfig> LoadConfigAsync(CancellationToken cancellationToken)
    {
        var protectedPassword = await settings.GetStringAsync(SettingRegistry.AdBindPasswordKey, cancellationToken)
            .ConfigureAwait(false);
        var mapRaw = await settings.GetStringAsync(SettingRegistry.AdGroupRoleMapKey, cancellationToken)
            .ConfigureAwait(false);

        var secretDamaged = secrets.IsDamaged(protectedPassword);
        var bindPassword = secretDamaged ? string.Empty : secrets.Unprotect(protectedPassword) ?? string.Empty;
        if (!secretDamaged && !string.IsNullOrWhiteSpace(protectedPassword) && string.IsNullOrEmpty(bindPassword)
            && secrets.LooksProtected(protectedPassword))
        {
            secretDamaged = true;
        }

        return new AdConfig
        {
            Server = (await settings.GetStringAsync(SettingRegistry.AdServerKey, cancellationToken).ConfigureAwait(false)).Trim(),
            Port = await settings.GetIntAsync(SettingRegistry.AdPortKey, cancellationToken).ConfigureAwait(false),
            UseSsl = await settings.GetBoolAsync(SettingRegistry.AdUseSslKey, cancellationToken).ConfigureAwait(false),
            ValidateCertificate = await settings.GetBoolAsync(SettingRegistry.AdValidateCertificateKey, cancellationToken)
                .ConfigureAwait(false),
            CaCertificatesDir = (await settings.GetStringAsync(SettingRegistry.AdCaCertificatesDirKey, cancellationToken)
                .ConfigureAwait(false)).Trim(),
            BaseDn = (await settings.GetStringAsync(SettingRegistry.AdBaseDnKey, cancellationToken).ConfigureAwait(false)).Trim(),
            BindUser = (await settings.GetStringAsync(SettingRegistry.AdBindUserKey, cancellationToken).ConfigureAwait(false)).Trim(),
            BindPassword = bindPassword,
            SecretDamaged = secretDamaged,
            UserFilter = await settings.GetStringAsync(SettingRegistry.AdUserFilterKey, cancellationToken).ConfigureAwait(false),
            TimeoutSeconds = await settings.GetIntAsync(SettingRegistry.AdTimeoutSecondsKey, cancellationToken)
                .ConfigureAwait(false),
            RoleMap = AdGroupRoleMap.Parse(mapRaw),
        };
    }

    private LdapConnectionRequest ToConnection(AdConfig cfg, string identity, string password)
    {
        var validate = cfg.ValidateCertificate;
        if (!OperatingSystem.IsWindows())
        {
            // На Linux проверка всегда включена; env LDAPTLS_REQCERT не трогаем.
            if (!validate)
            {
                logger.LogWarning(
                    "Настройка ad.validate_certificate=false на Linux игнорируется — проверка сертификата LDAPS всегда включена. Добавьте CA в каталог доверенных.");
            }

            validate = true;
        }

        return new LdapConnectionRequest
        {
            Host = cfg.Server,
            Port = cfg.Port,
            UseSsl = cfg.UseSsl,
            ValidateCertificate = validate,
            TrustedCertificatesDirectory = string.IsNullOrWhiteSpace(cfg.CaCertificatesDir)
                ? SettingRegistry.AdCaCertificatesDirDefault
                : cfg.CaCertificatesDir,
            TimeoutSeconds = cfg.TimeoutSeconds,
            BindIdentity = identity,
            BindPassword = password,
        };
    }

    private static string AppendWarnings(string message, List<string> warnings)
    {
        if (warnings.Count == 0)
        {
            return message;
        }

        return message + " Внимание: " + string.Join(" ", warnings);
    }

    private static string ReadDisplayName(LdapEntry entry, string fallback)
    {
        if (entry.Attributes.TryGetValue("displayName", out var dn) && dn.Count > 0 && !string.IsNullOrWhiteSpace(dn[0]))
        {
            return dn[0].Trim();
        }

        if (entry.Attributes.TryGetValue("cn", out var cn) && cn.Count > 0 && !string.IsNullOrWhiteSpace(cn[0]))
        {
            return cn[0].Trim();
        }

        return fallback;
    }

    private static AdConnectionTestResult FailConn(string message) => new()
    {
        Succeeded = false,
        MessageRu = message,
    };

    private static AdAuthenticateResult FailAuth(string message) => new()
    {
        Succeeded = false,
        ErrorMessageRu = message,
    };

    private sealed class AdConfig
    {
        public required string Server { get; init; }
        public required int Port { get; init; }
        public required bool UseSsl { get; init; }
        public required bool ValidateCertificate { get; init; }
        public required string CaCertificatesDir { get; init; }
        public required string BaseDn { get; init; }
        public required string BindUser { get; init; }
        public required string BindPassword { get; init; }
        public required bool SecretDamaged { get; init; }
        public required string UserFilter { get; init; }
        public required int TimeoutSeconds { get; init; }
        public required IReadOnlyList<AdGroupRoleMapping> RoleMap { get; init; }
    }

    private sealed class FindUserResult
    {
        public bool Succeeded { get; init; }
        public bool Unavailable { get; init; }
        public LdapEntry? Entry { get; init; }
        public string? ErrorMessageRu { get; init; }
    }

    private sealed class GroupsResult
    {
        public bool Succeeded { get; init; }
        public bool Unavailable { get; init; }
        public IReadOnlyList<string> Groups { get; init; } = [];
        public string? ErrorMessageRu { get; init; }
    }
}

public sealed class AdConnectionTestResult
{
    public bool Succeeded { get; init; }
    public string MessageRu { get; init; } = string.Empty;
    public int GroupCount { get; init; }
}

public sealed class AdLoginTestResult
{
    public bool Succeeded { get; init; }
    public string MessageRu { get; init; } = string.Empty;
    public UserRole? Role { get; init; }
    public string? MatchedGroup { get; init; }
    public string? DisplayName { get; init; }
    public string? UserDn { get; init; }
}

public sealed class AdAuthenticateResult
{
    public bool Succeeded { get; init; }
    public string? ErrorMessageRu { get; init; }
    public UserRole? Role { get; init; }
    public string? MatchedGroup { get; init; }
    public string? UserDn { get; init; }
    public string? DisplayName { get; init; }
    public string? Login { get; init; }
    public string? LookupKey { get; init; }
}

public sealed class AdRoleRefreshResult
{
    public bool Succeeded { get; init; }
    public bool Unavailable { get; init; }
    public UserRole? Role { get; init; }
    public string? MatchedGroup { get; init; }
    public string? UserDn { get; init; }
    public string? DisplayName { get; init; }
    public string? ErrorMessageRu { get; init; }
}
