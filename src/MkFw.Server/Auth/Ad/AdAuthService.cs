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

    Task<AdAuthenticateResult> AuthenticateAsync(
        string login,
        string password,
        string? sourceIp = null,
        CancellationToken cancellationToken = default);

    /// <summary>Пересчёт роли AD-учётки сервисным bind (без пароля пользователя).</summary>
    Task<AdRoleRefreshResult> RefreshRoleAsync(User user, CancellationToken cancellationToken = default);

    /// <summary>Поиск групп AD для выбора в настройках (сервисная учётка).</summary>
    Task<AdGroupSearchResult> SearchGroupsAsync(
        string actorLogin,
        UserRole actorRole,
        string query,
        CancellationToken cancellationToken = default);

    /// <summary>Обновить имена/пути сопоставлений по SID из AD.</summary>
    Task<IReadOnlyList<AdGroupRoleMapping>> RefreshMappingDisplayAsync(
        IReadOnlyList<AdGroupRoleMapping> map,
        CancellationToken cancellationToken = default);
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
    public const string UnusablePasswordHash = "!";
    public const string AccountDisabledBitFilter = AdLoginRules.AccountDisabledBitFilter;
    public const int GroupSearchMax = 50;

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

        var baseDnErr = AdLoginRules.ValidateBaseDnForDomain(cfg.Domain, cfg.BaseDn);
        if (baseDnErr is not null)
        {
            return FailConn(baseDnErr);
        }

        if (cfg.Servers.Count == 0)
        {
            return FailConn("Укажите хотя бы один контроллер домена.");
        }

        if (string.IsNullOrWhiteSpace(cfg.BindUser) || string.IsNullOrWhiteSpace(cfg.BindPassword))
        {
            return FailConn("Укажите сервисную учётку и пароль.");
        }

        if (string.IsNullOrWhiteSpace(cfg.BaseDn))
        {
            return FailConn("Укажите Base DN (или домен — Base DN выведется автоматически).");
        }

        var warnings = BuildTlsWarnings(cfg);
        var bound = await BindServiceWithFailoverAsync(cfg, cancellationToken).ConfigureAwait(false);
        if (!bound.Succeeded || bound.Host is null)
        {
            return FailConn(AppendWarnings(bound.ErrorMessageRu ?? "Не удалось подключиться.", warnings));
        }

        // Без SizeLimit 200: иначе SizeLimitExceeded маскировался под «недоступен».
        var search = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = ToConnection(cfg, bound.Host, cfg.BindUser, cfg.BindPassword),
            BaseDn = cfg.BaseDn,
            Filter = "(objectClass=*)",
            Attributes = ["objectClass", "objectSid"],
            SizeLimit = 0,
            Scope = LdapSearchScopeKind.Base,
        }, cancellationToken).ConfigureAwait(false);

        if (!search.Succeeded)
        {
            return FailConn(AppendWarnings(search.ErrorMessageRu ?? "Проверка Base DN не удалась.", warnings));
        }

        return new AdConnectionTestResult
        {
            Succeeded = true,
            MessageRu = AppendWarnings($"Подключено к {bound.Host}, Base DN доступен.", warnings),
            GroupCount = 0,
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

        var domain = (await settings.GetStringAsync(SettingRegistry.AdDomainKey, cancellationToken).ConfigureAwait(false))
            .Trim();
        var prepared = AdLoginRules.PrepareLogin(login, domain);
        if (string.IsNullOrWhiteSpace(prepared))
        {
            return new AdLoginTestResult { Succeeded = false, MessageRu = "Укажите логин." };
        }

        if (!AdLoginRules.IsAsciiLogin(prepared))
        {
            return new AdLoginTestResult
            {
                Succeeded = false,
                MessageRu = "Логин AD должен содержать только символы ASCII.",
            };
        }

        var lockKey = AdLoginRules.LockoutKeyFromPrepared(prepared);
        var lockState = await lockout.CheckAsync(lockKey, sourceIp, cancellationToken).ConfigureAwait(false);
        if (lockState.IsLocked)
        {
            await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.AdTestLogin, lockKey,
                    after: "отказ: блокировка перебора", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new AdLoginTestResult
            {
                Succeeded = false,
                MessageRu = "Учётная запись временно заблокирована. Попробуйте позже.",
            };
        }

        var auth = await AuthenticateCoreAsync(login, password, sourceIp, cancellationToken).ConfigureAwait(false);
        if (auth.IsLockedOut)
        {
            await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.AdTestLogin, lockKey,
                    after: "отказ: блокировка перебора по SID", sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            return new AdLoginTestResult
            {
                Succeeded = false,
                MessageRu = "Учётная запись временно заблокирована. Попробуйте позже.",
            };
        }

        if (!auth.Succeeded)
        {
            var afterFail = await RecordAdFailuresAsync(lockKey, auth.ObjectSid, sourceIp, cancellationToken)
                .ConfigureAwait(false);
            await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.AdTestLogin, lockKey,
                    after: $"отказ: {auth.ErrorMessageRu ?? "неудача"}",
                    sourceIp: sourceIp, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (afterFail.IsLocked)
            {
                await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.LoginLockout, lockKey,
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

        await RecordAdSuccessAsync(lockKey, auth.ObjectSid, sourceIp, cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, MkFw.Server.Audit.AuditActions.AdTestLogin, lockKey,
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
        string? sourceIp = null,
        CancellationToken cancellationToken = default) =>
        AuthenticateCoreAsync(login, password, sourceIp, cancellationToken);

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

        if (string.IsNullOrWhiteSpace(cfg.BindPassword) || cfg.Servers.Count == 0)
        {
            return new AdRoleRefreshResult { Succeeded = false, Unavailable = true, ErrorMessageRu = "AD не настроен." };
        }

        var bound = await BindServiceWithFailoverAsync(cfg, cancellationToken).ConfigureAwait(false);
        if (!bound.Succeeded || bound.Host is null)
        {
            return new AdRoleRefreshResult
            {
                Succeeded = false,
                Unavailable = true,
                ErrorMessageRu = bound.ErrorMessageRu ?? "AD недоступен.",
            };
        }

        if (string.IsNullOrWhiteSpace(user.AdObjectSid))
        {
            return new AdRoleRefreshResult
            {
                Succeeded = false,
                Unavailable = false,
                ErrorMessageRu = "У записи панели нет objectSid AD — войдите снова.",
            };
        }

        var serviceConn = ToConnection(cfg, bound.Host, cfg.BindUser, cfg.BindPassword);
        var found = await FindUserByObjectSidAsync(cfg, serviceConn, user.AdObjectSid, cancellationToken)
            .ConfigureAwait(false);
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
            return new AdRoleRefreshResult
            {
                Succeeded = true,
                Role = null,
                MatchedGroup = null,
                ErrorMessageRu = found.ErrorMessageRu ?? "Пользователь не найден в AD.",
            };
        }

        var userSid = ReadAttr(found.Entry, "objectSid") ?? user.AdObjectSid;
        var domainSid = await ReadDomainSidAsync(serviceConn, cfg.BaseDn, cancellationToken).ConfigureAwait(false);
        if (domainSid is null || !AdLoginRules.SidInDomain(userSid, domainSid))
        {
            return new AdRoleRefreshResult
            {
                Succeeded = false,
                Unavailable = false,
                ErrorMessageRu = "SID учётки не принадлежит управляемому домену.",
            };
        }

        var groups = await LoadTokenGroupSidsAsync(serviceConn, found.Entry.Dn, cancellationToken).ConfigureAwait(false);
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

        var (role, matched) = AdGroupRoleMap.Resolve(groups.Sids, cfg.RoleMap, cfg.DomainAdminsAreAdmins, domainSid);
        return new AdRoleRefreshResult
        {
            Succeeded = true,
            Role = role,
            MatchedGroup = matched,
            UserDn = found.Entry.Dn,
            DisplayName = ReadDisplayName(found.Entry, user.Login),
            ObjectSid = userSid,
        };
    }

    public async Task<AdGroupSearchResult> SearchGroupsAsync(
        string actorLogin,
        UserRole actorRole,
        string query,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.SettingsEdit, cancellationToken)
            .ConfigureAwait(false);

        var q = (query ?? string.Empty).Trim();
        if (q.Length < 2)
        {
            return new AdGroupSearchResult
            {
                Succeeded = false,
                MessageRu = "Введите не меньше 2 символов для поиска.",
            };
        }

        var cfg = await LoadConfigAsync(cancellationToken).ConfigureAwait(false);
        if (cfg.SecretDamaged)
        {
            return new AdGroupSearchResult { Succeeded = false, MessageRu = SettingSecretProtector.DamagedMessageRu };
        }

        if (cfg.Servers.Count == 0 || string.IsNullOrWhiteSpace(cfg.BindPassword) || string.IsNullOrWhiteSpace(cfg.BaseDn))
        {
            return new AdGroupSearchResult { Succeeded = false, MessageRu = "Сначала сохраните настройки AD (контроллеры, Base DN, сервисная учётка)." };
        }

        var bound = await BindServiceWithFailoverAsync(cfg, cancellationToken).ConfigureAwait(false);
        if (!bound.Succeeded || bound.Host is null)
        {
            return new AdGroupSearchResult { Succeeded = false, MessageRu = bound.ErrorMessageRu ?? "AD недоступен." };
        }

        var esc = LdapFilterEscape.Escape(q);
        var filter = $"(&(objectCategory=group)(|(cn=*{esc}*)(sAMAccountName=*{esc}*)))";
        var search = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = ToConnection(cfg, bound.Host, cfg.BindUser, cfg.BindPassword),
            BaseDn = cfg.BaseDn,
            Filter = filter,
            Attributes = ["cn", "sAMAccountName", "description", "distinguishedName", "objectSid"],
            SizeLimit = GroupSearchMax,
        }, cancellationToken).ConfigureAwait(false);

        if (!search.Succeeded)
        {
            return new AdGroupSearchResult { Succeeded = false, MessageRu = search.ErrorMessageRu ?? "Поиск групп не удался." };
        }

        var items = new List<AdGroupSearchItem>();
        foreach (var e in search.Entries)
        {
            var sid = ReadAttr(e, "objectSid");
            if (string.IsNullOrWhiteSpace(sid))
            {
                continue;
            }

            var name = ReadAttr(e, "cn");
            if (string.IsNullOrWhiteSpace(name))
            {
                name = ReadAttr(e, "sAMAccountName");
            }

            if (string.IsNullOrWhiteSpace(name))
            {
                name = AdLoginRules.ObjectNameFromDn(e.Dn);
            }

            items.Add(new AdGroupSearchItem
            {
                Sid = sid,
                Name = name,
                Path = AdLoginRules.FriendlyDnPath(e.Dn),
                Description = ReadAttr(e, "description") ?? "",
                Dn = e.Dn,
            });
        }

        return new AdGroupSearchResult
        {
            Succeeded = true,
            MessageRu = items.Count == 0 ? "Ничего не найдено." : $"Найдено: {items.Count}",
            Items = items,
        };
    }

    public async Task<IReadOnlyList<AdGroupRoleMapping>> RefreshMappingDisplayAsync(
        IReadOnlyList<AdGroupRoleMapping> map,
        CancellationToken cancellationToken = default)
    {
        if (map.Count == 0)
        {
            return map;
        }

        var cfg = await LoadConfigAsync(cancellationToken).ConfigureAwait(false);
        if (cfg.Servers.Count == 0 || string.IsNullOrWhiteSpace(cfg.BindPassword) || string.IsNullOrWhiteSpace(cfg.BaseDn))
        {
            return map;
        }

        var bound = await BindServiceWithFailoverAsync(cfg, cancellationToken).ConfigureAwait(false);
        if (!bound.Succeeded || bound.Host is null)
        {
            return map;
        }

        var conn = ToConnection(cfg, bound.Host, cfg.BindUser, cfg.BindPassword);
        var result = new List<AdGroupRoleMapping>();
        foreach (var entry in map)
        {
            if (string.IsNullOrWhiteSpace(entry.GroupSid))
            {
                result.Add(entry);
                continue;
            }

            var sidFilter = BuildObjectSidFilter(entry.GroupSid);
            if (sidFilter is null)
            {
                result.Add(entry);
                continue;
            }

            var search = await ldap.SearchAsync(new LdapSearchRequest
            {
                Connection = conn,
                BaseDn = cfg.BaseDn,
                Filter = $"(&(objectCategory=group){sidFilter})",
                Attributes = ["cn", "distinguishedName", "objectSid"],
                SizeLimit = 1,
            }, cancellationToken).ConfigureAwait(false);

            if (!search.Succeeded || search.Entries.Count == 0)
            {
                result.Add(entry);
                continue;
            }

            var g = search.Entries[0];
            result.Add(new AdGroupRoleMapping
            {
                GroupSid = entry.GroupSid,
                GroupName = ReadAttr(g, "cn") ?? AdLoginRules.ObjectNameFromDn(g.Dn),
                GroupPath = AdLoginRules.FriendlyDnPath(g.Dn),
                Role = entry.Role,
            });
        }

        return result;
    }

    private async Task<AdAuthenticateResult> AuthenticateCoreAsync(
        string login,
        string password,
        string? sourceIp,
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

        var baseDnErr = AdLoginRules.ValidateBaseDnForDomain(cfg.Domain, cfg.BaseDn);
        if (baseDnErr is not null)
        {
            return FailAuth(baseDnErr);
        }

        if (cfg.Servers.Count == 0 || string.IsNullOrWhiteSpace(cfg.BaseDn)
            || string.IsNullOrWhiteSpace(cfg.BindUser) || string.IsNullOrWhiteSpace(cfg.BindPassword))
        {
            return FailAuth("Вход через AD не настроен.");
        }

        if (cfg.RoleMap.Count == 0 && !cfg.DomainAdminsAreAdmins)
        {
            return FailAuth("Не задано сопоставление групп AD с ролями.");
        }

        var prepared = AdLoginRules.PrepareLogin(login, cfg.Domain);
        if (string.IsNullOrWhiteSpace(prepared))
        {
            return FailAuth("Укажите логин.");
        }

        if (!AdLoginRules.IsAsciiLogin(prepared))
        {
            return FailAuth("Логин AD должен содержать только символы ASCII.");
        }

        // Сначала сервисный bind + поиск (SID для lockout / WhoAmI), затем user-bind.
        var serviceBound = await BindServiceWithFailoverAsync(cfg, cancellationToken).ConfigureAwait(false);
        if (!serviceBound.Succeeded || serviceBound.Host is null)
        {
            return FailAuth(serviceBound.ErrorMessageRu ?? "Сервер каталога недоступен или не отвечает.");
        }

        var serviceConn = ToConnection(cfg, serviceBound.Host, cfg.BindUser, cfg.BindPassword);

        // NetBIOS управляемого домена (crossRef) — для WhoAmI u:NETBIOS\sam и префикса DOMAIN\.
        cfg.NetBiosHint = await ResolveNetBiosNameAsync(cfg, serviceConn, cancellationToken).ConfigureAwait(false);

        var slash = prepared.IndexOf('\\');
        if (slash >= 0)
        {
            var prefix = prepared[..slash];
            if (!PrefixIsManagedDomain(cfg, prefix))
            {
                return FailAuth($"Префикс домена «{prefix}» не является управляемым доменом {cfg.Domain}.");
            }
        }

        var found = await FindUserAsync(cfg, serviceConn, prepared, cancellationToken).ConfigureAwait(false);
        if (!found.Succeeded || found.Entry is null)
        {
            return FailAuth(found.ErrorMessageRu ?? "Пользователь не найден в каталоге.", found.Unavailable);
        }

        var userSid = ReadAttr(found.Entry, "objectSid");
        if (string.IsNullOrWhiteSpace(userSid))
        {
            return FailAuth("У учётки нет objectSid.");
        }

        var domainSid = await ReadDomainSidAsync(serviceConn, cfg.BaseDn, cancellationToken).ConfigureAwait(false);
        if (domainSid is null || !AdLoginRules.SidInDomain(userSid, domainSid))
        {
            return FailAuth("SID учётки не принадлежит управляемому домену.", objectSid: userSid);
        }

        // Общий счётчик по SID — до bind пароля (все формы логина).
        var sidLock = await lockout.CheckAsync(SidLockKey(userSid), sourceIp, cancellationToken).ConfigureAwait(false);
        if (sidLock.IsLocked)
        {
            return new AdAuthenticateResult
            {
                Succeeded = false,
                IsLockedOut = true,
                ObjectSid = userSid,
                ErrorMessageRu = "Учётная запись временно заблокирована. Попробуйте позже.",
            };
        }

        // Перебор КД для пароля: на LDAP 49 — стоп, дальше только при недоступности (M2).
        string? boundHost = null;
        var sawCredentialReject = false;
        foreach (var host in cfg.Servers)
        {
            var userBind = await ldap.BindAsync(ToConnection(cfg, host, prepared, password), cancellationToken)
                .ConfigureAwait(false);
            if (userBind.Succeeded)
            {
                boundHost = host;
                break;
            }

            if (!userBind.Unavailable)
            {
                sawCredentialReject = true;
                break;
            }
        }

        if (boundHost is null)
        {
            if (sawCredentialReject)
            {
                return FailAuth("Неверный логин или пароль.", objectSid: userSid);
            }

            return FailAuth("Сервер каталога недоступен или не отвечает.", objectSid: userSid);
        }

        var who = await ldap.WhoAmIAsync(ToConnection(cfg, boundHost, prepared, password), cancellationToken)
            .ConfigureAwait(false);
        if (!who.Succeeded)
        {
            return FailAuth(who.ErrorMessageRu ?? "Не удалось подтвердить личность (Who Am I).", objectSid: userSid);
        }

        var sam = ReadAttr(found.Entry, "sAMAccountName")
                  ?? AdLoginNormalizer.Normalize(prepared).SamAccountName;
        if (!WhoAmIMatches(who.AuthzId, found.Entry.Dn, sam, prepared, cfg.Domain, cfg.NetBiosHint))
        {
            return FailAuth("Who Am I не совпал с найденной учёткой.", objectSid: userSid);
        }

        var groups = await LoadTokenGroupSidsAsync(serviceConn, found.Entry.Dn, cancellationToken).ConfigureAwait(false);
        if (!groups.Succeeded)
        {
            return FailAuth(groups.ErrorMessageRu ?? "Не удалось получить группы пользователя.", objectSid: userSid);
        }

        var (role, matched) = AdGroupRoleMap.Resolve(groups.Sids, cfg.RoleMap, cfg.DomainAdminsAreAdmins, domainSid);
        if (role is null)
        {
            return FailAuth(
                "Нет сопоставленной группы AD — вход запрещён. Обратитесь к администратору.",
                objectSid: userSid);
        }

        return new AdAuthenticateResult
        {
            Succeeded = true,
            Role = role,
            MatchedGroup = matched,
            UserDn = found.Entry.Dn,
            DisplayName = ReadDisplayName(found.Entry, sam),
            Login = sam,
            LookupKey = AdLoginRules.LockoutKeyFromPrepared(prepared),
            ObjectSid = userSid,
        };
    }

    private async Task<FindUserResult> FindUserAsync(
        AdConfig cfg,
        LdapConnectionRequest serviceConn,
        string preparedLogin,
        CancellationToken cancellationToken)
    {
        var filter = AdLoginRules.BuildUserSearchFilter(preparedLogin);
        return await SearchSingleUserAsync(cfg, serviceConn, filter, cancellationToken).ConfigureAwait(false);
    }

    private async Task<FindUserResult> FindUserByObjectSidAsync(
        AdConfig cfg,
        LdapConnectionRequest serviceConn,
        string objectSid,
        CancellationToken cancellationToken)
    {
        var sidFilter = BuildObjectSidFilter(objectSid);
        if (sidFilter is null)
        {
            return new FindUserResult { Succeeded = false, ErrorMessageRu = "Некорректный objectSid." };
        }

        var filter = $"(&(objectCategory=person)(objectClass=user){sidFilter}{AccountDisabledBitFilter})";
        return await SearchSingleUserAsync(cfg, serviceConn, filter, cancellationToken).ConfigureAwait(false);
    }

    private async Task<FindUserResult> SearchSingleUserAsync(
        AdConfig cfg,
        LdapConnectionRequest serviceConn,
        string filter,
        CancellationToken cancellationToken)
    {
        var search = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = serviceConn,
            BaseDn = cfg.BaseDn,
            Filter = filter,
            Attributes =
            [
                "distinguishedName", "displayName", "cn", "sAMAccountName", "userPrincipalName", "objectSid",
            ],
            SizeLimit = 5,
        }, cancellationToken).ConfigureAwait(false);

        if (!search.Succeeded)
        {
            var sizeHit = search.ErrorMessageRu?.Contains("уточните запрос", StringComparison.OrdinalIgnoreCase) == true;
            return new FindUserResult
            {
                Succeeded = false,
                Unavailable = !sizeHit && (search.Unavailable
                    || search.ErrorMessageRu?.Contains("недоступен", StringComparison.OrdinalIgnoreCase) == true
                    || search.ErrorMessageRu?.Contains("ожидания", StringComparison.OrdinalIgnoreCase) == true),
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
                ErrorMessageRu = "Найдено несколько учёток с таким логином.",
            };
        }

        return new FindUserResult { Succeeded = true, Entry = search.Entries[0] };
    }

    /// <summary>
    /// Who Am I: <c>u:</c> → <c>NETBIOS\sAM</c> найденной учётки; <c>dn:</c> → DN.
    /// Без NetBIOS ответ реального AD (<c>u:CORP\ivanov</c>) не совпадёт с FQDN из PrepareLogin.
    /// </summary>
    public static bool WhoAmIMatches(
        string? authzId,
        string userDn,
        string sam,
        string preparedLogin,
        string domain,
        string? netBios)
    {
        if (string.IsNullOrWhiteSpace(authzId))
        {
            return false;
        }

        var id = authzId.Trim();
        if (id.StartsWith("dn:", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(id[3..].Trim(), userDn, StringComparison.OrdinalIgnoreCase);
        }

        if (id.StartsWith("u:", StringComparison.OrdinalIgnoreCase))
        {
            var u = id[2..].Trim();

            // Канон реального AD: NETBIOS\sAM (без учёта регистра).
            if (!string.IsNullOrWhiteSpace(netBios)
                && string.Equals(u, netBios + "\\" + sam, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Редко: FQDN\sam или форма PrepareLogin / голый sAM.
            if (string.Equals(u, domain + "\\" + sam, StringComparison.OrdinalIgnoreCase)
                || string.Equals(u, preparedLogin, StringComparison.OrdinalIgnoreCase)
                || string.Equals(u, sam, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return false;
        }

        return string.Equals(id, userDn, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<LoginLockoutState> RecordAdFailuresAsync(
        string prepareKey,
        string? objectSid,
        string? sourceIp,
        CancellationToken cancellationToken)
    {
        var after = await lockout.RecordFailureAsync(prepareKey, sourceIp, cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(objectSid))
        {
            var sidAfter = await lockout.RecordFailureAsync(SidLockKey(objectSid), sourceIp, cancellationToken)
                .ConfigureAwait(false);
            if (sidAfter.IsLocked)
            {
                return sidAfter;
            }
        }

        return after;
    }

    private Task RecordAdSuccessAsync(
        string prepareKey,
        string? objectSid,
        string? sourceIp,
        CancellationToken cancellationToken)
    {
        var tasks = new List<Task> { lockout.RecordSuccessAsync(prepareKey, sourceIp, cancellationToken) };
        if (!string.IsNullOrWhiteSpace(objectSid))
        {
            tasks.Add(lockout.RecordSuccessAsync(SidLockKey(objectSid), sourceIp, cancellationToken));
        }

        return Task.WhenAll(tasks);
    }

    internal static string SidLockKey(string objectSid) => "SID:" + objectSid.Trim().ToUpperInvariant();

    private async Task<GroupsResult> LoadTokenGroupSidsAsync(
        LdapConnectionRequest serviceConn,
        string userDn,
        CancellationToken cancellationToken)
    {
        // tokenGroups — constructed; base-scope на DN пользователя (аналог RefreshCache в admanager).
        var search = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = serviceConn,
            BaseDn = userDn,
            Filter = "(objectClass=*)",
            Attributes = ["tokenGroups"],
            SizeLimit = 1,
            Scope = LdapSearchScopeKind.Base,
        }, cancellationToken).ConfigureAwait(false);

        if (!search.Succeeded)
        {
            return new GroupsResult
            {
                Succeeded = false,
                Unavailable = search.Unavailable,
                ErrorMessageRu = search.ErrorMessageRu ?? "Не удалось получить tokenGroups.",
            };
        }

        var sids = new List<string>();
        if (search.Entries.Count > 0
            && search.Entries[0].Attributes.TryGetValue("tokenGroups", out var values))
        {
            foreach (var v in values)
            {
                if (!string.IsNullOrWhiteSpace(v))
                {
                    sids.Add(v.Trim());
                }
            }
        }

        return new GroupsResult { Succeeded = true, Sids = sids };
    }

    private static bool PrefixIsManagedDomain(AdConfig cfg, string prefix) =>
        string.Equals(prefix, cfg.Domain, StringComparison.OrdinalIgnoreCase)
        || (!string.IsNullOrWhiteSpace(cfg.NetBiosHint)
            && string.Equals(prefix, cfg.NetBiosHint, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// NetBIOS управляемого домена из crossRef (nCName = корень домена, не OU Base DN).
    /// Кэш на время этой конфигурации/аутентификации — <see cref="AdConfig.NetBiosHint"/>.
    /// </summary>
    private async Task<string?> ResolveNetBiosNameAsync(
        AdConfig cfg,
        LdapConnectionRequest serviceConn,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(cfg.NetBiosHint))
        {
            return cfg.NetBiosHint;
        }

        if (string.IsNullOrWhiteSpace(cfg.Domain))
        {
            return null;
        }

        try
        {
            var domainRoot = AdLoginRules.BaseDnFromDomain(cfg.Domain);
            var root = await ldap.SearchAsync(new LdapSearchRequest
            {
                Connection = serviceConn,
                BaseDn = "",
                Filter = "(objectClass=*)",
                Attributes = ["configurationNamingContext"],
                SizeLimit = 1,
                Scope = LdapSearchScopeKind.Base,
            }, cancellationToken).ConfigureAwait(false);

            if (!root.Succeeded || root.Entries.Count == 0)
            {
                return null;
            }

            var config = ReadAttr(root.Entries[0], "configurationNamingContext");
            if (string.IsNullOrWhiteSpace(config))
            {
                return null;
            }

            var partitions = await ldap.SearchAsync(new LdapSearchRequest
            {
                Connection = serviceConn,
                BaseDn = "CN=Partitions," + config,
                Filter = $"(&(objectClass=crossRef)(nCName={LdapFilterEscape.Escape(domainRoot)}))",
                Attributes = ["nETBIOSName"],
                SizeLimit = 1,
                Scope = LdapSearchScopeKind.OneLevel,
            }, cancellationToken).ConfigureAwait(false);

            if (!partitions.Succeeded || partitions.Entries.Count == 0)
            {
                return null;
            }

            return ReadAttr(partitions.Entries[0], "nETBIOSName");
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "ResolveNetBiosName: не удалось прочитать NetBIOS");
            return null;
        }
    }

    private async Task<string?> ReadDomainSidAsync(
        LdapConnectionRequest serviceConn,
        string baseDn,
        CancellationToken cancellationToken)
    {
        var search = await ldap.SearchAsync(new LdapSearchRequest
        {
            Connection = serviceConn,
            BaseDn = baseDn,
            Filter = "(objectClass=*)",
            Attributes = ["objectSid"],
            SizeLimit = 1,
            Scope = LdapSearchScopeKind.Base,
        }, cancellationToken).ConfigureAwait(false);

        if (!search.Succeeded || search.Entries.Count == 0)
        {
            return null;
        }

        return ReadAttr(search.Entries[0], "objectSid");
    }

    private async Task<BoundHostResult> BindServiceWithFailoverAsync(AdConfig cfg, CancellationToken cancellationToken)
    {
        var errors = new List<string>();
        foreach (var host in cfg.Servers)
        {
            var bind = await ldap.BindAsync(ToConnection(cfg, host, cfg.BindUser, cfg.BindPassword), cancellationToken)
                .ConfigureAwait(false);
            if (bind.Succeeded)
            {
                return new BoundHostResult { Succeeded = true, Host = host };
            }

            errors.Add($"{host}: {bind.ErrorMessageRu}");
            if (!bind.Unavailable)
            {
                // неверный пароль сервисной учётки — дальше бессмысленно
                return new BoundHostResult
                {
                    Succeeded = false,
                    ErrorMessageRu = bind.ErrorMessageRu ?? "Ошибка bind сервисной учётки.",
                };
            }
        }

        return new BoundHostResult
        {
            Succeeded = false,
            ErrorMessageRu = errors.Count == 0
                ? "Не указаны контроллеры домена."
                : "Сервер каталога недоступен — " + string.Join("; ", errors),
        };
    }

    private async Task<AdConfig> LoadConfigAsync(CancellationToken cancellationToken)
    {
        var protectedPassword = await settings.GetStringAsync(SettingRegistry.AdBindPasswordKey, cancellationToken)
            .ConfigureAwait(false);
        var mapRaw = await settings.GetStringAsync(SettingRegistry.AdGroupRoleMapKey, cancellationToken)
            .ConfigureAwait(false);
        var domain = (await settings.GetStringAsync(SettingRegistry.AdDomainKey, cancellationToken).ConfigureAwait(false))
            .Trim();
        var serversRaw = await settings.GetStringAsync(SettingRegistry.AdServersKey, cancellationToken)
            .ConfigureAwait(false);
        var baseDn = (await settings.GetStringAsync(SettingRegistry.AdBaseDnKey, cancellationToken).ConfigureAwait(false))
            .Trim();
        if (string.IsNullOrWhiteSpace(baseDn) && !string.IsNullOrWhiteSpace(domain))
        {
            baseDn = AdLoginRules.BaseDnFromDomain(domain);
        }

        var secretDamaged = secrets.IsDamaged(protectedPassword);
        var bindPassword = secretDamaged ? string.Empty : secrets.Unprotect(protectedPassword) ?? string.Empty;
        if (!secretDamaged && !string.IsNullOrWhiteSpace(protectedPassword) && string.IsNullOrEmpty(bindPassword)
            && secrets.LooksProtected(protectedPassword))
        {
            secretDamaged = true;
        }

        return new AdConfig
        {
            Domain = domain,
            Servers = AdLoginRules.ParseServerList(serversRaw),
            Port = await settings.GetIntAsync(SettingRegistry.AdPortKey, cancellationToken).ConfigureAwait(false),
            UseSsl = await settings.GetBoolAsync(SettingRegistry.AdUseSslKey, cancellationToken).ConfigureAwait(false),
            ValidateCertificate = await settings.GetBoolAsync(SettingRegistry.AdValidateCertificateKey, cancellationToken)
                .ConfigureAwait(false),
            CaCertificatesDir = (await settings.GetStringAsync(SettingRegistry.AdCaCertificatesDirKey, cancellationToken)
                .ConfigureAwait(false)).Trim(),
            BaseDn = baseDn,
            BindUser = (await settings.GetStringAsync(SettingRegistry.AdBindUserKey, cancellationToken).ConfigureAwait(false))
                .Trim(),
            BindPassword = bindPassword,
            SecretDamaged = secretDamaged,
            TimeoutSeconds = await settings.GetIntAsync(SettingRegistry.AdTimeoutSecondsKey, cancellationToken)
                .ConfigureAwait(false),
            DomainAdminsAreAdmins = await settings.GetBoolAsync(SettingRegistry.AdDomainAdminsAreAdminsKey, cancellationToken)
                .ConfigureAwait(false),
            RoleMap = AdGroupRoleMap.Parse(mapRaw),
            NetBiosHint = null, // заполняется ResolveNetBiosNameAsync после service-bind
        };
    }

    private LdapConnectionRequest ToConnection(AdConfig cfg, string host, string identity, string password)
    {
        var validate = cfg.ValidateCertificate;
        if (!OperatingSystem.IsWindows())
        {
            if (!validate)
            {
                logger.LogWarning(
                    "Настройка ad.validate_certificate=false на Linux игнорируется — проверка сертификата LDAPS всегда включена. Добавьте CA в каталог доверенных.");
            }

            validate = true;
        }

        return new LdapConnectionRequest
        {
            Host = host,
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

    private List<string> BuildTlsWarnings(AdConfig cfg)
    {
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

        return warnings;
    }

    private static string? BuildObjectSidFilter(string sidText)
    {
        var hex = SidCodec.ToLdapFilterHex(sidText);
        return hex is null ? null : $"(objectSid={hex})";
    }

    private static string AppendWarnings(string message, List<string> warnings)
    {
        if (warnings.Count == 0)
        {
            return message;
        }

        return message + " Внимание: " + string.Join(" ", warnings);
    }

    private static string? ReadAttr(LdapEntry entry, string name) =>
        entry.Attributes.TryGetValue(name, out var vals) && vals.Count > 0 && !string.IsNullOrWhiteSpace(vals[0])
            ? vals[0].Trim()
            : null;

    private static string ReadDisplayName(LdapEntry entry, string fallback)
    {
        var display = ReadAttr(entry, "displayName");
        if (!string.IsNullOrWhiteSpace(display))
        {
            return display;
        }

        var cn = ReadAttr(entry, "cn");
        return !string.IsNullOrWhiteSpace(cn) ? cn : fallback;
    }

    private static AdConnectionTestResult FailConn(string message) => new()
    {
        Succeeded = false,
        MessageRu = message,
    };

    private static AdAuthenticateResult FailAuth(
        string message,
        bool unavailable = false,
        string? objectSid = null) => new()
    {
        Succeeded = false,
        Unavailable = unavailable,
        ErrorMessageRu = message,
        ObjectSid = objectSid,
    };

    private sealed class AdConfig
    {
        public required string Domain { get; init; }
        public required IReadOnlyList<string> Servers { get; init; }
        public required int Port { get; init; }
        public required bool UseSsl { get; init; }
        public required bool ValidateCertificate { get; init; }
        public required string CaCertificatesDir { get; init; }
        public required string BaseDn { get; init; }
        public required string BindUser { get; init; }
        public required string BindPassword { get; init; }
        public required bool SecretDamaged { get; init; }
        public required int TimeoutSeconds { get; init; }
        public required bool DomainAdminsAreAdmins { get; init; }
        public required IReadOnlyList<AdGroupRoleMapping> RoleMap { get; init; }
        /// <summary>NetBIOS из crossRef; кэш на время этой загрузки/входа.</summary>
        public string? NetBiosHint { get; set; }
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
        public IReadOnlyList<string> Sids { get; init; } = [];
        public string? ErrorMessageRu { get; init; }
    }

    private sealed class BoundHostResult
    {
        public bool Succeeded { get; init; }
        public string? Host { get; init; }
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
    public bool Unavailable { get; init; }
    public bool IsLockedOut { get; init; }
    public string? ErrorMessageRu { get; init; }
    public UserRole? Role { get; init; }
    public string? MatchedGroup { get; init; }
    public string? UserDn { get; init; }
    public string? DisplayName { get; init; }
    public string? Login { get; init; }
    public string? LookupKey { get; init; }
    public string? ObjectSid { get; init; }
}

public sealed class AdRoleRefreshResult
{
    public bool Succeeded { get; init; }
    public bool Unavailable { get; init; }
    public UserRole? Role { get; init; }
    public string? MatchedGroup { get; init; }
    public string? UserDn { get; init; }
    public string? DisplayName { get; init; }
    public string? ObjectSid { get; init; }
    public string? ErrorMessageRu { get; init; }
}

public sealed class AdGroupSearchResult
{
    public bool Succeeded { get; init; }
    public string MessageRu { get; init; } = string.Empty;
    public IReadOnlyList<AdGroupSearchItem> Items { get; init; } = [];
}

public sealed class AdGroupSearchItem
{
    public required string Sid { get; init; }
    public required string Name { get; init; }
    public required string Path { get; init; }
    public string Description { get; init; } = "";
    public string Dn { get; init; } = "";
}
