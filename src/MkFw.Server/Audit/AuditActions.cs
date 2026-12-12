namespace MkFw.Server.Audit;

public static class AuditActions
{
    public const string LoginSuccess = "login.success";
    public const string LoginDevPasswordless = "login.dev_passwordless";
    public const string LoginFailure = "login.failure";
    public const string LoginLockout = "login.lockout";
    public const string Logout = "logout";
    public const string PasswordChange = "password.change";
    public const string PasswordReset = "password.reset";
    public const string UserCreate = "user.create";
    public const string UserRoleChange = "user.role_change";
    public const string UserDisable = "user.disable";
    public const string UserEnable = "user.enable";
    public const string UserDelete = "user.delete";
    public const string SettingChange = "setting.change";
    public const string HostEnroll = "host.enroll";
    public const string HostReenroll = "host.reenroll";
    public const string HostDuplicateSuspected = "host.duplicate_suspected";
    public const string HostIdentityChange = "host.identity_change";
    public const string HostRevoke = "host.revoke";
    public const string HostDelete = "host.delete";
    public const string EnrollTokenCreate = "enroll_token.create";
    public const string EnrollTokenRevoke = "enroll_token.revoke";
    public const string AgentCertRenew = "agent.cert_renew";
    public const string HostRulesReceived = "host.rules_received";
    public const string HostRulesChanged = "host.rules_changed";
    public const string HostNetStatsOverride = "host.netstats_override";

    private static readonly IReadOnlyDictionary<string, string> DisplayNamesRu =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [LoginSuccess] = "Вход успешен",
            [LoginDevPasswordless] = "Вход без пароля (режим разработки)",
            [LoginFailure] = "Вход неуспешен",
            [LoginLockout] = "Блокировка входа",
            [Logout] = "Выход",
            [PasswordChange] = "Смена пароля",
            [PasswordReset] = "Сброс пароля",
            [UserCreate] = "Создание пользователя",
            [UserRoleChange] = "Смена роли",
            [UserDisable] = "Отключение пользователя",
            [UserEnable] = "Включение пользователя",
            [UserDelete] = "Удаление пользователя",
            [SettingChange] = "Изменение настройки",
            [HostEnroll] = "Регистрация хоста",
            [HostReenroll] = "Повторная регистрация хоста",
            [HostDuplicateSuspected] = "Возможен клон ВМ",
            [HostIdentityChange] = "Смена имени или IP хоста",
            [HostRevoke] = "Отзыв хоста",
            [HostDelete] = "Удаление хоста",
            [EnrollTokenCreate] = "Создание токена регистрации",
            [EnrollTokenRevoke] = "Отзыв токена регистрации",
            [AgentCertRenew] = "Обновление сертификата агента",
            [HostRulesReceived] = "Получены правила хоста",
            [HostRulesChanged] = "Правила хоста изменились",
            [HostNetStatsOverride] = "Переопределение статистики сети хоста",
        };

    public static IReadOnlyList<(string Code, string DisplayNameRu)> AllForFilter { get; } =
        DisplayNamesRu.Select(kv => (kv.Key, kv.Value)).OrderBy(x => x.Value).ToList();

    public static string ToDisplayNameRu(string action) =>
        DisplayNamesRu.TryGetValue(action, out var name) ? name : action;
}
