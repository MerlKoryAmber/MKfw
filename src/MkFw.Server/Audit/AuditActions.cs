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
        };

    public static IReadOnlyList<(string Code, string DisplayNameRu)> AllForFilter { get; } =
        DisplayNamesRu.Select(kv => (kv.Key, kv.Value)).OrderBy(x => x.Value).ToList();

    public static string ToDisplayNameRu(string action) =>
        DisplayNamesRu.TryGetValue(action, out var name) ? name : action;
}
