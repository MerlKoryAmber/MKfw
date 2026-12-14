using MkFw.Server.Data.Entities;

namespace MkFw.Server.Auth;

/// <summary>Права панели по действию (не по странице). Матрица роль → права — в одном месте.</summary>
public static class PanelPermissions
{
    public const string HostsEdit = "Hosts.Edit";
    public const string HostsRevoke = "Hosts.Revoke";
    public const string ApplyRequest = "Apply.Request";
    public const string PoliciesEdit = "Policies.Edit";
    public const string GroupsEdit = "Groups.Edit";
    public const string ObjectsEdit = "Objects.Edit";
    public const string TokensManage = "Tokens.Manage";
    public const string UsersManage = "Users.Manage";
    public const string SettingsEdit = "Settings.Edit";
    public const string AuditRead = "Audit.Read";
    /// <summary>Запуск выкатки обновления агентов (только Администратор).</summary>
    public const string AgentUpdateStart = "Agents.Update";
    /// <summary>Разрешить обновление агента без пакета отката (риск потери связи без возврата).</summary>
    public const string AgentUpdateNoRollback = "Agents.UpdateNoRollback";

    public static readonly IReadOnlyList<string> All =
    [
        HostsEdit,
        HostsRevoke,
        ApplyRequest,
        PoliciesEdit,
        GroupsEdit,
        ObjectsEdit,
        TokensManage,
        UsersManage,
        SettingsEdit,
        AuditRead,
        AgentUpdateStart,
        AgentUpdateNoRollback,
    ];

    private static readonly IReadOnlyDictionary<UserRole, HashSet<string>> ByRole =
        new Dictionary<UserRole, HashSet<string>>
        {
            [UserRole.Admin] = new HashSet<string>(All, StringComparer.Ordinal),
            [UserRole.Operator] = new HashSet<string>(StringComparer.Ordinal)
            {
                HostsEdit,
                HostsRevoke,
                ApplyRequest,
                PoliciesEdit,
                GroupsEdit,
                ObjectsEdit,
                TokensManage,
                AuditRead,
            },
            [UserRole.ReadOnly] = new HashSet<string>(StringComparer.Ordinal)
            {
                AuditRead,
            },
            [UserRole.Auditor] = new HashSet<string>(StringComparer.Ordinal)
            {
                AuditRead,
            },
        };

    public static bool Has(UserRole role, string permission) =>
        ByRole.TryGetValue(role, out var set) && set.Contains(permission);

    public static IReadOnlyCollection<string> ForRole(UserRole role) =>
        ByRole.TryGetValue(role, out var set) ? set : Array.Empty<string>();

    public static string HintForMissing(string permission) => permission switch
    {
        UsersManage or SettingsEdit or AgentUpdateStart or AgentUpdateNoRollback => "Нужна роль Администратор",
        AuditRead => "Нужна роль с доступом к журналу",
        _ => "Нужна роль Оператор",
    };

    public static string RoleDisplayRu(UserRole role) => role switch
    {
        UserRole.Admin => "Администратор",
        UserRole.Operator => "Оператор",
        UserRole.ReadOnly => "Наблюдатель",
        UserRole.Auditor => "Аудитор",
        _ => role.ToString(),
    };

    public static string RoleHintRu(UserRole role) => role switch
    {
        UserRole.Admin => "Полный доступ: пользователи, настройки, хосты, политики, применение.",
        UserRole.Operator => "Хосты, правила, группы, политики, объекты, применение, токены, отзыв хоста. Без пользователей, настроек и обновления агентов.",
        UserRole.ReadOnly => "Только просмотр без изменений.",
        UserRole.Auditor => "Журнал аудита и просмотр. Без изменений.",
        _ => string.Empty,
    };

    /// <summary>Сила роли для выбора «самой сильной» из групп AD (больше = сильнее).</summary>
    public static int Strength(UserRole role) => role switch
    {
        UserRole.Admin => 40,
        UserRole.Operator => 30,
        UserRole.Auditor => 20,
        UserRole.ReadOnly => 10,
        _ => 0,
    };
}
