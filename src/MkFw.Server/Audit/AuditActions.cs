namespace MkFw.Server.Audit;

public static class AuditActions
{
    public const string LoginSuccess = "login.success";
    public const string LoginDevPasswordless = "login.dev_passwordless";
    public const string LoginFailure = "login.failure";
    public const string LoginLockout = "login.lockout";
    public const string AdTestLogin = "ad.test_login";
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
    public const string HostApprove = "host.approve";
    public const string HostReject = "host.reject";
    public const string HostDelete = "host.delete";
    public const string AgentPackageDownload = "agent.package.download";
    public const string EnrollTokenCreate = "enroll_token.create";
    public const string EnrollTokenRevoke = "enroll_token.revoke";
    public const string AgentCertRenew = "agent.cert_renew";
    public const string HostRulesReceived = "host.rules_received";
    public const string HostRulesChanged = "host.rules_changed";
    public const string HostNetStatsOverride = "host.netstats_override";
    public const string HostRuleAdd = "host.rule_add";
    public const string HostRuleUpdate = "host.rule_update";
    public const string HostRuleDelete = "host.rule_delete";
    public const string HostModeChange = "host.mode_change";
    public const string HostInboundDefaultChange = "host.inbound_default_change";
    public const string HostApplyRequested = "host.apply_requested";
    public const string HostApplyClearRequested = "host.apply_clear_requested";
    public const string HostApplyResult = "host.apply_result";
    public const string HostApplyResultStale = "host.apply_result_stale";
    public const string HostGroupCreate = "host_group.create";
    public const string HostGroupUpdate = "host_group.update";
    public const string HostGroupDelete = "host_group.delete";
    public const string HostTagAdd = "host.tag_add";
    public const string HostTagRemove = "host.tag_remove";
    public const string NetObjectCreate = "net_object.create";
    public const string NetObjectUpdate = "net_object.update";
    public const string NetObjectDelete = "net_object.delete";
    public const string PolicyCreate = "policy.create";
    public const string PolicyUpdate = "policy.update";
    public const string PolicyDelete = "policy.delete";
    public const string PolicyAssignmentChange = "policy.assignment_change";
    public const string PolicyApplyBatch = "policy.apply_batch";
    public const string RolloutStart = "rollout.start";
    public const string RolloutContinue = "rollout.continue";
    public const string RolloutPause = "rollout.pause";
    public const string RolloutRetry = "rollout.retry";
    public const string RolloutCancel = "rollout.cancel";
    public const string RolloutComplete = "rollout.complete";
    public const string PanelCertUpload = "panel.cert.upload";
    public const string PanelCertRevert = "panel.cert.revert";
    public const string PanelCertReject = "panel.cert.reject";

    private static readonly IReadOnlyDictionary<string, string> DisplayNamesRu =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [LoginSuccess] = "Вход успешен",
            [LoginDevPasswordless] = "Вход без пароля (режим разработки)",
            [LoginFailure] = "Вход неуспешен",
            [LoginLockout] = "Блокировка входа",
            [AdTestLogin] = "Проверка входа AD",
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
            [HostApprove] = "Подтверждение хоста",
            [HostReject] = "Отклонение хоста",
            [HostDelete] = "Удаление хоста",
            [AgentPackageDownload] = "Скачивание пакета агента с токеном",
            [EnrollTokenCreate] = "Создание токена регистрации",
            [EnrollTokenRevoke] = "Отзыв токена регистрации",
            [AgentCertRenew] = "Обновление сертификата агента",
            [HostRulesReceived] = "Получены правила хоста",
            [HostRulesChanged] = "Правила хоста изменились",
            [HostNetStatsOverride] = "Переопределение статистики сети хоста",
            [HostRuleAdd] = "Добавлено правило хоста",
            [HostRuleUpdate] = "Изменено правило хоста",
            [HostRuleDelete] = "Удалено правило хоста",
            [HostModeChange] = "Смена режима хоста",
            [HostInboundDefaultChange] = "Смена входящих по умолчанию",
            [HostApplyRequested] = "Запрошено применение",
            [HostApplyClearRequested] = "Запрошено снятие правил MK FW",
            [HostApplyResult] = "Итог применения на агенте",
            [HostApplyResultStale] = "Итог применения (устаревшая версия)",
            [HostGroupCreate] = "Создание группы хостов",
            [HostGroupUpdate] = "Изменение группы хостов",
            [HostGroupDelete] = "Удаление группы хостов",
            [HostTagAdd] = "Добавление тега хоста",
            [HostTagRemove] = "Удаление тега хоста",
            [NetObjectCreate] = "Создание объекта",
            [NetObjectUpdate] = "Изменение объекта",
            [NetObjectDelete] = "Удаление объекта",
            [PolicyCreate] = "Создание политики",
            [PolicyUpdate] = "Изменение политики",
            [PolicyDelete] = "Удаление политики",
            [PolicyAssignmentChange] = "Назначение политики на группы",
            [PolicyApplyBatch] = "Выкатка политики на хосты",
            [RolloutStart] = "Запуск выкатки",
            [RolloutContinue] = "Продолжение выкатки",
            [RolloutPause] = "Пауза выкатки",
            [RolloutRetry] = "Повтор выкатки на сбойных",
            [RolloutCancel] = "Отмена выкатки",
            [RolloutComplete] = "Завершение выкатки",
            [PanelCertUpload] = "Загрузка сертификата панели",
            [PanelCertRevert] = "Возврат встроенного сертификата панели",
            [PanelCertReject] = "Отказ проверки сертификата панели",
        };

    public static IReadOnlyList<(string Code, string DisplayNameRu)> AllForFilter { get; } =
        DisplayNamesRu.Select(kv => (kv.Key, kv.Value)).OrderBy(x => x.Value).ToList();

    public static string ToDisplayNameRu(string action) =>
        DisplayNamesRu.TryGetValue(action, out var name) ? name : action;
}
