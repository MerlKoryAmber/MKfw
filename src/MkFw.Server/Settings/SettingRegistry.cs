namespace MkFw.Server.Settings;

public static class SettingRegistry
{
    public const string AgentPollIntervalSecondsKey = "agent.poll_interval_seconds";
    public const string AgentPublicAddressKey = "agent.public_address";
    public const string AgentApprovalLogIntervalMinutesKey = "agent.approval_log_interval_minutes";
    public const string AgentEnrollRatePerMinuteKey = "agent.enroll_rate_per_minute";
    public const string AgentCertLifetimeDaysKey = "agent.cert_lifetime_days";
    public const string AgentCertRenewBeforeDaysKey = "agent.cert_renew_before_days";
    public const string AgentPollJitterPercentKey = "agent.poll_jitter_percent";
    public const string AgentOfflineAfterMissedPollsKey = "agent.offline_after_missed_polls";
    public const string AgentLastSeenFlushSecondsKey = "agent.lastseen_flush_seconds";
    public const string AgentMaxConcurrentRequestsKey = "agent.max_concurrent_requests";
    public const string AgentPackageCacheMinutesKey = "agent.package_cache_minutes";
    public const string AgentPackageCacheCleanupMinutesKey = "agent.package_cache_cleanup_minutes";
    public const string AgentApprovalAutoRejectDaysKey = "agent.approval_auto_reject_days";
    public const string AgentAutoUpdateKey = "agent.auto_update";
    public const string AgentUpdateGuardMinutesKey = "agent.update_guard_minutes";
    public const string AgentUpdateTimeoutMinutesKey = "agent.update_timeout_minutes";
    public const string ServerKeepReleasesKey = "server.keep_releases";

    public const string PanelSessionIdleMinutesKey = "panel.session_idle_minutes";
    public const string PanelLoginMaxFailedKey = "panel.login_max_failed";
    public const string PanelLoginLockoutMinutesKey = "panel.login_lockout_minutes";
    public const string PanelLoginRatePerMinuteKey = "panel.login_rate_per_minute";
    public const string PanelForceDefaultPasswordChangeKey = "panel.force_default_password_change";
    public const string AuditRetentionDaysKey = "audit.retention_days";

    public const string NetStatsEnabledKey = "netstats.enabled";
    public const string NetStatsBatchIntervalMinutesKey = "netstats.batch_interval_minutes";
    public const string NetStatsMaxPerBatchKey = "netstats.max_per_batch";
    public const string NetStatsAgentBufferMbKey = "netstats.agent_buffer_mb";
    public const string NetStatsRetentionDaysKey = "netstats.retention_days";

    public const string ApplyManagementAddressesKey = "apply.management_addresses";
    public const string ApplyManagementPortsKey = "apply.management_ports";
    public const string ApplyManagementPortsWindowsKey = "apply.management_ports_windows";
    public const string ApplyWindowsAsIsKey = "apply.windows_as_is";
    public const string ApplyConfirmWindowSecondsKey = "apply.confirm_window_seconds";
    public const string DriftActionKey = "drift.action";
    public const string DriftOfflineActionKey = "drift.offline_action";
    public const string DriftCheckSecondsKey = "drift.check_seconds";
    public const string RolloutBatchSizeKey = "rollout.batch_size";
    public const string RolloutHostTimeoutSecondsKey = "rollout.host_timeout_seconds";

    public const string PolicyHostRulesEnabledKey = "policy.host_rules_enabled";

    public const string MapCollapseThresholdKey = "map.collapse_threshold";
    public const string MapMaxEdgesKey = "map.max_edges";

    public const string AdEnabledKey = "ad.enabled";
    public const string AdDomainKey = "ad.domain";
    public const string AdServersKey = "ad.servers";
    public const string AdPortKey = "ad.port";
    public const string AdUseSslKey = "ad.use_ssl";
    public const string AdValidateCertificateKey = "ad.validate_certificate";
    public const string AdCaCertificatesDirKey = "ad.ca_certificates_dir";
    public const string AdBaseDnKey = "ad.base_dn";
    public const string AdBindUserKey = "ad.bind_user";
    public const string AdBindPasswordKey = "ad.bind_password";
    public const string AdTimeoutSecondsKey = "ad.timeout_seconds";
    public const string AdDomainAdminsAreAdminsKey = "ad.domain_admins_are_admins";
    public const string AdGroupRoleMapKey = "ad.group_role_map";

    public const string PanelCertMetaKey = "panel.cert.meta";
    public const string PanelCertPfxPasswordKey = "panel.cert.pfx_password";

    public const int AgentPollIntervalSecondsDefault = 300;
    public const string AgentPublicAddressDefault = "";
    public const int AgentApprovalLogIntervalMinutesDefault = 15;
    public const int AgentEnrollRatePerMinuteDefault = 30;
    public const int AgentCertLifetimeDaysDefault = 30;
    public const int AgentCertRenewBeforeDaysDefault = 7;
    public const int AgentPollJitterPercentDefault = 10;
    public const int AgentOfflineAfterMissedPollsDefault = 3;
    public const int AgentLastSeenFlushSecondsDefault = 60;
    public const int AgentMaxConcurrentRequestsDefault = 2000;
    public const int AgentPackageCacheMinutesDefault = 15;
    public const int AgentPackageCacheCleanupMinutesDefault = 60;
    public const int AgentApprovalAutoRejectDaysDefault = 0;
    public const bool AgentAutoUpdateDefault = false;
    public const int AgentUpdateGuardMinutesDefault = 10;
    public const int AgentUpdateTimeoutMinutesDefault = 20;
    public const int ServerKeepReleasesDefault = 5;

    public const int PanelSessionIdleMinutesDefault = 30;
    public const int PanelLoginMaxFailedDefault = 5;
    public const int PanelLoginLockoutMinutesDefault = 5;
    public const int PanelLoginRatePerMinuteDefault = 10;
    public const bool PanelForceDefaultPasswordChangeDefault = false;
    public const int AuditRetentionDaysDefault = 365;

    public const bool NetStatsEnabledDefault = true;
    public const int NetStatsBatchIntervalMinutesDefault = 15;
    public const int NetStatsMaxPerBatchDefault = 5000;
    public const int NetStatsAgentBufferMbDefault = 50;
    public const int NetStatsRetentionDaysDefault = 30;

    public const string ApplyManagementAddressesDefault = "";
    public const string ApplyManagementPortsDefault = "22,9090";
    public const string ApplyManagementPortsWindowsDefault = "22,3389,5985,5986";
    public const int ApplyConfirmWindowSecondsDefault = 60;
    public const int RolloutBatchSizeDefault = 20;
    public const int RolloutHostTimeoutSecondsDefault = 900;
    public const bool PolicyHostRulesEnabledDefault = true;
    public const int MapCollapseThresholdDefault = 150;
    public const int MapMaxEdgesDefault = 3000;

    public const bool AdEnabledDefault = false;
    public const string AdDomainDefault = "";
    public const string AdServersDefault = "";
    public const int AdPortDefault = 636;
    public const bool AdUseSslDefault = true;
    public const bool AdValidateCertificateDefault = true;
    public const string AdCaCertificatesDirDefault = "/etc/pki/tls/certs";
    public const string AdBaseDnDefault = "";
    public const string AdBindUserDefault = "";
    public const string AdBindPasswordDefault = "";
    public const int AdTimeoutSecondsDefault = 10;
    public const bool AdDomainAdminsAreAdminsDefault = false;
    public const string AdGroupRoleMapDefault = "[]";

    public static readonly SettingDefinition AgentPollIntervalSeconds = new()
    {
        Key = AgentPollIntervalSecondsKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 10,
        DisplayNameRu = "Интервал опроса агента",
        DescriptionRu = "Как часто агент запрашивает у сервера актуальное состояние. Меньший интервал — быстрее доставка изменений, выше нагрузка.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 30,
        Max = 86400,
        DefaultValue = AgentPollIntervalSecondsDefault.ToString(),
    };

    public static readonly SettingDefinition AgentPublicAddress = new()
    {
        Key = AgentPublicAddressKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 20,
        DisplayNameRu = "Адрес сервера для агентов (хост:порт)",
        DescriptionRu = "Адрес, который попадает в команды установки и пакеты (хост:порт канала агентов). Пусто — пакеты не собрать; из заголовка браузера адрес не берётся.",
        ValueType = SettingValueType.String,
        DefaultValue = AgentPublicAddressDefault,
    };

    public static readonly SettingDefinition AgentApprovalLogIntervalMinutes = new()
    {
        Key = AgentApprovalLogIntervalMinutesKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 30,
        DisplayNameRu = "Журнал «ожидает подтверждения»",
        DescriptionRu = "Как часто агент пишет в журнал, пока хост не подтверждён в панели.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 5,
        Max = 1440,
        DefaultValue = AgentApprovalLogIntervalMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition AgentEnrollRatePerMinute = new()
    {
        Key = AgentEnrollRatePerMinuteKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 40,
        DisplayNameRu = "Регистраций в минуту с одного адреса",
        DescriptionRu = "Ограничение частоты POST /api/agent/enroll с одного IP. Сверх лимита — отказ.",
        ValueType = SettingValueType.Integer,
        UnitRu = "шт",
        Min = 1,
        Max = 600,
        DefaultValue = AgentEnrollRatePerMinuteDefault.ToString(),
    };

    public static readonly SettingDefinition AgentCertLifetimeDays = new()
    {
        Key = AgentCertLifetimeDaysKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 60,
        DisplayNameRu = "Срок сертификата агента",
        DescriptionRu = "На сколько дней выпускается клиентский сертификат агента при регистрации и обновлении.",
        ValueType = SettingValueType.Integer,
        UnitRu = "дн",
        Min = 7,
        Max = 365,
        DefaultValue = AgentCertLifetimeDaysDefault.ToString(),
    };

    public static readonly SettingDefinition AgentCertRenewBeforeDays = new()
    {
        Key = AgentCertRenewBeforeDaysKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 70,
        DisplayNameRu = "Обновлять сертификат за",
        DescriptionRu = "За сколько дней до окончания срока агенту сообщается renewCertificate. Должно быть меньше срока сертификата.",
        ValueType = SettingValueType.Integer,
        UnitRu = "дн",
        Min = 1,
        Max = 60,
        DefaultValue = AgentCertRenewBeforeDaysDefault.ToString(),
    };

    public static readonly SettingDefinition AgentPollJitterPercent = new()
    {
        Key = AgentPollJitterPercentKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 80,
        DisplayNameRu = "Случайный разброс опроса",
        DescriptionRu = "Процент случайного отклонения от интервала опроса, чтобы запросы не сходились в одну секунду.",
        ValueType = SettingValueType.Integer,
        UnitRu = "%",
        Min = 0,
        Max = 50,
        DefaultValue = AgentPollJitterPercentDefault.ToString(),
    };

    public static readonly SettingDefinition AgentOfflineAfterMissedPolls = new()
    {
        Key = AgentOfflineAfterMissedPollsKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 90,
        DisplayNameRu = "«Нет связи» после пропущенных опросов",
        DescriptionRu = "Сколько интервалов опроса подряд без контакта считать хост «Нет связи».",
        ValueType = SettingValueType.Integer,
        UnitRu = "шт",
        Min = 2,
        Max = 20,
        DefaultValue = AgentOfflineAfterMissedPollsDefault.ToString(),
    };

    public static readonly SettingDefinition AgentLastSeenFlushSeconds = new()
    {
        Key = AgentLastSeenFlushSecondsKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 100,
        DisplayNameRu = "Запись отметок «на связи» в БД",
        DescriptionRu = "Как часто пачкой сбрасывать LastSeen из памяти в базу. Меньше — свежее в панели, выше нагрузка на SQLite.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 10,
        Max = 600,
        DefaultValue = AgentLastSeenFlushSecondsDefault.ToString(),
    };

    public static readonly SettingDefinition AgentMaxConcurrentRequests = new()
    {
        Key = AgentMaxConcurrentRequestsKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 110,
        DisplayNameRu = "Одновременных запросов агентов",
        DescriptionRu = "Лимит параллельных запросов к /api/agent/*. Сверх лимита — HTTP 503 и Retry-After.",
        ValueType = SettingValueType.Integer,
        UnitRu = "шт",
        Min = 50,
        Max = 20000,
        DefaultValue = AgentMaxConcurrentRequestsDefault.ToString(),
    };

    public static readonly SettingDefinition AgentPackageCacheMinutes = new()
    {
        Key = AgentPackageCacheMinutesKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 115,
        DisplayNameRu = "Кэш пакета с токеном",
        DescriptionRu = "Собранный MSI/RPM/DEB с вшитым токеном хранится столько минут; .sha256 — хэш того же файла.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 1,
        Max = 1440,
        DefaultValue = AgentPackageCacheMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition AgentPackageCacheCleanupMinutes = new()
    {
        Key = AgentPackageCacheCleanupMinutesKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 116,
        DisplayNameRu = "Зачистка кэша пакетов",
        DescriptionRu = "Как часто удалять из кэша пакеты отозванных, истёкших и исчерпанных токенов. Не трогает чужие временные файлы сборки.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 5,
        Max = 1440,
        DefaultValue = AgentPackageCacheCleanupMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition AgentApprovalAutoRejectDays = new()
    {
        Key = AgentApprovalAutoRejectDaysKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 50,
        DisplayNameRu = "Автоотклонение заявок старше",
        DescriptionRu = "Заявки на подтверждение хоста старше указанного числа дней отклоняются автоматически. 0 — выключено.",
        ValueType = SettingValueType.Integer,
        UnitRu = "дн",
        Min = 0,
        Max = 365,
        DefaultValue = AgentApprovalAutoRejectDaysDefault.ToString(),
    };

    public static readonly SettingDefinition AgentAutoUpdate = new()
    {
        Key = AgentAutoUpdateKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 117,
        DisplayNameRu = "Автообновление агентов",
        DescriptionRu = "Сервер сам заводит выкатку обновления агентов при появлении отставших хостов. После пробных всегда ждёт «Продолжить» администратора. По умолчанию выкл.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "false",
    };

    public static readonly SettingDefinition AgentUpdateGuardMinutes = new()
    {
        Key = AgentUpdateGuardMinutesKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 118,
        DisplayNameRu = "Ожидание сторожа обновления",
        DescriptionRu = "Через сколько минут после старта установки сторож откатит агента, если новая версия не отметилась успехом.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 3,
        Max = 120,
        DefaultValue = AgentUpdateGuardMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition AgentUpdateTimeoutMinutes = new()
    {
        Key = AgentUpdateTimeoutMinutesKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 119,
        DisplayNameRu = "Таймаут обновления хоста",
        DescriptionRu = "Сколько ждать итог обновления агента на хосте (сторож + запас). Нет ответа — хост «таймаут», выкатка на паузе.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 5,
        Max = 240,
        DefaultValue = AgentUpdateTimeoutMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition ServerKeepReleases = new()
    {
        Key = ServerKeepReleasesKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 120,
        DisplayNameRu = "Хранить релизов сервера",
        DescriptionRu = "Сколько каталогов /opt/mkfw/releases/x.y.z оставлять при установке. Текущий, предыдущий и версии, на которых ещё сидят хосты, не удаляются.",
        ValueType = SettingValueType.Integer,
        UnitRu = "шт",
        Min = 2,
        Max = 50,
        DefaultValue = ServerKeepReleasesDefault.ToString(),
    };

    public static readonly SettingDefinition PanelSessionIdleMinutes = new()
    {
        Key = PanelSessionIdleMinutesKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 10,
        DisplayNameRu = "Выход по бездействию",
        DescriptionRu = "Скользящий срок cookie-сессии. При бездействии дольше этого времени потребуется войти снова.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 5,
        Max = 1440,
        DefaultValue = PanelSessionIdleMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition PanelLoginMaxFailed = new()
    {
        Key = PanelLoginMaxFailedKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 20,
        DisplayNameRu = "Неудачных попыток входа до блокировки",
        DescriptionRu = "После указанного числа неверных паролей блокируется пара «логин + IP» и отдельно IP. Глобально по логину — только замедление ответа, без запрета входа с другого адреса.",
        ValueType = SettingValueType.Integer,
        UnitRu = null,
        Min = 3,
        Max = 20,
        DefaultValue = PanelLoginMaxFailedDefault.ToString(),
    };

    public static readonly SettingDefinition PanelLoginLockoutMinutes = new()
    {
        Key = PanelLoginLockoutMinutesKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 30,
        DisplayNameRu = "Блокировка после неудачных попыток",
        DescriptionRu = "На сколько минут блокируется пара «логин + IP» и IP после исчерпания попыток. Вход того же логина с другого адреса не блокируется.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 1,
        Max = 120,
        DefaultValue = PanelLoginLockoutMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition PanelLoginRatePerMinute = new()
    {
        Key = PanelLoginRatePerMinuteKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 35,
        DisplayNameRu = "Попыток входа в минуту с одного адреса",
        DescriptionRu = "Ограничение частоты POST /login с одного IP (ASP.NET RateLimiter). Сверх лимита — отказ.",
        ValueType = SettingValueType.Integer,
        UnitRu = "шт",
        Min = 1,
        Max = 120,
        DefaultValue = PanelLoginRatePerMinuteDefault.ToString(),
    };

    public static readonly SettingDefinition PanelForceDefaultPasswordChange = new()
    {
        Key = PanelForceDefaultPasswordChangeKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 40,
        DisplayNameRu = "Требовать смену пароля admin/admin при входе",
        DescriptionRu = "Если включено и у встроенного admin ещё пароль по умолчанию — после входа доступна только смена пароля. В лабе обычно выкл.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "false",
    };

    public static readonly SettingDefinition AuditRetentionDays = new()
    {
        Key = AuditRetentionDaysKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 50,
        DisplayNameRu = "Хранить журнал аудита",
        DescriptionRu = "Записи старше этого срока удаляются фоновой задачей раз в сутки.",
        ValueType = SettingValueType.Integer,
        UnitRu = "дн",
        Min = 30,
        Max = 3650,
        DefaultValue = AuditRetentionDaysDefault.ToString(),
    };

    public static readonly SettingDefinition NetStatsEnabled = new()
    {
        Key = NetStatsEnabledKey,
        GroupKey = "netstats",
        GroupNameRu = "Статистика сети",
        GroupOrder = 30,
        Order = 10,
        DisplayNameRu = "Собирать и передавать статистику сети",
        DescriptionRu = "Общий переключатель. На карточке хоста можно переопределить. Выключено — агент не собирает и не шлёт, буфер очищается.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "true",
    };

    public static readonly SettingDefinition NetStatsBatchIntervalMinutes = new()
    {
        Key = NetStatsBatchIntervalMinutesKey,
        GroupKey = "netstats",
        GroupNameRu = "Статистика сети",
        GroupOrder = 30,
        Order = 20,
        DisplayNameRu = "Интервал отправки пачки",
        DescriptionRu = "Как часто агент отправляет накопленные связи на сервер.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 1,
        Max = 1440,
        DefaultValue = NetStatsBatchIntervalMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition NetStatsMaxPerBatch = new()
    {
        Key = NetStatsMaxPerBatchKey,
        GroupKey = "netstats",
        GroupNameRu = "Статистика сети",
        GroupOrder = 30,
        Order = 30,
        DisplayNameRu = "Связей в одной пачке",
        DescriptionRu = "Сколько связей агент передаёт за один запрос. Остаток уходит следующей пачкой.",
        ValueType = SettingValueType.Integer,
        UnitRu = "шт",
        Min = 100,
        Max = 50000,
        DefaultValue = NetStatsMaxPerBatchDefault.ToString(),
    };

    public static readonly SettingDefinition NetStatsAgentBufferMb = new()
    {
        Key = NetStatsAgentBufferMbKey,
        GroupKey = "netstats",
        GroupNameRu = "Статистика сети",
        GroupOrder = 30,
        Order = 40,
        DisplayNameRu = "Буфер на диске агента",
        DescriptionRu = "Размер дискового буфера, если сервер недоступен. Старое вытесняется. Права как у ключа агента.",
        ValueType = SettingValueType.Integer,
        UnitRu = "МБ",
        Min = 1,
        Max = 1024,
        DefaultValue = NetStatsAgentBufferMbDefault.ToString(),
    };

    public static readonly SettingDefinition NetStatsRetentionDays = new()
    {
        Key = NetStatsRetentionDaysKey,
        GroupKey = "netstats",
        GroupNameRu = "Статистика сети",
        GroupOrder = 30,
        Order = 50,
        DisplayNameRu = "Хранить связи с последнего наблюдения",
        DescriptionRu = "Связи старше срока (по последнему наблюдению) удаляются фоновой задачей раз в сутки.",
        ValueType = SettingValueType.Integer,
        UnitRu = "дн",
        Min = 1,
        Max = 365,
        DefaultValue = NetStatsRetentionDaysDefault.ToString(),
    };

    public static readonly SettingDefinition ApplyManagementAddresses = new()
    {
        Key = ApplyManagementAddressesKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 10,
        DisplayNameRu = "Адреса управления",
        DescriptionRu = "Подсети/IP, с которых всегда разрешены порты управления (SSH, cockpit и т.п.). Пусто — порты открыты отовсюду (в панели будет предупреждение). Меняет только Администратор.",
        ValueType = SettingValueType.String,
        DefaultValue = ApplyManagementAddressesDefault,
    };

    public static readonly SettingDefinition ApplyManagementPorts = new()
    {
        Key = ApplyManagementPortsKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 20,
        DisplayNameRu = "Порты управления (Linux)",
        DescriptionRu = "Порты, которые остаются доступны с адресов управления при запрете входящих на Linux. Формат: 22,9090 или 8000-8100.",
        ValueType = SettingValueType.String,
        DefaultValue = ApplyManagementPortsDefault,
    };

    public static readonly SettingDefinition ApplyManagementPortsWindows = new()
    {
        Key = ApplyManagementPortsWindowsKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 25,
        DisplayNameRu = "Порты управления (Windows)",
        DescriptionRu = "Порты управления для Windows-хостов (SSH, RDP, WinRM). Формат: 22,3389,5985,5986.",
        ValueType = SettingValueType.String,
        DefaultValue = ApplyManagementPortsWindowsDefault,
    };

    public static readonly SettingDefinition ApplyWindowsAsIs = new()
    {
        Key = ApplyWindowsAsIsKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 27,
        DisplayNameRu = "Windows: если выбрано «Входящие: как есть»",
        DescriptionRu = "Агент выключает файрвол Windows, поэтому при «Как есть» открыто всё, что не запрещено правилами. Предупреждение и список портов показываются в карточке хоста; «Не применять» не даёт отправить такой набор.",
        ValueType = SettingValueType.String,
        DefaultValue = Agents.Apply.WindowsAsIsBehavior.None,
        Choices =
        [
            new(Agents.Apply.WindowsAsIsBehavior.None, "Ничего не делать"),
            new(Agents.Apply.WindowsAsIsBehavior.Warn, "Предупреждать и показывать открытые порты"),
            new(Agents.Apply.WindowsAsIsBehavior.Require, "Не применять, пока не выбран запрет входящих"),
        ],
    };

    public static readonly SettingDefinition ApplyConfirmWindowSeconds = new()
    {
        Key = ApplyConfirmWindowSecondsKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 30,
        DisplayNameRu = "Окно подтверждения после применения",
        DescriptionRu = "Сколько секунд агент ждёт подтверждение связи с сервером после runtime-применения. Нет ответа — откат runtime.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 15,
        Max = 600,
        DefaultValue = ApplyConfirmWindowSecondsDefault.ToString(),
    };

    public static readonly SettingDefinition DriftAction = new()
    {
        Key = DriftActionKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 32,
        DisplayNameRu = "Если правила на хосте сняли или изменили",
        DescriptionRu = "Правила MK FW могут убрать прямо на хосте, мимо панели. Можно задать иначе для группы и для хоста. После перезапуска агента или перезагрузки хоста правила встают в любом случае.",
        ValueType = SettingValueType.String,
        DefaultValue = nameof(Data.Entities.DriftAction.Mark),
        Choices =
        [
            new(nameof(Data.Entities.DriftAction.Mark), "Только отметить в панели"),
            new(nameof(Data.Entities.DriftAction.Restore), "Возвращать сразу"),
        ],
    };

    public static readonly SettingDefinition DriftOfflineAction = new()
    {
        Key = DriftOfflineActionKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 33,
        DisplayNameRu = "То же, пока нет связи с сервером",
        DescriptionRu = "Агент проверяет правила и без связи: действует по последним полученным настройкам, а о случившемся сообщит, когда связь вернётся.",
        ValueType = SettingValueType.String,
        DefaultValue = nameof(Data.Entities.DriftOfflineAction.Same),
        Choices =
        [
            new(nameof(Data.Entities.DriftOfflineAction.Same), "Как при связи"),
            new(nameof(Data.Entities.DriftOfflineAction.Mark), "Только запомнить и сообщить"),
            new(nameof(Data.Entities.DriftOfflineAction.Restore), "Возвращать сразу"),
        ],
    };

    public static readonly SettingDefinition DriftCheckSeconds = new()
    {
        Key = DriftCheckSecondsKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 34,
        DisplayNameRu = "Проверять правила на хосте каждые",
        DescriptionRu = "Как часто агент сверяет стоящие правила с применёнными. В панель изменение попадёт со следующим опросом агента.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 30,
        Max = 3600,
        DefaultValue = "60",
    };

    public static readonly SettingDefinition RolloutBatchSize = new()
    {
        Key = RolloutBatchSizeKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 40,
        DisplayNameRu = "Размер порции выкатки",
        DescriptionRu = "Сколько хостов в одной порции после пробных. В окне запуска выкатки можно изменить для этой выкатки.",
        ValueType = SettingValueType.Integer,
        UnitRu = "хост.",
        Min = 1,
        Max = 500,
        DefaultValue = RolloutBatchSizeDefault.ToString(),
    };

    public static readonly SettingDefinition RolloutHostTimeoutSeconds = new()
    {
        Key = RolloutHostTimeoutSecondsKey,
        GroupKey = "apply",
        GroupNameRu = "Применение",
        GroupOrder = 40,
        Order = 50,
        DisplayNameRu = "Таймаут ответа хоста при выкатке",
        DescriptionRu = "Сколько ждать итог применения от хоста после отправки. Нет ответа — хост «таймаут», выкатка на паузе. Учитывайте интервал опроса агента.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 60,
        Max = 86400,
        DefaultValue = RolloutHostTimeoutSecondsDefault.ToString(),
    };

    public static readonly SettingDefinition PolicyHostRulesEnabled = new()
    {
        Key = PolicyHostRulesEnabledKey,
        GroupKey = "policies",
        GroupNameRu = "Политики",
        GroupOrder = 50,
        Order = 10,
        DisplayNameRu = "Учитывать правила из карточки хоста",
        DescriptionRu = "Общий дефолт. Группа может переопределить: учитывать / не учитывать / как в общих настройках. Выключено — в набор хоста входят только правила политик его групп.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "true",
    };

    public static readonly SettingDefinition MapCollapseThreshold = new()
    {
        Key = MapCollapseThresholdKey,
        GroupKey = "map",
        GroupNameRu = "Карта связей",
        GroupOrder = 45,
        Order = 10,
        DisplayNameRu = "Порог свёртки по группам",
        DescriptionRu = "Если хостов на карте больше порога — по умолчанию сворачивать в группы. Свёртку можно включить вручную на странице карты.",
        ValueType = SettingValueType.Integer,
        UnitRu = "хост.",
        Min = 10,
        Max = 1000,
        DefaultValue = MapCollapseThresholdDefault.ToString(),
    };

    public static readonly SettingDefinition MapMaxEdges = new()
    {
        Key = MapMaxEdgesKey,
        GroupKey = "map",
        GroupNameRu = "Карта связей",
        GroupOrder = 45,
        Order = 20,
        DisplayNameRu = "Максимум рёбер на карте",
        DescriptionRu = "В ответ отдаются самые активные рёбра; при обрезке панель покажет «показаны N из M».",
        ValueType = SettingValueType.Integer,
        UnitRu = "реб.",
        Min = 1,
        Max = 20000,
        DefaultValue = MapMaxEdgesDefault.ToString(),
    };

    public static readonly SettingDefinition AdEnabled = new()
    {
        Key = AdEnabledKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 10,
        DisplayNameRu = "Включить вход через Active Directory",
        DescriptionRu = "Разрешить вход доменных учёток по LDAP(S). Локальные учётки продолжают работать.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "false",
    };

    public static readonly SettingDefinition AdDomain = new()
    {
        Key = AdDomainKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 15,
        DisplayNameRu = "Домен",
        DescriptionRu = "DNS-имя управляемого домена, например corp.example.local. Префикс DOMAIN\\user обязан совпадать с ним (или NetBIOS).",
        ValueType = SettingValueType.String,
        DefaultValue = AdDomainDefault,
    };

    public static readonly SettingDefinition AdServers = new()
    {
        Key = AdServersKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 20,
        DisplayNameRu = "Контроллеры домена",
        DescriptionRu = "По одному хосту или IP на строку, без схемы. Перебор по порядку: недоступный КД ≠ неверный пароль.",
        ValueType = SettingValueType.String,
        DefaultValue = AdServersDefault,
        CustomUi = true,
    };

    public static readonly SettingDefinition AdPort = new()
    {
        Key = AdPortKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 30,
        DisplayNameRu = "Порт LDAP",
        DescriptionRu = "Обычно 636 для LDAPS или 389 без шифрования.",
        ValueType = SettingValueType.Integer,
        Min = 1,
        Max = 65535,
        DefaultValue = AdPortDefault.ToString(),
    };

    public static readonly SettingDefinition AdUseSsl = new()
    {
        Key = AdUseSslKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 40,
        DisplayNameRu = "Использовать SSL (LDAPS)",
        DescriptionRu = "Шифровать соединение с каталогом. Без SSL пароль уходит открытым текстом.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "true",
    };

    public static readonly SettingDefinition AdValidateCertificate = new()
    {
        Key = AdValidateCertificateKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 50,
        DisplayNameRu = "Проверять сертификат сервера",
        DescriptionRu = "Проверять цепочку и имя хоста сертификата LDAPS. На Windows можно отключить для отладки. На Linux проверка всегда включена — добавьте CA в каталог доверенных.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "true",
    };

    public static readonly SettingDefinition AdCaCertificatesDir = new()
    {
        Key = AdCaCertificatesDirKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 55,
        DisplayNameRu = "Каталог доверенных CA (Linux)",
        DescriptionRu = "Каталог PEM-сертификатов CA для libldap (TrustedCertificatesDirectory). На AlmaLinux обычно /etc/pki/tls/certs. На Windows не используется.",
        ValueType = SettingValueType.String,
        DefaultValue = AdCaCertificatesDirDefault,
    };

    public static readonly SettingDefinition AdBaseDn = new()
    {
        Key = AdBaseDnKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 60,
        DisplayNameRu = "Base DN",
        DescriptionRu = "Корень поиска в каталоге. Обычно не менять — выводится из домена (corp.example.local → DC=corp,DC=example,DC=local).",
        ValueType = SettingValueType.String,
        DefaultValue = AdBaseDnDefault,
    };

    public static readonly SettingDefinition AdBindUser = new()
    {
        Key = AdBindUserKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 70,
        DisplayNameRu = "Сервисная учётка (DN или UPN)",
        DescriptionRu = "Учётка для поиска пользователей и групп. Не используйте личный пароль администратора панели.",
        ValueType = SettingValueType.String,
        DefaultValue = AdBindUserDefault,
    };

    public static readonly SettingDefinition AdBindPassword = new()
    {
        Key = AdBindPasswordKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 80,
        DisplayNameRu = "Пароль сервисной учётки",
        DescriptionRu = "Хранится зашифрованным. В журнале и на экране значение не показывается.",
        ValueType = SettingValueType.Secret,
        DefaultValue = AdBindPasswordDefault,
    };

    public static readonly SettingDefinition AdTimeoutSeconds = new()
    {
        Key = AdTimeoutSecondsKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 90,
        DisplayNameRu = "Таймаут LDAP",
        DescriptionRu = "Сколько ждать ответ контроллера домена при входе и проверке.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 1,
        Max = 120,
        DefaultValue = AdTimeoutSecondsDefault.ToString(),
    };

    public static readonly SettingDefinition AdDomainAdminsAreAdmins = new()
    {
        Key = AdDomainAdminsAreAdminsKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 100,
        DisplayNameRu = "Члены Domain Admins — Администраторы панели",
        DescriptionRu = "Если включено, членство в Domain Admins домена (RID 512, транзитивно через tokenGroups) даёт роль Администратор. По умолчанию выкл.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "false",
    };

    public static readonly SettingDefinition AdGroupRoleMap = new()
    {
        Key = AdGroupRoleMapKey,
        GroupKey = "ad",
        GroupNameRu = "Вход через AD",
        GroupOrder = 15,
        Order = 110,
        DisplayNameRu = "Сопоставление групп AD и ролей",
        DescriptionRu = "Группы выбираются поиском в AD; роль привязана к SID группы (переименование не ломает сопоставление). При нескольких — самая сильная роль.",
        ValueType = SettingValueType.String,
        DefaultValue = AdGroupRoleMapDefault,
        CustomUi = true,
    };

    public static readonly SettingDefinition PanelCertMeta = new()
    {
        Key = PanelCertMetaKey,
        GroupKey = "panel_cert",
        GroupNameRu = "Сертификат панели",
        GroupOrder = 16,
        Order = 10,
        DisplayNameRu = "Метаданные сертификата панели",
        DescriptionRu = "Служебная запись: источник, отпечаток, кто загрузил. Правится только через вкладку «Сертификат панели».",
        ValueType = SettingValueType.String,
        DefaultValue = "",
        CustomUi = true,
    };

    public static readonly SettingDefinition PanelCertPfxPassword = new()
    {
        Key = PanelCertPfxPasswordKey,
        GroupKey = "panel_cert",
        GroupNameRu = "Сертификат панели",
        GroupOrder = 16,
        Order = 20,
        DisplayNameRu = "Пароль PFX сертификата панели",
        DescriptionRu = "Хранится только в зашифрованном виде (Data Protection). Не показывается в форме.",
        ValueType = SettingValueType.Secret,
        DefaultValue = "",
        CustomUi = true,
    };

    private static readonly IReadOnlyDictionary<string, SettingDefinition> ByKey =
        new Dictionary<string, SettingDefinition>(StringComparer.Ordinal)
        {
            [AgentPollIntervalSeconds.Key] = AgentPollIntervalSeconds,
            [AgentPublicAddress.Key] = AgentPublicAddress,
            [AgentApprovalLogIntervalMinutes.Key] = AgentApprovalLogIntervalMinutes,
            [AgentEnrollRatePerMinute.Key] = AgentEnrollRatePerMinute,
            [AgentCertLifetimeDays.Key] = AgentCertLifetimeDays,
            [AgentCertRenewBeforeDays.Key] = AgentCertRenewBeforeDays,
            [AgentPollJitterPercent.Key] = AgentPollJitterPercent,
            [AgentOfflineAfterMissedPolls.Key] = AgentOfflineAfterMissedPolls,
            [AgentLastSeenFlushSeconds.Key] = AgentLastSeenFlushSeconds,
            [AgentMaxConcurrentRequests.Key] = AgentMaxConcurrentRequests,
            [AgentPackageCacheMinutes.Key] = AgentPackageCacheMinutes,
            [AgentPackageCacheCleanupMinutes.Key] = AgentPackageCacheCleanupMinutes,
            [AgentApprovalAutoRejectDays.Key] = AgentApprovalAutoRejectDays,
            [AgentAutoUpdate.Key] = AgentAutoUpdate,
            [AgentUpdateGuardMinutes.Key] = AgentUpdateGuardMinutes,
            [AgentUpdateTimeoutMinutes.Key] = AgentUpdateTimeoutMinutes,
            [ServerKeepReleases.Key] = ServerKeepReleases,
            [PanelSessionIdleMinutes.Key] = PanelSessionIdleMinutes,
            [PanelLoginMaxFailed.Key] = PanelLoginMaxFailed,
            [PanelLoginLockoutMinutes.Key] = PanelLoginLockoutMinutes,
            [PanelLoginRatePerMinute.Key] = PanelLoginRatePerMinute,
            [PanelForceDefaultPasswordChange.Key] = PanelForceDefaultPasswordChange,
            [AuditRetentionDays.Key] = AuditRetentionDays,
            [NetStatsEnabled.Key] = NetStatsEnabled,
            [NetStatsBatchIntervalMinutes.Key] = NetStatsBatchIntervalMinutes,
            [NetStatsMaxPerBatch.Key] = NetStatsMaxPerBatch,
            [NetStatsAgentBufferMb.Key] = NetStatsAgentBufferMb,
            [NetStatsRetentionDays.Key] = NetStatsRetentionDays,
            [ApplyManagementAddresses.Key] = ApplyManagementAddresses,
            [ApplyManagementPorts.Key] = ApplyManagementPorts,
            [ApplyManagementPortsWindows.Key] = ApplyManagementPortsWindows,
            [ApplyWindowsAsIs.Key] = ApplyWindowsAsIs,
            [ApplyConfirmWindowSeconds.Key] = ApplyConfirmWindowSeconds,
            [DriftAction.Key] = DriftAction,
            [DriftOfflineAction.Key] = DriftOfflineAction,
            [DriftCheckSeconds.Key] = DriftCheckSeconds,
            [RolloutBatchSize.Key] = RolloutBatchSize,
            [RolloutHostTimeoutSeconds.Key] = RolloutHostTimeoutSeconds,
            [PolicyHostRulesEnabled.Key] = PolicyHostRulesEnabled,
            [MapCollapseThreshold.Key] = MapCollapseThreshold,
            [MapMaxEdges.Key] = MapMaxEdges,
            [AdEnabled.Key] = AdEnabled,
            [AdDomain.Key] = AdDomain,
            [AdServers.Key] = AdServers,
            [AdPort.Key] = AdPort,
            [AdUseSsl.Key] = AdUseSsl,
            [AdValidateCertificate.Key] = AdValidateCertificate,
            [AdCaCertificatesDir.Key] = AdCaCertificatesDir,
            [AdBaseDn.Key] = AdBaseDn,
            [AdBindUser.Key] = AdBindUser,
            [AdBindPassword.Key] = AdBindPassword,
            [AdTimeoutSeconds.Key] = AdTimeoutSeconds,
            [AdDomainAdminsAreAdmins.Key] = AdDomainAdminsAreAdmins,
            [AdGroupRoleMap.Key] = AdGroupRoleMap,
            [PanelCertMeta.Key] = PanelCertMeta,
            [PanelCertPfxPassword.Key] = PanelCertPfxPassword,
        };

    public static IReadOnlyList<SettingDefinition> All { get; } =
        ByKey.Values.OrderBy(x => x.GroupOrder).ThenBy(x => x.Order).ThenBy(x => x.Key).ToList();

    public static IEnumerable<IGrouping<string, SettingDefinition>> Groups =>
        All.GroupBy(x => x.GroupKey);

    public static bool TryGet(string key, out SettingDefinition definition) =>
        ByKey.TryGetValue(key, out definition!);

    public static SettingDefinition GetRequired(string key)
    {
        if (!TryGet(key, out var definition))
        {
            throw new KeyNotFoundException($"Неизвестная настройка: {key}");
        }

        return definition;
    }
}
