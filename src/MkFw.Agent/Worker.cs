using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MkFw.Agent.Configuration;
using MkFw.Agent.Monitoring;
using MkFw.Agent.Update;
using MkFw.Contracts.Agent;

namespace MkFw.Agent;

public sealed class Worker(
    ILogger<Worker> logger,
    IOptions<AgentOptions> options) : BackgroundService
{
    private int _pollIntervalSeconds = 300;
    private int _jitterPercent = 10;
    private bool _revokedLogged;
    private DateTimeOffset _lastApprovalLogUtc;
    private TimeSpan _errorBackoff = TimeSpan.FromSeconds(5);
    private MonitoringRuntime? _monitoring;
    private AgentUpdater? _updater;
    /// <summary>1 — идёт подготовка/скачивание обновления (опрос и apply не блокируются).</summary>
    private int _updateBusy;
    /// <summary>Применение, откат, снятие и сверка правил — строго по одному.</summary>
    private readonly SemaphoreSlim _rulesGate = new(1, 1);
    private Apply.DriftMonitor? _drift;
    /// <summary>Последний опрос удался. До первого ответа считаем, что связь есть.</summary>
    private volatile bool _online = true;
    /// <summary>Итог отката при старте — до первого удачного опроса.</summary>
    private Apply.ApplyOutcome? _startupOutcome;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var opts = options.Value;
        if (string.IsNullOrWhiteSpace(opts.ServerUrl))
        {
            logger.LogWarning("MkFwAgent:ServerUrl пуст — опрос не выполняется.");
            await IdleForeverAsync(stoppingToken).ConfigureAwait(false);
            return;
        }

        var dataDir = AgentPaths.ResolveDataDir(opts);
        Directory.CreateDirectory(dataDir);
        AgentIdentity.RestrictDataDir(dataDir);
        opts.TrustCaPath = CaBootstrap.ResolveCaPath(opts, dataDir);
        _monitoring = new MonitoringRuntime(logger);
        _monitoring.EnsureBuffer(dataDir);
        // выгрузка пачек сразу по таймеру пачки (а не только при опросе) — свой mTLS-клиент на вызов
        _monitoring.SetUploader(async send =>
        {
            using var cert = AgentIdentity.LoadClientCert(dataDir);
            using var handler = AgentHttp.CreateHandler(opts, cert);
            using var http = CreateClient(opts, handler);
            await send(http).ConfigureAwait(false);
        });
        // первый снимок до опроса — хэши в PollRequest не пустые после старта
        _monitoring.CollectStateNow();

        // восстановить подтверждённый набор до первого опроса
        try
        {
            if (CreateApplier(dataDir) is { } applier)
            {
                // неподтверждённый набор откатить сразу, не дожидаясь связи с сервером: иначе хост остался бы с ним или без правил
                _startupOutcome = applier.RecoverIncompleteTransaction();

                _drift = new Apply.DriftMonitor(
                    applier, () => Apply.ServerAccessGuard.ResolveServer(opts.ServerUrl, dataDir), dataDir, logger);
                _drift.Start(BootId());
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Восстановление правил MK FW при старте");
        }

        if (OperatingSystem.IsWindows())
        {
            TurnOffWindowsFirewall(dataDir);
        }

        logger.LogInformation("Агент MK FW: сервер {Url}, данные {DataDir}", opts.ServerUrl, dataDir);
        var driftLoop = DriftLoopAsync(stoppingToken);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await CaBootstrap.EnsureCaAsync(
                            opts,
                            dataDir,
                            new HttpCaDownloader(),
                            logger,
                            stoppingToken)
                        .ConfigureAwait(false);
                    await EnsureEnrolledAsync(opts, dataDir, stoppingToken).ConfigureAwait(false);
                    await PollOnceAsync(opts, dataDir, stoppingToken).ConfigureAwait(false);
                    _online = true;
                    _errorBackoff = TimeSpan.FromSeconds(5);
                    _revokedLogged = false;
                }
                catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Forbidden)
                {
                    _online = true; // сервер ответил
                    if (!_revokedLogged)
                    {
                        logger.LogError("Агент отозван сервером (403). Дальше — тихие повторы.");
                        _revokedLogged = true;
                    }

                    await DelayPollAsync(stoppingToken).ConfigureAwait(false);
                    continue;
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
                {
                    _online = false;
                    logger.LogWarning(ex, "Сбой цикла агента; пауза {Seconds} с", _errorBackoff.TotalSeconds);
                    try
                    {
                        await Task.Delay(_errorBackoff, stoppingToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                    {
                        break;
                    }

                    var next = TimeSpan.FromSeconds(Math.Min(_pollIntervalSeconds, _errorBackoff.TotalSeconds * 2));
                    _errorBackoff = next;
                    continue;
                }

                await DelayPollAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        finally
        {
            await driftLoop.ConfigureAwait(false);
            _monitoring?.Dispose();
        }
    }

    private async Task EnsureEnrolledAsync(AgentOptions opts, string dataDir, CancellationToken ct)
    {
        var certPath = AgentPaths.CertPath(dataDir);
        var keyPath = AgentPaths.KeyPath(dataDir);
        var tokenPath = AgentPaths.TokenPath(dataDir);
        await TryAdoptEnrollJsonAsync(opts, dataDir, certPath, tokenPath, ct).ConfigureAwait(false);
        // Есть свежий токен (повторный запуск установщика) — перерегистрация, даже если сертификат уже есть (аудит 1b, M2).
        if (File.Exists(certPath) && File.Exists(keyPath) && !File.Exists(tokenPath))
        {
            return;
        }

        if (!File.Exists(tokenPath))
        {
            throw new InvalidOperationException("Нет сертификата и нет enroll.token — зарегистрируйте агента заново.");
        }

        var token = (await File.ReadAllTextAsync(tokenPath, ct).ConfigureAwait(false)).Trim();
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException("enroll.token пуст.");
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=mkfw-agent-temp", ecdsa, HashAlgorithmName.SHA256);
        var csrPem = request.CreateSigningRequestPem();

        var enrollBody = new EnrollRequest
        {
            Token = token,
            MachineId = MachineId.Read(),
            Hostname = Dns.GetHostName(),
            OsFamily = OperatingSystem.IsWindows() ? "Windows" : "Linux",
            OsName = AgentIdentity.GetOsName(),
            OsVersion = AgentIdentity.GetOsVersion(),
            AgentVersion = AgentIdentity.GetAgentVersion(),
            IpAddresses = AgentIdentity.GetLocalIps(),
            CsrPem = csrPem,
        };

        X509Certificate2? proofCert = null;
        if (File.Exists(certPath) && File.Exists(keyPath))
        {
            proofCert = AgentIdentity.LoadClientCert(dataDir);
        }

        using (proofCert)
        {
            using var handler = AgentHttp.CreateHandler(opts, proofCert);
            using var http = CreateClient(opts, handler);
            using var response = await AgentJson.PostApiAsync(http, "api/agent/enroll", enrollBody, ct)
                .ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var code = (int)response.StatusCode;
                if (code is >= 400 and < 500 && code != 429 && File.Exists(certPath) && File.Exists(keyPath))
                {
                    logger.LogError(
                        "Перерегистрация отклонена сервером (HTTP {Code}: {Body}). Токен удалён, агент работает с прежней регистрацией.",
                        code,
                        Truncate(body));
                    File.Delete(tokenPath);
                    return;
                }

                throw new HttpRequestException(
                    $"enroll HTTP {code}: {Truncate(body)}",
                    null,
                    response.StatusCode);
            }

            var enroll = AgentJson.DeserializeApi<EnrollResponse>(body)
                ?? throw new InvalidOperationException("Пустой ответ enroll.");

            await AgentIdentity.WriteSecretAsync(keyPath, ecdsa.ExportPkcs8PrivateKeyPem(), ct).ConfigureAwait(false);
            await AgentIdentity.WriteSecretAsync(certPath, enroll.CertificatePem, ct).ConfigureAwait(false);
            AgentIdentity.RestrictFile(keyPath);
            AgentIdentity.RestrictFile(certPath);
            await File.WriteAllTextAsync(AgentPaths.HostIdPath(dataDir), enroll.HostId.ToString("D"), ct)
                .ConfigureAwait(false);
            File.Delete(tokenPath);
            TryDeleteEnrollJson();
            await File.WriteAllTextAsync(AgentPaths.EnrolledOkPath(dataDir), DateTimeOffset.UtcNow.ToString("O"), ct)
                .ConfigureAwait(false);

            _pollIntervalSeconds = Math.Max(30, enroll.PollIntervalSeconds);
            _jitterPercent = Math.Clamp(enroll.JitterPercent, 0, 50);
            logger.LogInformation("Регистрация успешна, hostId={HostId}", enroll.HostId);
        }
    }

    private async Task PollOnceAsync(AgentOptions opts, string dataDir, CancellationToken ct)
    {
        using var clientCert = AgentIdentity.LoadClientCert(dataDir);
        using var handler = AgentHttp.CreateHandler(opts, clientCert);
        using var http = CreateClient(opts, handler);

        var pollBody = new PollRequest
        {
            AgentVersion = AgentIdentity.GetAgentVersion(),
            Hostname = Dns.GetHostName(),
            OsName = AgentIdentity.GetOsName(),
            OsVersion = AgentIdentity.GetOsVersion(),
            IpAddresses = AgentIdentity.GetLocalIps(),
            RulesHash = _monitoring?.LastRulesHash,
            PortsHash = _monitoring?.LastPortsHash,
            PackageFormat = PackageFormatDetector.Current,
        };

        using var response = await AgentJson.PostApiAsync(http, "api/agent/poll", pollBody, ct)
            .ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Forbidden)
        {
            throw new HttpRequestException(body, null, response.StatusCode);
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"poll HTTP {(int)response.StatusCode}: {Truncate(body)}",
                null,
                response.StatusCode);
        }

        var poll = AgentJson.DeserializeApi<PollResponse>(body)
            ?? throw new InvalidOperationException("Пустой ответ poll.");

        _pollIntervalSeconds = Math.Max(30, poll.PollIntervalSeconds);
        _jitterPercent = Math.Clamp(poll.JitterPercent, 0, 50);
        logger.LogDebug("poll OK: interval={Interval}s renew={Renew} sendState={Send}",
            poll.PollIntervalSeconds, poll.RenewCertificate, poll.SendState);

        // Опрос прошёл: незавершённое самообновление сверяем с версией сразу (до применения правил),
        // чтобы сбой apply не оставил новую версию без отметки update-ok и не вызвал откат сторожем.
        // Пока идёт фоновое скачивание/подготовка — не трогаем Preparing (иначе Failed + снос updates).
        var updater = GetUpdater(opts, dataDir);
        if (!IsUpdateBusy)
        {
            await RunUpdateStepAsync(
                    () => updater.ReconcileAsync(http, AgentIdentity.GetAgentVersion(), ct),
                    "сверка состояния обновления")
                .ConfigureAwait(false);
        }

        if (poll.AwaitingApproval)
        {
            var now = DateTimeOffset.UtcNow;
            var logEvery = poll.ApprovalLogIntervalMinutes > 0 ? poll.ApprovalLogIntervalMinutes : 15;
            if (_lastApprovalLogUtc == default || now - _lastApprovalLogUtc >= TimeSpan.FromMinutes(logEvery))
            {
                logger.LogInformation(
                    "Ожидает подтверждения администратора в панели; опрос продолжается каждые {Interval} с.",
                    poll.PollIntervalSeconds);
                _lastApprovalLogUtc = now;
            }

            if (poll.RenewCertificate)
            {
                await RenewAsync(opts, dataDir, ct).ConfigureAwait(false);
            }

            return;
        }

        _monitoring?.ApplyPoll(poll, opts.ServerUrl, dataDir);
        if (_monitoring is not null)
        {
            // state уже собран фоном; хэши в PollRequest — текущие
            await _monitoring.SendStateIfNeededAsync(http, poll.SendState, ct).ConfigureAwait(false);
            await _monitoring.DrainNetStatsAsync(http, ct).ConfigureAwait(false);
        }

        await _rulesGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await TryApplyAsync(opts, dataDir, http, poll, ct).ConfigureAwait(false);
            await ReportDriftAsync(http, poll, ct).ConfigureAwait(false);
        }
        finally
        {
            _rulesGate.Release();
        }

        // самообновление — фоном: скачивание не блокирует опрос, apply и продление сертификата
        TryStartUpdateInBackground(opts, dataDir, updater, poll.AgentUpdate, ct);

        if (poll.RenewCertificate)
        {
            await RenewAsync(opts, dataDir, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Запуск подготовки обновления отдельной задачей; повтор при уже идущей — no-op.</summary>
    private void TryStartUpdateInBackground(
        AgentOptions opts,
        string dataDir,
        AgentUpdater updater,
        AgentUpdateDto? update,
        CancellationToken ct)
    {
        if (update is null)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _updateBusy, 1, 0) != 0)
        {
            logger.LogDebug("Подготовка обновления уже идёт — повторное поручение отложено");
            return;
        }

        _ = Task.Run(
            async () =>
            {
                try
                {
                    using var clientCert = AgentIdentity.LoadClientCert(dataDir);
                    using var handler = AgentHttp.CreateHandler(opts, clientCert);
                    using var http = CreateClient(opts, handler);
                    await RunUpdateStepAsync(
                            () => updater.HandleAsync(http, update, AgentIdentity.GetAgentVersion(), ct),
                            "самообновление агента")
                        .ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "Сбой фонового самообновления");
                }
                finally
                {
                    Interlocked.Exchange(ref _updateBusy, 0);
                }
            },
            CancellationToken.None);
    }

    /// <summary>Для автотестов: идёт ли фоновая подготовка обновления.</summary>
    internal bool IsUpdateBusy => Volatile.Read(ref _updateBusy) != 0;

    private AgentUpdater GetUpdater(AgentOptions opts, string dataDir) =>
        _updater ??= new AgentUpdater(opts, dataDir, logger, PackageFormatDetector.Current);

    private async Task RunUpdateStepAsync(Func<Task> step, string what)
    {
        try
        {
            await step().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Сбой: {Step}", what);
        }
    }

    private async Task TryApplyAsync(
        AgentOptions opts,
        string dataDir,
        HttpClient http,
        PollResponse poll,
        CancellationToken ct)
    {
        var applier = CreateApplier(dataDir);
        if (applier is null)
        {
            return;
        }

        if (_startupOutcome is { } startup && await PostApplyResultAsync(http, startup, ct).ConfigureAwait(false))
        {
            _startupOutcome = null;
        }

        // незавершённая транзакция после рестарта агента / ребута
        var recovered = applier.RecoverIncompleteTransaction();
        if (recovered is not null)
        {
            NoteRollback(recovered);
            await PostApplyResultAsync(http, recovered, ct).ConfigureAwait(false);
        }

        if (poll.ClearRules)
        {
            var cleared = applier.ClearAll();
            await PostApplyResultAsync(http, cleared, ct).ConfigureAwait(false);
            return;
        }

        if (poll.DesiredVersion <= 0
            || !string.Equals(poll.Mode, "Enforce", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        using var desiredResponse = await http.GetAsync("api/agent/desired", ct).ConfigureAwait(false);
        if (desiredResponse.StatusCode == System.Net.HttpStatusCode.NoContent)
        {
            return;
        }

        if (!desiredResponse.IsSuccessStatusCode)
        {
            logger.LogWarning("desired HTTP {Code}", (int)desiredResponse.StatusCode);
            return;
        }

        var desiredBody = await desiredResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        MkFw.Contracts.Apply.DesiredStateDto? desired;
        try
        {
            desired = AgentJson.DeserializeApi<MkFw.Contracts.Apply.DesiredStateDto>(desiredBody);
        }
        catch (JsonException ex)
        {
            logger.LogError(ex, "desired JSON не разобран — правила не применяются.");
            await PostApplyResultAsync(
                    http,
                    new Apply.ApplyOutcome(nameof(MkFw.Contracts.Apply.ApplyResultStatus.Rejected),
                        "Агент не смог разобрать набор правил от сервера — правила не изменены.", poll.DesiredVersion),
                    ct)
                .ConfigureAwait(false);
            return;
        }

        if (desired is null || desired.Version <= 0)
        {
            return;
        }

        HttpClient CreateConfirmClient()
        {
            var cert = AgentIdentity.LoadClientCert(dataDir);
            var handler = AgentHttp.CreateConfirmHandler(opts, cert);
            return new ConfirmHttpClient(handler, cert, opts);
        }

        var outcome = await applier.ApplyAsync(
                desired, poll.Mode, opts.ServerUrl, dataDir, CreateConfirmClient, ct)
            .ConfigureAwait(false);
        _startupOutcome = null; // итог отката при старте уже устарел
        NoteRollback(outcome);
        await PostApplyResultAsync(http, outcome, ct).ConfigureAwait(false);
    }

    private void NoteRollback(Apply.ApplyOutcome outcome)
    {
        if (outcome.Status == nameof(MkFw.Contracts.Apply.ApplyResultStatus.RolledBack))
        {
            _drift?.RolledBack();
        }
    }

    private Apply.IHostApplier? CreateApplier(string dataDir)
    {
        var store = new Apply.AppliedRulesStore(dataDir);
        if (OperatingSystem.IsLinux())
        {
            return new Apply.NftApplier(new Apply.ProcessNftCmd(), store, logger: logger);
        }

        return OperatingSystem.IsWindows()
            ? new Apply.WindowsApplier(
                new Apply.WfpPacketFilter(), new Apply.WindowsFirewallPolicy(dataDir), store, Apply.LegacyWindowsRules.Remove, logger)
            : null;
    }

    /// <summary>Метка загрузки ОС; null — правила переживают перезагрузку (Windows) или метки нет.</summary>
    private static string? BootId()
    {
        const string path = "/proc/sys/kernel/random/boot_id";
        return OperatingSystem.IsLinux() && File.Exists(path) ? File.ReadAllText(path).Trim() : null;
    }

    /// <summary>Сверка по своему таймеру — связь с сервером не нужна (ADR-0009).</summary>
    private async Task DriftLoopAsync(CancellationToken ct)
    {
        while (_drift is { } drift && !ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(drift.CheckEvery, ct).ConfigureAwait(false);
                await _rulesGate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    drift.Tick(_online);
                }
                finally
                {
                    _rulesGate.Release();
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Сбой сверки правил MK FW");
            }
        }
    }

    private async Task ReportDriftAsync(HttpClient http, PollResponse poll, CancellationToken ct)
    {
        if (_drift is not { } drift)
        {
            return;
        }

        drift.ApplySettings(poll);
        // поручение снять важнее поручения вернуть
        var restore = poll.ClearRules ? null : poll.RestoreRequestId;
        if (restore is null)
        {
            drift.Tick(online: true);
        }
        else
        {
            drift.RestoreByRequest();
        }

        // сервер старше 0.17 расхождений не принимает
        if (poll.DriftCheckSeconds <= 0 || drift.BuildReport(restore) is not { } report)
        {
            return;
        }

        using var response = await AgentJson.PostApiAsync(http, "api/agent/drift", report, ct).ConfigureAwait(false);
        if (response.IsSuccessStatusCode)
        {
            drift.Delivered();
        }
        else
        {
            logger.LogWarning("drift HTTP {Code}", (int)response.StatusCode);
        }
    }
    /// <summary>Сразу при установке и при каждом старте (решение владельца 25.12.2026, ADR-0008).</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private void TurnOffWindowsFirewall(string dataDir)
    {
        try
        {
            new Apply.WindowsFirewallPolicy(dataDir).TurnOff();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Файрвол Windows не выключен локальной политикой");
        }
    }

    private async Task<bool> PostApplyResultAsync(
        HttpClient http,
        Apply.ApplyOutcome outcome,
        CancellationToken ct)
    {
        var body = new MkFw.Contracts.Apply.ApplyResultRequest
        {
            Version = outcome.Version,
            Status = outcome.Status,
            Error = outcome.ErrorRu,
        };
        using var response = await AgentJson.PostApiAsync(http, "api/agent/apply-result", body, ct)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            logger.LogWarning("apply-result HTTP {Code}", (int)response.StatusCode);
        }

        return response.IsSuccessStatusCode;
    }

    /// <summary>Confirm-клиент: новый handler без пула + Dispose сертификата.</summary>
    private sealed class ConfirmHttpClient : HttpClient
    {
        private readonly X509Certificate2 _cert;

        public ConfirmHttpClient(HttpMessageHandler handler, X509Certificate2 cert, AgentOptions opts)
            : base(handler, disposeHandler: true)
        {
            _cert = cert;
            BaseAddress = new Uri(opts.ServerUrl.TrimEnd('/') + "/");
            Timeout = TimeSpan.FromSeconds(60);
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing)
            {
                _cert.Dispose();
            }
        }
    }

    private async Task RenewAsync(AgentOptions opts, string dataDir, CancellationToken ct)
    {
        logger.LogInformation("Обновление клиентского сертификата…");
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=mkfw-agent-temp", ecdsa, HashAlgorithmName.SHA256);
        var csrPem = request.CreateSigningRequestPem();

        using var oldCert = AgentIdentity.LoadClientCert(dataDir);
        using var handler = AgentHttp.CreateHandler(opts, oldCert);
        using var http = CreateClient(opts, handler);
        using var response = await AgentJson.PostApiAsync(
                http,
                "api/agent/renew",
                new RenewRequest { CsrPem = csrPem },
                ct)
            .ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"renew HTTP {(int)response.StatusCode}: {Truncate(body)}",
                null,
                response.StatusCode);
        }

        var renew = AgentJson.DeserializeApi<RenewResponse>(body)
            ?? throw new InvalidOperationException("Пустой ответ renew.");

        var keyPath = AgentPaths.KeyPath(dataDir);
        var certPath = AgentPaths.CertPath(dataDir);
        var keyTmp = keyPath + ".new";
        var certTmp = certPath + ".new";
        await AgentIdentity.WriteSecretAsync(keyTmp, ecdsa.ExportPkcs8PrivateKeyPem(), ct).ConfigureAwait(false);
        await AgentIdentity.WriteSecretAsync(certTmp, renew.CertificatePem, ct).ConfigureAwait(false);
        AgentIdentity.RestrictFile(keyTmp);
        AgentIdentity.RestrictFile(certTmp);
        File.Move(keyTmp, keyPath, overwrite: true);
        File.Move(certTmp, certPath, overwrite: true);
        logger.LogInformation("Сертификат обновлён");
    }

    private async Task TryAdoptEnrollJsonAsync(
        AgentOptions opts,
        string dataDir,
        string certPath,
        string tokenPath,
        CancellationToken ct)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        const string enrollPath = "/etc/mkfw-agent/enroll.json";
        if (!File.Exists(enrollPath) || File.Exists(tokenPath))
        {
            return;
        }

        if (File.Exists(certPath) && File.Exists(AgentPaths.KeyPath(dataDir)))
        {
            return;
        }

        try
        {
            var (server, fp, token) = await ConfigureCommand.ReadEnrollJsonAsync(enrollPath).ConfigureAwait(false);
            if (MsiEnrollPlaceholders.IsUnset(token) || string.IsNullOrWhiteSpace(token))
            {
                return;
            }

            Directory.CreateDirectory(dataDir);
            AgentIdentity.RestrictDataDir(dataDir);
            await ConfigureCommand.WriteTokenFileAsync(tokenPath, token, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(opts.ServerUrl) && !MsiEnrollPlaceholders.IsUnset(server))
            {
                opts.ServerUrl = "https://" + AgentServerAddress.Validate(server);
            }

            if (string.IsNullOrWhiteSpace(opts.CaFingerprintSha256) && !MsiEnrollPlaceholders.IsUnset(fp))
            {
                opts.CaFingerprintSha256 = fp;
            }

            logger.LogWarning("Регистрация из /etc/mkfw-agent/enroll.json (postinstall не удалил файл — прошлый configure не удался).");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Не удалось прочитать enroll.json при старте");
        }
    }

    private static void TryDeleteEnrollJson()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        const string enrollPath = "/etc/mkfw-agent/enroll.json";
        try
        {
            if (File.Exists(enrollPath))
            {
                File.Delete(enrollPath);
            }
        }
        catch
        {
            // не критично
        }
    }

    private async Task DelayPollAsync(CancellationToken ct)
    {
        var baseMs = _pollIntervalSeconds * 1000.0;
        var jitter = _jitterPercent / 100.0;
        var factor = 1.0 + ((Random.Shared.NextDouble() * 2) - 1) * jitter;
        var delay = TimeSpan.FromMilliseconds(Math.Max(1000, baseMs * factor));
        await Task.Delay(delay, ct).ConfigureAwait(false);
    }

    private static async Task IdleForeverAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(Timeout.Infinite, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    private static HttpClient CreateClient(AgentOptions opts, HttpMessageHandler handler) =>
        new(handler)
        {
            BaseAddress = new Uri(opts.ServerUrl.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(60),
        };

    private static string Truncate(string value) =>
        value.Length <= 200 ? value : value[..200] + "…";
}
