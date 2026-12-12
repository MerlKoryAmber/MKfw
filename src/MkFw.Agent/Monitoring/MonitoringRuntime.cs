using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Text.Json;
using MkFw.Agent.Configuration;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

/// <summary>Снимок state (фоновый сбор) + сбор/отправка netstats. Ошибки не роняют опрос.</summary>
public sealed class MonitoringRuntime : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly ILogger _logger;
    private readonly Func<ILogger?, FirewallSnapshot> _collectFirewall;
    private readonly Func<ILogger?, IReadOnlyList<ListeningPortDto>> _collectPorts;
    private readonly Func<HttpClient, NetStatsBatchRequest, CancellationToken, Task<NetStatsUploadResult>>? _uploadOverride;
    private readonly NetStatsAggregator _agg = new();
    private NetStatsDiskBuffer? _buffer;
    private IDisposable? _collector;
    private WindowsEtwCollector? _etw;
    private bool _netStatsWanted;
    private bool _collectorRunning;
    private string? _collectorStatus = "unknown";
    private string? _collectorReason;
    private string? _currentRulesHash;
    private string? _currentPortsHash;
    private AgentStateRequest? _cachedState;
    private readonly object _stateGate = new();
    private string? _rejectedStateFingerprint;
    private bool _rejectedStateLogged;
    private int _pollIntervalSeconds = 300;
    private int _batchIntervalMinutes = 15;
    private int _maxPerBatch = 5000;
    private int _bufferMb = 50;
    private string? _dataDir;
    private CancellationTokenSource? _loopsCts;
    private CancellationTokenSource? _stateWakeCts;
    private CancellationTokenSource? _batchWakeCts;
    private readonly object _wakeGate = new();
    private Task? _stateLoop;
    private Task? _batchLoop;
    private HashSet<int> _listeningPorts = [];
    private volatile Dictionary<(string Proto, int Port), string> _listenerProcesses = new();
    private bool _localAddressesConfigured;

    public MonitoringRuntime(ILogger logger)
        : this(logger, FirewallCollector.Collect, ListeningPortsCollector.Collect, null)
    {
    }

    /// <summary>Для тестов: фейковые сборщики и отправитель.</summary>
    public MonitoringRuntime(
        ILogger logger,
        Func<ILogger?, FirewallSnapshot> collectFirewall,
        Func<ILogger?, IReadOnlyList<ListeningPortDto>> collectPorts,
        Func<HttpClient, NetStatsBatchRequest, CancellationToken, Task<NetStatsUploadResult>>? uploadOverride)
    {
        _logger = logger;
        _collectFirewall = collectFirewall;
        _collectPorts = collectPorts;
        _uploadOverride = uploadOverride;
    }

    public string? LastRulesHash
    {
        get { lock (_stateGate) return _currentRulesHash; }
    }

    public string? LastPortsHash
    {
        get { lock (_stateGate) return _currentPortsHash; }
    }

    public NetStatsAggregator Aggregator => _agg;

    public void EnsureBuffer(string dataDir)
    {
        _dataDir = dataDir;
        _buffer ??= new NetStatsDiskBuffer(dataDir, _bufferMb);
        EnsureLoops();
    }

    public void ApplyPoll(PollResponse poll, string serverUrl, string dataDir)
    {
        var newPoll = Math.Max(30, poll.PollIntervalSeconds);
        var newBatch = Math.Clamp(poll.NetStatsBatchIntervalMinutes, 1, 1440);
        var intervalsChanged = newPoll != _pollIntervalSeconds || newBatch != _batchIntervalMinutes;
        _pollIntervalSeconds = newPoll;
        _batchIntervalMinutes = newBatch;
        _maxPerBatch = Math.Clamp(poll.NetStatsMaxPerBatch, 100, 50000);
        _bufferMb = Math.Clamp(poll.NetStatsAgentBufferMb, 1, 1024);
        _dataDir = dataDir;
        EnsureBuffer(dataDir);
        _buffer!.SetMaxMb(_bufferMb);

        ConfigureServer(serverUrl);
        EnsureLocalAddresses();
        EnsureLoops();
        if (intervalsChanged)
        {
            SignalIntervalsChanged();
        }

        if (poll.NetStatsEnabled)
        {
            StartCollectorIfNeeded();
        }
        else
        {
            StopCollectorAndClear();
        }
    }

    /// <summary>Собрать снимок сейчас (вне опроса). Тесты и фоновый цикл.</summary>
    public void CollectStateNow()
    {
        try
        {
            var snap = _collectFirewall(_logger);
            var ports = _collectPorts(_logger);
            var ifaces = Apply.HostInterfacesCollector.Collect();
            var containerPorts = CollectContainerPorts();
            var firewall = WithMkFwTags(snap.Firewall, _dataDir);
            var rulesHash = StateHasher.RulesHash(firewall);
            var portsHash = MkFw.Contracts.Agent.StateHashes.PortsAndInterfaces(ports, ifaces, containerPorts);
            var body = new AgentStateRequest
            {
                Backend = snap.Backend,
                Firewall = firewall,
                ListeningPorts = ports,
                CollectedAtUtc = DateTimeOffset.UtcNow,
                RulesHash = rulesHash,
                PortsHash = portsHash,
                Interfaces = ifaces,
                ContainerPorts = containerPorts,
            };

            lock (_stateGate)
            {
                _cachedState = body;
                _currentRulesHash = rulesHash;
                _currentPortsHash = portsHash;
                if (_rejectedStateFingerprint is not null
                    && _rejectedStateFingerprint != Fingerprint(rulesHash, portsHash))
                {
                    _rejectedStateFingerprint = null;
                    _rejectedStateLogged = false;
                }
            }

            _listeningPorts = ports
                .Where(p => string.Equals(p.Protocol, "UDP", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(p.Protocol, "TCP", StringComparison.OrdinalIgnoreCase))
                .Select(p => p.Port)
                .ToHashSet();
            _listenerProcesses = ports
                .Where(p => !string.IsNullOrWhiteSpace(p.ProcessName))
                .GroupBy(p => (Proto: p.Protocol.ToUpperInvariant(), p.Port))
                .ToDictionary(g => g.Key, g => g.First().ProcessName!);
            if (OperatingSystem.IsWindows())
            {
                _etw?.UpdateListeningPorts(_listeningPorts);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Сбой фонового сбора state");
        }
    }

    public async Task SendStateIfNeededAsync(HttpClient http, bool sendState, CancellationToken ct)
    {
        if (!sendState)
        {
            return;
        }

        AgentStateRequest body;
        string fingerprint;
        lock (_stateGate)
        {
            if (_cachedState is null || _currentRulesHash is null || _currentPortsHash is null)
            {
                return;
            }

            fingerprint = Fingerprint(_currentRulesHash, _currentPortsHash);
            if (_rejectedStateFingerprint == fingerprint)
            {
                return;
            }

            body = _cachedState;
        }

        try
        {
            using var content = JsonContent.Create(body, options: JsonOptions);
            using var response = await http.PostAsync("api/agent/state", content, ct).ConfigureAwait(false);
            if (response.StatusCode == System.Net.HttpStatusCode.RequestEntityTooLarge)
            {
                lock (_stateGate)
                {
                    _rejectedStateFingerprint = fingerprint;
                    if (!_rejectedStateLogged)
                    {
                        _logger.LogError("Снимок state больше лимита — отклонён сервером (413), повтор с тем же хэшем не шлём.");
                        _rejectedStateLogged = true;
                    }
                }

                return;
            }

            if (!response.IsSuccessStatusCode)
            {
                var err = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                _logger.LogWarning("state HTTP {Code}: {Body}", (int)response.StatusCode, Truncate(err));
                return;
            }

            _logger.LogInformation(
                "Снимок state отправлен: backend={Backend}, rules={Rules}, ports={Ports}",
                body.Backend,
                body.Firewall.Rules?.Count ?? 0,
                body.ListeningPorts.Count);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Сбой отправки state");
        }
    }

    /// <summary>Попытка выгрузить одну пачку из буфера (после снимка по таймеру).</summary>
    public async Task FlushNetStatsOnceAsync(HttpClient http, CancellationToken ct)
    {
        if (!_netStatsWanted || _buffer is null)
        {
            return;
        }

        var pending = _buffer.Peek();
        if (pending is null)
        {
            return;
        }

        try
        {
            var result = await PostBatchAsync(http, pending, ct).ConfigureAwait(false);
            switch (result)
            {
                case NetStatsUploadResult.Success:
                case NetStatsUploadResult.Discard:
                    _buffer.DequeueAck();
                    break;
                case NetStatsUploadResult.RetryLater:
                    break;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // исключение — пачка остаётся в буфере
            _logger.LogWarning(ex, "Сбой отправки netstats (пачка сохранена)");
        }
    }

    /// <summary>
    /// Выгрузить буфер целиком (до <paramref name="maxBatches"/> пачек): по одной, удаление только после 2xx/выброса;
    /// первая неудача — стоп, остаток ждёт следующей попытки. Один выгружающий за раз — иначе опрос и таймер
    /// отправят одну пачку дважды (сервер просуммирует повторно).
    /// </summary>
    public async Task DrainNetStatsAsync(HttpClient http, CancellationToken ct, int maxBatches = 100)
    {
        await _drainGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            for (var i = 0; i < maxBatches; i++)
            {
                if (!_netStatsWanted || _buffer is null)
                {
                    return;
                }

                var pending = _buffer.Peek();
                if (pending is null)
                {
                    return;
                }

                NetStatsUploadResult result;
                try
                {
                    result = await PostBatchAsync(http, pending, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Сбой отправки netstats (пачка сохранена)");
                    return;
                }

                if (result == NetStatsUploadResult.RetryLater)
                {
                    return;
                }

                _buffer.DequeueAck();
            }
        }
        finally
        {
            _drainGate.Release();
        }
    }

    /// <summary>Фабрика mTLS-клиента для выгрузки по таймеру пачки (задаёт Worker).</summary>
    public void SetUploader(Func<Func<HttpClient, Task>, Task> withClient) => _withClient = withClient;

    private readonly SemaphoreSlim _drainGate = new(1, 1);
    private Func<Func<HttpClient, Task>, Task>? _withClient;

    /// <summary>Снимок агрегатора → диск (таймер пачки). Не зависит от успеха опроса.</summary>
    public void SnapshotAggregatorToBuffer()
    {
        if (!_netStatsWanted || _buffer is null)
        {
            return;
        }

        var (items, dropped) = _agg.SnapshotAndClear(_maxPerBatch);
        if (items.Count == 0 && dropped == 0)
        {
            if (_collectorStatus is "working" or "unavailable")
            {
                _buffer.Enqueue([], 0, _collectorStatus, _collectorReason);
            }

            return;
        }

        _buffer.Enqueue(items, dropped, _collectorStatus, _collectorReason);
    }

    public void Dispose()
    {
        try { _loopsCts?.Cancel(); } catch { /* */ }
        SignalIntervalsChanged();
        try { _stateLoop?.Wait(TimeSpan.FromSeconds(2)); } catch { /* */ }
        try { _batchLoop?.Wait(TimeSpan.FromSeconds(2)); } catch { /* */ }
        _loopsCts?.Dispose();
        _loopsCts = null;
        lock (_wakeGate)
        {
            _stateWakeCts?.Dispose();
            _batchWakeCts?.Dispose();
            _stateWakeCts = null;
            _batchWakeCts = null;
        }

        StopCollectorAndClear();
    }

    private void EnsureLoops()
    {
        if (_loopsCts is not null)
        {
            return;
        }

        _loopsCts = new CancellationTokenSource();
        var ct = _loopsCts.Token;
        _stateLoop = Task.Run(() => StateLoopAsync(ct), ct);
        _batchLoop = Task.Run(() => BatchLoopAsync(ct), ct);
    }

    private async Task StateLoopAsync(CancellationToken ct)
    {
        // сразу один сбор, дальше — не чаще интервала опроса (с пробуждением при смене)
        while (!ct.IsCancellationRequested)
        {
            CollectStateNow();
            try
            {
                await DelayUntilIntervalAsync(
                    () => TimeSpan.FromSeconds(Math.Max(30, _pollIntervalSeconds)),
                    wake => _stateWakeCts = wake,
                    ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private async Task BatchLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await DelayUntilIntervalAsync(
                    () => TimeSpan.FromMinutes(Math.Max(1, _batchIntervalMinutes)),
                    wake => _batchWakeCts = wake,
                    ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }

            try
            {
                SnapshotAggregatorToBuffer();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Сбой снимка агрегатора в буфер");
            }

            // сразу выгрузить (сервер недоступен — пачки остаются на диске до следующей попытки)
            var withClient = _withClient;
            if (withClient is not null)
            {
                try
                {
                    await withClient(http => DrainNetStatsAsync(http, ct)).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Сбой выгрузки netstats по таймеру");
                }
            }
        }
    }

    /// <summary>
    /// Ждёт интервал; при смене интервала (SignalIntervalsChanged) перезапускает ожидание с новым значением,
    /// не дожидаясь старой паузы.
    /// </summary>
    private async Task DelayUntilIntervalAsync(
        Func<TimeSpan> getDelay,
        Action<CancellationTokenSource> assignWake,
        CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var delay = getDelay();
            var wake = CancellationTokenSource.CreateLinkedTokenSource(ct);
            lock (_wakeGate)
            {
                assignWake(wake);
            }

            try
            {
                await Task.Delay(delay, wake.Token).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // интервал сменился — ждать заново с актуальным значением
                continue;
            }
            finally
            {
                wake.Dispose();
            }
        }
    }

    private void SignalIntervalsChanged()
    {
        lock (_wakeGate)
        {
            try { _stateWakeCts?.Cancel(); } catch { /* */ }
            try { _batchWakeCts?.Cancel(); } catch { /* */ }
        }
    }

    private async Task<NetStatsUploadResult> PostBatchAsync(HttpClient http, NetStatsBatchRequest batch, CancellationToken ct)
    {
        if (_uploadOverride is not null)
        {
            return await _uploadOverride(http, batch, ct).ConfigureAwait(false);
        }

        using var response = await http.PostAsJsonAsync("api/agent/netstats", batch, JsonOptions, ct)
            .ConfigureAwait(false);
        var code = (int)response.StatusCode;
        if (response.IsSuccessStatusCode)
        {
            return NetStatsUploadResult.Success;
        }

        var err = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (code is 408 or 429 || code >= 500)
        {
            _logger.LogWarning("netstats HTTP {Code} — повтор позже: {Body}", code, Truncate(err));
            return NetStatsUploadResult.RetryLater;
        }

        if (code is >= 400 and < 500)
        {
            _logger.LogError("netstats HTTP {Code} — пачка отброшена: {Body}", code, Truncate(err));
            return NetStatsUploadResult.Discard;
        }

        _logger.LogWarning("netstats HTTP {Code}: {Body}", code, Truncate(err));
        return NetStatsUploadResult.RetryLater;
    }

    private void ConfigureServer(string serverUrl)
    {
        try
        {
            var uri = new Uri(serverUrl);
            _agg.ConfigureServerEndpoint(uri.Host, uri.Port > 0 ? uri.Port : 8444);
        }
        catch
        {
            // ignore
        }
    }

    private void EnsureLocalAddresses()
    {
        if (_localAddressesConfigured)
        {
            return;
        }

        try
        {
            var addrs = NetworkInterface.GetAllNetworkInterfaces()
                .SelectMany(ni => ni.GetIPProperties().UnicastAddresses)
                .Select(u => u.Address)
                .ToList();
            _agg.ConfigureLocalAddresses(addrs);
            _agg.ConfigureContainerBridgeCidrs(Apply.HostInterfacesCollector.CollectContainerBridgeCidrs());
            _localAddressesConfigured = true;
        }
        catch
        {
            // best-effort
        }
    }

    private static IReadOnlyList<ContainerPortMapDto> CollectContainerPorts()
    {
        if (!OperatingSystem.IsLinux())
        {
            return [];
        }

        try
        {
            return new Apply.ProcessNftCmd().ListContainerPorts(TimeSpan.FromSeconds(15))
                .Select(m => new ContainerPortMapDto
                {
                    Protocol = m.Protocol,
                    HostPort = m.HostPort,
                    ContainerAddress = m.ContainerAddress,
                    ContainerPort = m.ContainerPort,
                })
                .ToList();
        }
        catch
        {
            return [];
        }
    }

    /// <summary>Метка MK FW — по комментарию nft / Source / наследие rich в store.</summary>
    private static FirewallPayload WithMkFwTags(FirewallPayload firewall, string? dataDir)
    {
        if (firewall.Rules is null || firewall.Rules.Count == 0)
        {
            return firewall;
        }

        IReadOnlySet<string> ownRich = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(dataDir))
        {
            ownRich = new Apply.AppliedRulesStore(dataDir).OwnRichRuleTexts();
        }

        var tagged = new List<FirewallRuleDto>(firewall.Rules.Count);
        foreach (var r in firewall.Rules)
        {
            var already = string.Equals(r.Source, "MkFw", StringComparison.OrdinalIgnoreCase);
            var byComment = MkFw.Contracts.Apply.NftRulesetBuilder.IsMkFwComment(r.Extra)
                            || string.Equals(r.ProfileOrZone, "mkfw", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(r.Group, "MKFW", StringComparison.Ordinal);
            var byLegacy = !string.IsNullOrWhiteSpace(r.Extra) && ownRich.Contains(r.Extra);
            if (already || byComment || byLegacy)
            {
                tagged.Add(new FirewallRuleDto
                {
                    Name = r.Name,
                    Group = r.Group,
                    Direction = r.Direction,
                    Action = r.Action,
                    Enabled = r.Enabled,
                    Protocol = r.Protocol,
                    LocalPorts = r.LocalPorts,
                    RemotePorts = r.RemotePorts,
                    LocalAddresses = r.LocalAddresses,
                    RemoteAddresses = r.RemoteAddresses,
                    Application = r.Application,
                    Service = r.Service,
                    Package = r.Package,
                    ProfileOrZone = r.ProfileOrZone,
                    Source = "MkFw",
                    Extra = r.Extra,
                });
            }
            else
            {
                tagged.Add(r);
            }
        }

        return new FirewallPayload
        {
            Rules = tagged,
            RawText = firewall.RawText,
            DetailJson = firewall.DetailJson,
        };
    }

    private void StartCollectorIfNeeded()
    {
        _netStatsWanted = true;
        if (_collectorRunning)
        {
            return;
        }

        try
        {
            if (OperatingSystem.IsWindows())
            {
                var etw = new WindowsEtwCollector(_agg, _logger);
                etw.UpdateListeningPorts(_listeningPorts);
                if (etw.TryStart())
                {
                    _etw = etw;
                    _collector = etw;
                    _collectorRunning = true;
                    _collectorStatus = "working";
                    _collectorReason = null;
                    return;
                }

                _collectorStatus = "unavailable";
                _collectorReason = etw.UnavailableReason;
                etw.Dispose();
            }
            else if (OperatingSystem.IsLinux())
            {
                var ct = new LinuxConntrackCollector(
                    _agg,
                    _logger,
                    (proto, port) => _listenerProcesses.TryGetValue((proto.ToUpperInvariant(), port), out var name) ? name : null);
                if (ct.TryStart())
                {
                    _collector = ct;
                    _collectorRunning = true;
                    _collectorStatus = "working";
                    _collectorReason = null;
                    return;
                }

                _collectorStatus = "unavailable";
                _collectorReason = ct.UnavailableReason;
                ct.Dispose();
            }
            else
            {
                _collectorStatus = "unavailable";
                _collectorReason = "ОС не поддерживается";
            }
        }
        catch (Exception ex)
        {
            _collectorStatus = "unavailable";
            _collectorReason = ex.Message;
            _logger.LogWarning(ex, "Не удалось запустить сборщик статистики");
        }
    }

    private void StopCollectorAndClear()
    {
        _netStatsWanted = false;
        try { _collector?.Dispose(); } catch { /* */ }
        _collector = null;
        _etw = null;
        _collectorRunning = false;
        _agg.Clear();
        _buffer?.Clear();
        _collectorStatus = "unknown";
        _collectorReason = null;
    }

    private static string Fingerprint(string rules, string ports) => rules + "|" + ports;

    private static string Truncate(string value) =>
        value.Length <= 200 ? value : value[..200] + "…";
}
