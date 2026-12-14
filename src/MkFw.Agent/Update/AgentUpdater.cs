using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using MkFw.Agent.Configuration;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Update;

/// <summary>Итог предварительной проверки поручения сервера (до скачивания).</summary>
public sealed record UpdatePrecheck(
    string? RejectReason,
    string? Detail,
    bool AlreadyCurrent,
    Uri? NewUri,
    Uri? RollbackUri,
    string? RollbackVersion)
{
    public bool HasRollback => RollbackUri is not null;
}

/// <summary>
/// Самообновление агента (оркестратор). <see cref="ReconcileAsync"/> — сверка update-state.json с текущей версией
/// после каждого успешного опроса; <see cref="HandleAsync"/> — поручение сервера (<c>PollResponse.AgentUpdate</c>).
/// Путь обновления правил файрвола не трогает: только скачать, проверить, поставить пакет, при сбое — откат сторожем.
/// </summary>
public sealed partial class AgentUpdater
{
    /// <summary>Максимальный размер одного пакета (новый или откатный).</summary>
    public const long MaxPackageBytes = 500L * 1024 * 1024;

    /// <summary>Сколько ждать скачивания одного пакета целиком.</summary>
    public static readonly TimeSpan PackageDownloadTimeout = TimeSpan.FromMinutes(15);

    /// <summary>Свободного места — во столько раз больше суммы размеров пакетов.</summary>
    public const int DiskSpaceFactor = 3;

    /// <summary>Значение по умолчанию = дефолт настройки сервера agent.update_guard_minutes.</summary>
    public const int DefaultGuardMinutes = 10;

    public const int MinGuardMinutes = 3;
    public const int MaxGuardMinutes = 120;

    /// <summary>Запас сверх срока сторожа, прежде чем считать установку несостоявшейся.</summary>
    public static readonly TimeSpan InstallResultGrace = TimeSpan.FromMinutes(5);

    /// <summary>Согласовано со сторожем: окно после StartWhenAvailable / перезагрузки.</summary>
    public const int DefaultBootGraceMinutes = UpdateGuardScripts.DefaultBootGraceMinutes;

    /// <summary>Запас на шаги отката (msiexec/rpm) сверх дедлайна сторожа и boot-grace.</summary>
    public static readonly TimeSpan GuardOutcomeAllowance = TimeSpan.FromMinutes(30);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private static readonly Regex Sha256Regex = new("^[0-9a-fA-F]{64}$", RegexOptions.CultureInvariant);

    private readonly AgentOptions _opts;
    private readonly string _dataDir;
    private readonly ILogger _logger;
    private readonly IUpdateInstaller _installer;
    private readonly Func<HttpClient> _downloadClientFactory;
    private readonly Func<DateTimeOffset> _now;
    private readonly Func<string, long> _freeSpace;
    private readonly string? _ownFormat;
    private readonly string _statePath;
    private readonly string _updatesDir;
    private readonly string _okPath;
    private readonly object _stateLock = new();
    /// <summary>Один цикл Handle/Reconcile: read-modify-write state без гонки со скачиванием.</summary>
    private readonly SemaphoreSlim _opLock = new(1, 1);

    public AgentUpdater(
        AgentOptions opts,
        string dataDir,
        ILogger logger,
        string? packageFormat,
        IUpdateInstaller? installer = null,
        Func<HttpClient>? downloadClientFactory = null,
        Func<DateTimeOffset>? now = null,
        Func<string, long>? freeSpace = null)
    {
        _opts = opts;
        _dataDir = dataDir;
        _logger = logger;
        _ownFormat = packageFormat;
        _installer = installer ?? (OperatingSystem.IsWindows()
            ? (IUpdateInstaller)new WindowsUpdateInstaller()
            : new LinuxUpdateInstaller());
        _downloadClientFactory = downloadClientFactory ?? (() => CreateDefaultDownloadClient());
        _now = now ?? (() => DateTimeOffset.UtcNow);
        _freeSpace = freeSpace ?? (path => DefaultFreeSpace(path));
        _statePath = AgentPaths.UpdateStatePath(dataDir);
        _updatesDir = AgentPaths.UpdatesDir(dataDir);
        _okPath = AgentPaths.UpdateOkPath(dataDir);
    }

    /// <summary>Предварительная проверка без сети и диска: строгие версия/формат/хэш/размер/URL, формат установки, не понижение.</summary>
    public static UpdatePrecheck Precheck(AgentUpdateDto dto, string currentVersion, string? ownFormat, string serverUrl)
    {
        static UpdatePrecheck Reject(string reason, string detail) => new(reason, detail, false, null, null, null);

        if (!AgentVersion.IsValid(dto.Version))
        {
            return Reject(UpdateReason.InvalidRequest, "Некорректная версия в поручении.");
        }

        var version = dto.Version.Trim();
        if (!AgentVersion.IsPackageFormat(dto.Format))
        {
            return Reject(UpdateReason.InvalidRequest, "Неизвестный формат пакета в поручении.");
        }

        if (!Sha256Regex.IsMatch(dto.Sha256 ?? "") || dto.Size is <= 0 or > MaxPackageBytes)
        {
            return Reject(UpdateReason.InvalidRequest, "Некорректные SHA-256 или размер пакета (лимит 500 МБ).");
        }

        if (!TryResolveDownloadUri(serverUrl, dto.Url, version, dto.Format, out var newUri))
        {
            return Reject(UpdateReason.InvalidRequest, "Некорректный адрес пакета в поручении.");
        }

        if (!string.Equals(dto.Format, ownFormat, StringComparison.Ordinal))
        {
            return Reject(
                UpdateReason.FormatMismatch,
                $"Агент установлен как «{ownFormat ?? "не определено"}», поручение — «{dto.Format}».");
        }

        var cmp = AgentVersion.Compare(version, currentVersion);
        if (cmp == 0)
        {
            return new UpdatePrecheck(null, "Агент уже на целевой версии.", true, newUri, null, null);
        }

        if (cmp < 0)
        {
            return Reject(UpdateReason.InvalidRequest, "Понижение версии не выполняется.");
        }

        // откатный пакет: только целиком, валидный и = текущей версии агента; иначе отката нет
        Uri? rbUri = null;
        string? rbVersion = null;
        if (AgentVersion.IsValid(dto.RollbackVersion)
            && AgentVersion.Compare(dto.RollbackVersion!.Trim(), currentVersion) == 0
            && Sha256Regex.IsMatch(dto.RollbackSha256 ?? "")
            && dto.RollbackSize is > 0 and <= MaxPackageBytes
            && TryResolveDownloadUri(serverUrl, dto.RollbackUrl, dto.RollbackVersion!.Trim(), dto.Format, out var u))
        {
            rbUri = u;
            rbVersion = dto.RollbackVersion!.Trim();
        }

        return new UpdatePrecheck(null, null, false, newUri, rbUri, rbVersion);
    }

    /// <summary>
    /// Адрес пакета: только <c>/api/agent/update/{версия}/{формат}</c> на сервере агента (относительный или того же узла).
    /// Сначала относительная форма (<c>/…</c>) — на Unix <c>Uri.TryCreate("/api/…", Absolute)</c> даёт <c>file:///…</c>.
    /// Абсолютный — только http/https той же схемы и узла.
    /// </summary>
    public static bool TryResolveDownloadUri(string serverUrl, string? url, string version, string format, out Uri uri)
    {
        uri = null!;
        if (string.IsNullOrWhiteSpace(url)
            || !AgentVersion.IsValid(version)
            || !AgentVersion.IsPackageFormat(format)
            || !Uri.TryCreate(serverUrl.TrimEnd('/') + "/", UriKind.Absolute, out var baseUri))
        {
            return false;
        }

        var expected = $"/api/agent/update/{version}/{format}";
        url = url.Trim();

        // относительный путь с ведущим «/» — до Uri.TryCreate Absolute (иначе file:// на Unix)
        if (url.StartsWith('/'))
        {
            if (!string.Equals(url, expected, StringComparison.Ordinal))
            {
                return false;
            }

            uri = new Uri(baseUri, expected.TrimStart('/'));
            return true;
        }

        if (Uri.TryCreate(url, UriKind.Absolute, out var abs))
        {
            if (abs.Scheme is not ("https" or "http")
                || !string.Equals(abs.Scheme, baseUri.Scheme, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(abs.Host, baseUri.Host, StringComparison.OrdinalIgnoreCase)
                || abs.Port != baseUri.Port
                || !string.IsNullOrEmpty(abs.UserInfo)
                || !string.IsNullOrEmpty(abs.Query)
                || !string.IsNullOrEmpty(abs.Fragment)
                || !string.Equals(abs.AbsolutePath, expected, StringComparison.Ordinal))
            {
                return false;
            }

            uri = abs;
            return true;
        }

        if (!string.Equals(url, expected.TrimStart('/'), StringComparison.Ordinal))
        {
            return false;
        }

        uri = new Uri(baseUri, expected.TrimStart('/'));
        return true;
    }

    public static int ClampGuardMinutes(int? minutes) =>
        Math.Clamp(minutes ?? DefaultGuardMinutes, MinGuardMinutes, MaxGuardMinutes);

    /// <summary>Поручение сервера. Повтор того же RequestId и параллельное обновление — игнорируются.</summary>
    public async Task HandleAsync(
        HttpClient http,
        AgentUpdateDto? update,
        string currentVersion,
        CancellationToken ct)
    {
        if (update is null)
        {
            return;
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await HandleCoreAsync(http, update, currentVersion, ct).ConfigureAwait(false);
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task HandleCoreAsync(
        HttpClient http,
        AgentUpdateDto update,
        string currentVersion,
        CancellationToken ct)
    {
        var existing = LoadState();
        if (existing is not null && existing.RequestId == update.RequestId)
        {
            _logger.LogDebug("Обновление {RequestId} уже обработано ({Status}) — повтор игнорируется", update.RequestId, existing.Status);
            return;
        }

        if ((existing is not null && !UpdateStatus.IsTerminal(existing.Status)) || GuardMayBeRunning())
        {
            // GuardMayBeRunning: прежний сторож ещё работает — новое поручение стёрло бы его файлы (ResetUpdatesDir)
            _logger.LogInformation("Обновление {Id} в процессе — новое поручение {New} отложено", existing?.RequestId, update.RequestId);
            return;
        }

        var check = Precheck(update, currentVersion, _ownFormat, _opts.ServerUrl);
        var state = new UpdateState
        {
            RequestId = update.RequestId,
            FromVersion = currentVersion,
            ToVersion = AgentVersion.IsValid(update.Version) ? update.Version.Trim() : "0.0.0",
            Format = AgentVersion.IsPackageFormat(update.Format) ? update.Format : "",
            Status = UpdateStatus.Preparing,
            AllowNoRollback = update.AllowNoRollback,
            StartedAtUtc = _now(),
            GuardMinutes = ClampGuardMinutes(update.GuardMinutes),
            RollbackVersion = check.RollbackVersion,
        };
        Save(state);

        if (check.RejectReason is not null)
        {
            await FinishAsync(http, state, UpdateStatus.Failed, check.RejectReason, check.Detail, ct).ConfigureAwait(false);
            return;
        }

        if (check.AlreadyCurrent)
        {
            await FinishAsync(http, state, UpdateStatus.Succeeded, null, check.Detail, ct).ConfigureAwait(false);
            return;
        }

        if (!check.HasRollback && !update.AllowNoRollback)
        {
            await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.NoRollbackPackage,
                "Нет пакета для отката — обновление не выполняется.", ct).ConfigureAwait(false);
            return;
        }

        if (!UpdateGuardScripts.IsSafePath(_updatesDir) || !UpdateGuardScripts.IsSafePath(_okPath))
        {
            await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.UnsafePath,
                "Путь каталога данных содержит недопустимые символы.", ct).ConfigureAwait(false);
            return;
        }

        var totalBytes = update.Size + (check.HasRollback ? update.RollbackSize ?? 0 : 0);
        var need = totalBytes * DiskSpaceFactor;
        var free = _freeSpace(_dataDir);
        if (free < need)
        {
            await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.DiskSpace,
                $"Нужно {need / (1024 * 1024)} МБ свободно, есть {free / (1024 * 1024)} МБ.", ct).ConfigureAwait(false);
            return;
        }

        try
        {
            await PrepareAndInstallAsync(http, update, check, state, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Сбой подготовки обновления {RequestId}", state.RequestId);
            await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.InstallFailed,
                Trunc(ex.Message, 500), ct).ConfigureAwait(false);
        }
    }

    private async Task PrepareAndInstallAsync(
        HttpClient http,
        AgentUpdateDto update,
        UpdatePrecheck check,
        UpdateState state,
        CancellationToken ct)
    {
        ResetUpdatesDir();
        var newPath = Path.Combine(_updatesDir, $"mkfw-agent-{state.ToVersion}.{state.Format}");
        string? rbPath = check.HasRollback
            ? Path.Combine(_updatesDir, $"mkfw-agent-rollback-{check.RollbackVersion}.{state.Format}")
            : null;

        var dl = await DownloadVerifiedAsync(check.NewUri!, newPath, update.Size, update.Sha256, ct).ConfigureAwait(false);
        if (dl.Reason is not null)
        {
            await FinishAsync(http, state, UpdateStatus.Failed, dl.Reason, dl.Detail, ct).ConfigureAwait(false);
            return;
        }

        if (rbPath is not null)
        {
            dl = await DownloadVerifiedAsync(check.RollbackUri!, rbPath, update.RollbackSize!.Value, update.RollbackSha256!, ct)
                .ConfigureAwait(false);
            if (dl.Reason is not null)
            {
                await FinishAsync(http, state, UpdateStatus.Failed, dl.Reason, "Откатный пакет: " + dl.Detail, ct).ConfigureAwait(false);
                return;
            }
        }

        var started = _now();
        state.NewPackagePath = newPath;
        state.NewPackageSha256 = update.Sha256.ToLowerInvariant();
        state.RollbackPackagePath = rbPath;
        state.RollbackPackageSha256 = rbPath is null ? null : update.RollbackSha256!.ToLowerInvariant();
        state.Status = UpdateStatus.Installing;
        state.GuardDeadlineUtc = started.AddMinutes(state.GuardMinutes);
        Save(state);

        await TryReportAsync(http, state, "Started", null, null, ct).ConfigureAwait(false);

        var plan = new UpdateInstallPlan(
            state.Format, _dataDir, _updatesDir, _okPath, newPath, rbPath, state.GuardMinutes,
            state.RollbackPackageSha256, DefaultBootGraceMinutes, state.ToVersion);

        if (rbPath is not null)
        {
            var arm = await _installer.ArmGuardAsync(plan, ct).ConfigureAwait(false);
            state.GuardArmed = arm.Ok;
            Save(state);
            if (!arm.Ok)
            {
                await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.InstallFailed,
                    "Не удалось завести сторожа: " + arm.Error, ct).ConfigureAwait(false);
                return;
            }
        }

        var start = await _installer.StartInstallAsync(plan, ct).ConfigureAwait(false);
        if (!start.Ok)
        {
            await FinishAsync(http, state, UpdateStatus.Failed, UpdateReason.InstallFailed,
                "Не удалось запустить установку: " + start.Error, ct).ConfigureAwait(false);
            return;
        }

        _logger.LogInformation(
            "Обновление агента {From} → {To} запущено вне службы (сторож: {Guard}, {Min} мин)",
            state.FromVersion, state.ToVersion, state.GuardArmed ? "да" : "нет", state.GuardMinutes);
    }

    private void ResetUpdatesDir()
    {
        try
        {
            // update-ok удалять первой и отдельно — до чистки каталога
            try
            {
                File.Delete(_okPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Удаление update-ok перед новой попыткой");
            }

            if (Directory.Exists(_updatesDir))
            {
                Directory.Delete(_updatesDir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Очистка каталога обновлений");
        }

        Directory.CreateDirectory(_updatesDir);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(_updatesDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private async Task<(string? Reason, string? Detail)> DownloadVerifiedAsync(
        Uri uri,
        string destPath,
        long expectedSize,
        string expectedSha256,
        CancellationToken ct)
    {
        var part = destPath + ".part";
        try
        {
            using var client = _downloadClientFactory();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(PackageDownloadTimeout);

            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cts.Token)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return (UpdateReason.DownloadFailed, $"HTTP {(int)response.StatusCode}.");
            }

            var declared = response.Content.Headers.ContentLength;
            if (declared is not null && declared != expectedSize)
            {
                return (UpdateReason.HashMismatch, $"Размер по Content-Length {declared} ≠ ожидаемого {expectedSize}.");
            }

            var options = new FileStreamOptions
            {
                Mode = FileMode.Create,
                Access = FileAccess.Write,
                Share = FileShare.None,
            };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            long total = 0;
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            await using (var src = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false))
            await using (var dst = new FileStream(part, options))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = await src.ReadAsync(buffer, cts.Token).ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > expectedSize || total > MaxPackageBytes)
                    {
                        return (UpdateReason.HashMismatch, "Получено больше ожидаемого размера.");
                    }

                    sha.AppendData(buffer, 0, read);
                    await dst.WriteAsync(buffer.AsMemory(0, read), cts.Token).ConfigureAwait(false);
                }

                await dst.FlushAsync(cts.Token).ConfigureAwait(false);
            }

            if (total != expectedSize)
            {
                return (UpdateReason.HashMismatch, $"Размер {total} ≠ ожидаемого {expectedSize}.");
            }

            var actual = Convert.ToHexString(sha.GetHashAndReset());
            if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return (UpdateReason.HashMismatch, "SHA-256 не совпал.");
            }

            File.Move(part, destPath, overwrite: true);
            return (null, null);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested
                                   && ex is HttpRequestException or IOException or UnauthorizedAccessException
                                       or OperationCanceledException)
        {
            return (UpdateReason.DownloadFailed, Trunc(ex.Message, 300));
        }
        finally
        {
            try { File.Delete(part); } catch { /* best-effort */ }
        }
    }

    private HttpClient CreateDefaultDownloadClient()
    {
        var cert = AgentIdentity.LoadClientCert(_dataDir);
        var handler = AgentHttp.CreateHandler(_opts, cert);
        return new DownloadHttpClient(handler, cert, _opts.ServerUrl);
    }

    private static long DefaultFreeSpace(string path)
    {
        try
        {
            var full = Path.GetFullPath(path);
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var drive = DriveInfo.GetDrives()
                .Where(d => d.IsReady && full.StartsWith(d.RootDirectory.FullName, comparison))
                .OrderByDescending(d => d.RootDirectory.FullName.Length)
                .FirstOrDefault();
            return drive?.AvailableFreeSpace ?? long.MaxValue;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return long.MaxValue; // не удалось узнать — не блокируем
        }
    }

    /// <summary>Запись state под замком (вместе с <see cref="LoadState"/> — RMW без гонки потоков).</summary>
    private void Save(UpdateState state)
    {
        lock (_stateLock)
        {
            UpdateStateStore.Write(_statePath, state);
        }
    }

    private UpdateState? LoadState()
    {
        lock (_stateLock)
        {
            return UpdateStateStore.Read(_statePath);
        }
    }

    private static string Trunc(string? value, int max) =>
        string.IsNullOrEmpty(value) ? "" : value.Length <= max ? value : value[..max];

    /// <summary>Клиент загрузки: mTLS, длинный таймаут; сертификат освобождается вместе с клиентом.</summary>
    private sealed class DownloadHttpClient : HttpClient
    {
        private readonly X509Certificate2 _cert;

        public DownloadHttpClient(HttpMessageHandler handler, X509Certificate2 cert, string serverUrl)
            : base(handler, disposeHandler: true)
        {
            _cert = cert;
            BaseAddress = new Uri(serverUrl.TrimEnd('/') + "/");
            Timeout = PackageDownloadTimeout;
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
}
