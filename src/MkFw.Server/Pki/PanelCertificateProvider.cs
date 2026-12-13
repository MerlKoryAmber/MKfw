using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace MkFw.Server.Pki;

/// <summary>
/// Текущий сертификат панели (порт 8443). Kestrel читает через селектор — подмена без перезапуска.
/// Канал агентов (8444) этим провайдером не пользуется.
/// Singleton: причина «загруженный не применён», общая блокировка apply/revert, очередь Dispose.
/// </summary>
public sealed class PanelCertificateProvider
{
    private PanelCertificateInfo _current;
    private readonly object _gate = new();
    private string? _uploadNotAppliedReasonRu;
    private DateTimeOffset? _uploadNotAppliedAt;
    private string? _installNotLoadedReasonRu;
    private string? _lastSystemRejectReasonRu;
    private readonly List<PanelCertificateInfo> _pendingRetire = new();

    /// <summary>Общий gate для Apply/Revert — один на процесс, не на scoped-сервис.</summary>
    public SemaphoreSlim MutateGate { get; } = new(1, 1);

    /// <summary>Задержка Dispose прежнего uploaded-сертификата (тесты могут укоротить).</summary>
    public TimeSpan RetireDelay { get; set; } = TimeSpan.FromSeconds(30);

    public PanelCertificateProvider(X509Certificate2 builtinCertificate)
    {
        _current = BuildInfo(
            new PanelCertificateInfo
            {
                Certificate = builtinCertificate,
                Chain = null,
                Source = PanelCertSource.Builtin,
            });
    }

    public PanelCertificateInfo Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    /// <summary>Почему загруженный не действует (старт / повреждение) — видно из любого scope.</summary>
    public string? UploadNotAppliedReasonRu
    {
        get
        {
            lock (_gate)
            {
                return _uploadNotAppliedReasonRu;
            }
        }
    }

    public DateTimeOffset? UploadNotAppliedAt
    {
        get
        {
            lock (_gate)
            {
                return _uploadNotAppliedAt;
            }
        }
    }

    /// <summary>Число отложенных Dispose (для тестов двойной подмены).</summary>
    public int PendingRetireCount
    {
        get
        {
            lock (_gate)
            {
                return _pendingRetire.Count;
            }
        }
    }

    public void SetUploadNotApplied(string reasonRu)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reasonRu);
        lock (_gate)
        {
            _uploadNotAppliedReasonRu = reasonRu;
            _uploadNotAppliedAt = DateTimeOffset.UtcNow;
        }
    }

    public void ClearUploadNotApplied()
    {
        lock (_gate)
        {
            _uploadNotAppliedReasonRu = null;
            _uploadNotAppliedAt = null;
        }
    }

    /// <summary>Почему сертификат установки не действует (битый PEM/ключ) — видно из любого scope.</summary>
    public string? InstallNotLoadedReasonRu
    {
        get
        {
            lock (_gate)
            {
                return _installNotLoadedReasonRu;
            }
        }
    }

    public void SetInstallNotLoaded(string reasonRu)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reasonRu);
        lock (_gate)
        {
            _installNotLoadedReasonRu = reasonRu;
        }
    }

    public void ClearInstallNotLoaded()
    {
        lock (_gate)
        {
            _installNotLoadedReasonRu = null;
        }
    }

    /// <summary>Последняя причина system reject (дедуп в процессе + сверка с журналом).</summary>
    public string? LastSystemRejectReasonRu
    {
        get
        {
            lock (_gate)
            {
                return _lastSystemRejectReasonRu;
            }
        }
    }

    public void RememberSystemReject(string reasonRu)
    {
        lock (_gate)
        {
            _lastSystemRejectReasonRu = reasonRu;
        }
    }

    public X509Certificate2 GetServerCertificate() => Current.Certificate;

    public SslStreamCertificateContext GetSslContext()
    {
        lock (_gate)
        {
            return _current.ServerCertificateContext
                   ?? SslStreamCertificateContext.Create(_current.Certificate, _current.Chain, offline: true);
        }
    }

    public void Replace(PanelCertificateInfo next)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(next.Certificate);

        PanelCertificateInfo previous;
        lock (_gate)
        {
            previous = _current;
            _current = BuildInfo(next);
        }

        // Прежний сертификат не Dispose сразу — текущие рукопожатия могут ещё держать контекст.
        // Двойная подмена за RetireDelay: каждая версия уходит в очередь сама, без Cancel прошлой.
        ScheduleRetire(previous);
    }

    private static PanelCertificateInfo BuildInfo(PanelCertificateInfo next)
    {
        if (next.ServerCertificateContext is not null)
        {
            return next;
        }

        var ctx = SslStreamCertificateContext.Create(next.Certificate, next.Chain, offline: true);
        return new PanelCertificateInfo
        {
            Certificate = next.Certificate,
            Chain = next.Chain,
            Source = next.Source,
            UploadedBy = next.UploadedBy,
            UploadedAt = next.UploadedAt,
            ServerCertificateContext = ctx,
        };
    }

    private void ScheduleRetire(PanelCertificateInfo previous)
    {
        // Встроенный и install живут весь процесс (Program / PkiBootstrap).
        if (previous.Source is PanelCertSource.Builtin or PanelCertSource.Install)
        {
            return;
        }

        lock (_gate)
        {
            _pendingRetire.Add(previous);
        }

        var delay = RetireDelay;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(delay).ConfigureAwait(false);
            }
            catch
            {
                // Delay не отменяется — сюда не попадаем; защита от неожиданного.
            }

            try
            {
                previous.Certificate.Dispose();
            }
            catch
            {
                // best-effort
            }
            finally
            {
                lock (_gate)
                {
                    _pendingRetire.Remove(previous);
                }
            }
        });
    }
}
