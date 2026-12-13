using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace MkFw.Server.Pki;

/// <summary>
/// Текущий сертификат панели (порт 8443). Kestrel читает через селектор — подмена без перезапуска.
/// Канал агентов (8444) этим провайдером не пользуется.
/// </summary>
public sealed class PanelCertificateProvider
{
    private PanelCertificateInfo _current;
    private readonly object _gate = new();
    private CancellationTokenSource? _retireCts;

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
        CancellationTokenSource? oldCts;
        CancellationTokenSource retireCts;
        lock (_gate)
        {
            previous = _current;
            oldCts = _retireCts;
            retireCts = new CancellationTokenSource();
            _retireCts = retireCts;
            _current = BuildInfo(next);
        }

        // Прежний сертификат не Dispose сразу — текущие рукопожатия могут ещё держать контекст.
        oldCts?.Cancel();
        oldCts?.Dispose();
        ScheduleRetire(previous, retireCts.Token);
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

    private static void ScheduleRetire(PanelCertificateInfo previous, CancellationToken token)
    {
        // Встроенный и install живут весь процесс (Program / PkiBootstrap).
        if (previous.Source is PanelCertSource.Builtin or PanelCertSource.Install)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                previous.Certificate.Dispose();
            }
            catch
            {
                // best-effort
            }
        }, CancellationToken.None);
    }
}
