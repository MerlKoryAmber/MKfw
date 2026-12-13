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

    public PanelCertificateProvider(X509Certificate2 builtinCertificate)
    {
        _current = new PanelCertificateInfo
        {
            Certificate = builtinCertificate,
            Chain = null,
            Source = PanelCertSource.Builtin,
        };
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

    public void Replace(PanelCertificateInfo next)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(next.Certificate);

        lock (_gate)
        {
            var previous = _current;
            _current = next;
            // Встроенный сертификат из PkiBootstrap живёт весь процесс — не Dispose.
            if (previous.Source != PanelCertSource.Builtin
                && !ReferenceEquals(previous.Certificate, next.Certificate)
                && previous.Source != PanelCertSource.Install)
            {
                try
                {
                    previous.Certificate.Dispose();
                }
                catch
                {
                    // best-effort
                }
            }
        }
    }
}
