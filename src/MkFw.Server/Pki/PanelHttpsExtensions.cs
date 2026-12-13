using System.Net.Security;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace MkFw.Server.Pki;

/// <summary>
/// Общая настройка TLS панели (8443): селектор + кэш SslStreamCertificateContext.
/// Используется в Program.cs и в тестах Kestrel hot-swap.
/// </summary>
public static class PanelHttpsExtensions
{
    public static SslServerAuthenticationOptions CreatePanelServerOptions(PanelCertificateProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        return new SslServerAuthenticationOptions
        {
            ServerCertificateContext = provider.GetSslContext(),
        };
    }

    public static ListenOptions UsePanelCertificateHttps(this ListenOptions listen, PanelCertificateProvider provider)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(provider);

        listen.UseHttps(new TlsHandshakeCallbackOptions
        {
            OnConnection = _ =>
                new ValueTask<SslServerAuthenticationOptions>(CreatePanelServerOptions(provider)),
        });
        return listen;
    }
}
