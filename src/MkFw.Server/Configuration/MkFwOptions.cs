namespace MkFw.Server.Configuration;

public sealed class MkFwOptions
{
    public const string SectionName = "MkFw";

    public int PanelPort { get; set; } = 8443;

    public int AgentPort { get; set; } = 8444;

    /// <summary>
    /// Каталог данных (БД, PKI). Linux по умолчанию — /var/lib/mkfw; Windows-разработка — ./data.
    /// </summary>
    public string DataDir { get; set; } =
        OperatingSystem.IsWindows() ? "./data" : "/var/lib/mkfw";

    /// <summary>
    /// Необязательно: свой сертификат панели (PEM, лист + цепочка), например от корпоративного CA.
    /// Пусто — панель на сертификате внутреннего CA. Канал агентов — всегда внутренний CA.
    /// </summary>
    public string? PanelCertificatePath { get; set; }

    /// <summary>PEM-ключ для <see cref="PanelCertificatePath"/>.</summary>
    public string? PanelCertificateKeyPath { get; set; }

    /// <summary>
    /// ТОЛЬКО ДЛЯ РАЗРАБОТКИ: вход без пароля (кнопки «Войти как …» на странице входа, красная плашка на всех страницах).
    /// Включается только на сервере (install.sh --dev-passwordless on), не из панели. По умолчанию выкл.
    /// </summary>
    public bool DevPasswordlessLogin { get; set; }
}
