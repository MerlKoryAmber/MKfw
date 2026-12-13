namespace MkFw.Server.Agents.Apply;

/// <summary>Синхроточки для детерминированных тестов выкатки (не прод-логика).</summary>
public static class RolloutTestHooks
{
    /// <summary>После успешной отправки одного хоста (захват + RequestApply + RequestedVersion).</summary>
    public static Action? AfterHostSent;

    /// <summary>Перед попыткой следующего хоста порции (до захвата семафора) — для вставки отмены/паузы.</summary>
    public static Action? BeforeNextHost;

    public static void Reset()
    {
        AfterHostSent = null;
        BeforeNextHost = null;
    }

    internal static void NotifyHostSent()
    {
        try
        {
            AfterHostSent?.Invoke();
        }
        catch
        {
            // Тестовый хук не должен ронять отправку.
        }
    }

    internal static void NotifyBeforeNextHost()
    {
        try
        {
            BeforeNextHost?.Invoke();
        }
        catch
        {
            // Тестовый хук не должен ронять тик.
        }
    }
}
