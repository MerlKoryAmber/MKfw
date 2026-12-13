namespace MkFw.Server.Hosting;

/// <summary>Каталог dp-keys: 700, файлы ключей: 600 (владелец сервиса). На Windows — no-op.</summary>
public static class DataProtectionKeyPermissions
{
    public static void Ensure(string keysDirectory, ILogger? logger = null)
    {
        Directory.CreateDirectory(keysDirectory);

        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsFreeBSD())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(
                keysDirectory,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            foreach (var file in Directory.EnumerateFiles(keysDirectory))
            {
                File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Не удалось выставить права на {KeysDir} (ожидаются 700/600)", keysDirectory);
        }
    }
}
