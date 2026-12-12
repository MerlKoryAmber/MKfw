namespace MkFw.Agent;

public static class MachineId
{
    public static string Read()
    {
        if (OperatingSystem.IsWindows())
        {
            return ReadWindowsMachineGuid();
        }

        const string path = "/etc/machine-id";
        if (!File.Exists(path))
        {
            throw new InvalidOperationException("Файл /etc/machine-id не найден.");
        }

        var id = File.ReadAllText(path).Trim();
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new InvalidOperationException("/etc/machine-id пуст.");
        }

        return id;
    }

    private static string ReadWindowsMachineGuid()
    {
#pragma warning disable CA1416
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        var guid = key?.GetValue("MachineGuid") as string;
#pragma warning restore CA1416
        if (!string.IsNullOrWhiteSpace(guid))
        {
            return guid.Trim();
        }

        throw new InvalidOperationException("Не удалось прочитать MachineGuid из реестра.");
    }
}
