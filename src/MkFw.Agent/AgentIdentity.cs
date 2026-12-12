using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;

namespace MkFw.Agent;

internal static class AgentIdentity
{
    public static string GetAgentVersion() =>
        Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion
            ?.Split('+')[0]
        ?? "0.0.0";

    /// <summary>Человекочитаемое имя ОС: Linux — PRETTY_NAME из /etc/os-release, Windows — из реестра.</summary>
    public static string GetOsName()
    {
        try
        {
            if (OperatingSystem.IsLinux() && File.Exists("/etc/os-release"))
            {
                foreach (var line in File.ReadLines("/etc/os-release"))
                {
                    if (line.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))
                    {
                        var v = line["PRETTY_NAME=".Length..].Trim().Trim('"');
                        if (v.Length > 0)
                        {
                            return v;
                        }
                    }
                }
            }

            if (OperatingSystem.IsWindows())
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                var product = key?.GetValue("ProductName") as string;
                var display = key?.GetValue("DisplayVersion") as string;
                if (!string.IsNullOrWhiteSpace(product))
                {
                    // в реестре Windows 11 по-прежнему пишет «Windows 10» — различаем по номеру сборки
                    if (Environment.OSVersion.Version.Build >= 22000)
                    {
                        product = product.Replace("Windows 10", "Windows 11", StringComparison.Ordinal);
                    }

                    return string.IsNullOrWhiteSpace(display) ? product : $"{product} {display}";
                }
            }
        }
        catch
        {
            // ниже — запасной вариант
        }

        return OperatingSystem.IsWindows() ? "Windows" : "Linux";
    }

    /// <summary>Версия ядра / сборки: 6.12.0, 10.0.26100.</summary>
    public static string GetOsVersion() => Environment.OSVersion.Version.ToString();

    public static string[] GetLocalIps()
    {
        var list = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                foreach (var uni in ni.GetIPProperties().UnicastAddresses)
                {
                    // без адресов самого хоста (127.0.0.1, ::1) и link-local — в панели они бесполезны
                    if (uni.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6
                        && !System.Net.IPAddress.IsLoopback(uni.Address)
                        && !uni.Address.IsIPv6LinkLocal)
                    {
                        list.Add(uni.Address.ToString());
                    }
                }
            }
        }
        catch
        {
            // ignore
        }

        return list.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToArray();
    }

    public static X509Certificate2 LoadClientCert(string dataDir)
    {
        var certPem = File.ReadAllText(AgentPaths.CertPath(dataDir));
        var keyPem = File.ReadAllText(AgentPaths.KeyPath(dataDir));
        var cert = X509Certificate2.CreateFromPem(certPem, keyPem);
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx),
            password: null,
            OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet
                : X509KeyStorageFlags.EphemeralKeySet);
    }

    /// <summary>
    /// Секретный файл: на Linux сразу создаётся с правами 600 (без окна с umask, аудит 1b M3),
    /// на Windows — ACL каталога данных (только SYSTEM и Administrators).
    /// </summary>
    public static async Task WriteSecretAsync(string path, string content, CancellationToken ct)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
        };
        if (!OperatingSystem.IsWindows())
        {
            if (File.Exists(path))
            {
                File.Delete(path); // UnixCreateMode действует только при создании
            }

            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        await using var fs = new FileStream(path, options);
        await using var w = new StreamWriter(fs, new System.Text.UTF8Encoding(false));
        await w.WriteAsync(content.AsMemory(), ct).ConfigureAwait(false);
    }

    public static void RestrictDataDir(string dataDir)
    {
        if (OperatingSystem.IsWindows())
        {
            RestrictDataDirWindows(dataDir);
            return;
        }

        try
        {
            File.SetUnixFileMode(dataDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch
        {
            // best-effort
        }
    }

    /// <summary>
    /// Windows: защищённый DACL каталога данных — только SYSTEM и Administrators, без наследования
    /// от ProgramData (там у Users есть чтение → читался бы закрытый ключ). Файлы приводятся к наследованию
    /// от каталога. Выполняется при каждом старте — чинит и ранее поставленные копии.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void RestrictDataDirWindows(string dataDir)
    {
        try
        {
            var dir = new DirectoryInfo(dataDir);
            if (!dir.Exists)
            {
                return;
            }

            var sec = new System.Security.AccessControl.DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[]
                     {
                         System.Security.Principal.WellKnownSidType.LocalSystemSid,
                         System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid,
                     })
            {
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(sid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
            }

            dir.SetAccessControl(sec);

            foreach (var file in dir.EnumerateFiles())
            {
                var fs = new System.Security.AccessControl.FileSecurity();
                fs.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                file.SetAccessControl(fs); // только унаследованные от каталога права
            }
        }
        catch
        {
            // best-effort: службу не роняем; права ставит и MSI
        }
    }

    public static void RestrictFile(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch
        {
            // best-effort
        }
    }
}
