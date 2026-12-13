using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using MkFw.Contracts.Agent;
using MkFw.MsiPatch;

namespace MkFw.Tests;

public sealed class MsiPropertyPatcherTests
{
    [Fact]
    public void Encode_StringPool_как_таблица_Wine()
    {
        var enc = MsiStreamName.Encode("_StringPool", asTable: true);
        Assert.Equal(MsiStreamName.TablePrefix, enc[0]);
        Assert.Equal('\u3F3F', enc[1]);
        Assert.Equal("_StringPool", MsiStreamName.DecodeLogical(enc));
        Assert.Equal("_StringData", MsiStreamName.DecodeLogical(MsiStreamName.Encode("_StringData", asTable: true)));
    }

    [SkippableFact]
    public void Patch_WiX_фикстура_читает_обратно_прочие_потоки_не_тронуты()
    {
        var fixture = TryWixFixture(out var skip);
        Skip.If(fixture is null, skip ?? "WiX недоступен");
        using var input = File.OpenRead(fixture);
        var before = MsiPropertyPatcher.ReadAllStrings(input);
        input.Position = 0;
        var beforeStreams = MsiPropertyPatcher.ReadLogicalStreams(input);

        var props = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["SERVER"] = "mkfw.example.lan:8444",
            ["CA_FINGERPRINT"] = new string('a', 64),
            ["TOKEN"] = "enroll_raw_token_stage1c",
            ["VERSION"] = "0.12.4",
        };

        using var output = new MemoryStream();
        input.Position = 0;
        MsiPropertyPatcher.Patch(input, output, props);
        output.Position = 0;
        var after = MsiPropertyPatcher.ReadAllStrings(output);

        Assert.Contains(props["SERVER"], after);
        Assert.Contains(props["CA_FINGERPRINT"], after);
        Assert.Contains(props["TOKEN"], after);
        Assert.DoesNotContain(MsiEnrollPlaceholders.Server, after);
        Assert.DoesNotContain(MsiEnrollPlaceholders.Token, after);
        foreach (var s in before)
        {
            if (s is MsiEnrollPlaceholders.Server
                or MsiEnrollPlaceholders.CaFingerprint
                or MsiEnrollPlaceholders.Token
                or MsiInstallerCodes.ProductCodePlaceholder)
            {
                continue;
            }

            if (string.Equals(s.Trim('{', '}'), MsiInstallerCodes.ProductCodePlaceholder.Trim('{', '}'), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Assert.Contains(s, after);
        }

        output.Position = 0;
        var afterStreams = MsiPropertyPatcher.ReadLogicalStreams(output);
        Assert.NotEmpty(afterStreams);
        foreach (var (name, bytes) in beforeStreams)
        {
            if (MsiStreamName.IsStringPoolStream(name) || IsSummaryStream(name))
            {
                continue;
            }

            Assert.True(afterStreams.ContainsKey(name), "пропал поток " + name);
            Assert.Equal(bytes, afterStreams[name]);
        }

        var bytes1 = output.ToArray();
        var code1 = MsiSummaryInfo.TryReadPackageCode(CopyToTemp(output));
        using var output2 = new MemoryStream();
        input.Position = 0;
        MsiPropertyPatcher.Patch(input, output2, props);
        var bytes2 = output2.ToArray();
        var code2 = MsiSummaryInfo.TryReadPackageCode(CopyToTemp(output2));
        Assert.NotNull(code1);
        Assert.NotNull(code2);
        Assert.Equal(code1, code2);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes1)), Convert.ToHexString(SHA256.HashData(bytes2)));
        Assert.Equal(
            MsiInstallerCodes.PackageCode(props["TOKEN"], props["SERVER"], props["CA_FINGERPRINT"], props["VERSION"]),
            code1);
        Assert.Contains(MsiInstallerCodes.Format(
            MsiInstallerCodes.ProductCode(props["TOKEN"], props["SERVER"], props["CA_FINGERPRINT"], props["VERSION"])), after);
        Assert.Contains(after, s => s.Contains("D4E5F6A7", StringComparison.OrdinalIgnoreCase));

        var propsB = new Dictionary<string, string>(props, StringComparer.Ordinal) { ["TOKEN"] = "enroll_raw_token_other" };
        using var outputB = new MemoryStream();
        input.Position = 0;
        MsiPropertyPatcher.Patch(input, outputB, propsB);
        var codeB = MsiSummaryInfo.TryReadPackageCode(CopyToTemp(outputB));
        Assert.NotEqual(code1, codeB);
        outputB.Position = 0;
        var afterB = MsiPropertyPatcher.ReadAllStrings(outputB);
        var productA = MsiInstallerCodes.Format(
            MsiInstallerCodes.ProductCode(props["TOKEN"], props["SERVER"], props["CA_FINGERPRINT"], props["VERSION"]));
        var productB = MsiInstallerCodes.Format(
            MsiInstallerCodes.ProductCode(propsB["TOKEN"], propsB["SERVER"], propsB["CA_FINGERPRINT"], propsB["VERSION"]));
        Assert.NotEqual(productA, productB);
        Assert.Contains(productB, afterB);
        Assert.Contains(afterB, s => s.Contains("D4E5F6A7", StringComparison.OrdinalIgnoreCase));
    }

    [SkippableFact]
    public void Patch_настоящий_MSI_агента_из_dist()
    {
        var msi = FindDistAgentMsi();
        Skip.If(msi is null, "нет dist/*/packages/mkfw-agent-*-x64.msi");
        using var input = File.OpenRead(msi);
        var before = MsiPropertyPatcher.ReadAllStrings(input);
        input.Position = 0;
        var streams = MsiPropertyPatcher.ReadLogicalStreams(input);
        Console.WriteLine(
            "dist_msi={0} file_bytes={1} strings={2} streams={3} pool={4} data={5}",
            msi,
            new FileInfo(msi).Length,
            before.Count,
            streams.Count,
            streams["_StringPool"].Length,
            streams["_StringData"].Length);
        Assert.Contains(MsiEnrollPlaceholders.Server, before);
        Assert.Contains(MsiEnrollPlaceholders.Token, before);

        var props = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["SERVER"] = "10.0.0.5:8444",
            ["CA_FINGERPRINT"] = new string('b', 64),
            ["TOKEN"] = "dist_agent_msi_token",
        };
        using var output = new MemoryStream();
        input.Position = 0;
        MsiPropertyPatcher.Patch(input, output, props);
        output.Position = 0;
        var after = MsiPropertyPatcher.ReadAllStrings(output);
        output.Position = 0;
        var afterStreams = MsiPropertyPatcher.ReadLogicalStreams(output);
        var same = 0;
        var diff = 0;
        foreach (var (name, bytes) in streams)
        {
            if (MsiStreamName.IsStringPoolStream(name) || IsSummaryStream(name))
            {
                continue;
            }

            if (afterStreams.TryGetValue(name, out var next) && bytes.SequenceEqual(next))
            {
                same++;
            }
            else
            {
                diff++;
            }
        }

        Console.WriteLine(
            "patched_bytes={0} strings_after={1} other_same={2} other_diff={3} server={4} token={5} placeholder_server_after={6}",
            output.Length,
            after.Count,
            same,
            diff,
            after.Contains(props["SERVER"]),
            after.Contains(props["TOKEN"]),
            after.Contains(MsiEnrollPlaceholders.Server));
        Assert.Contains(props["SERVER"], after);
        Assert.Contains(props["TOKEN"], after);
        Assert.DoesNotContain(MsiEnrollPlaceholders.Server, after);
        Assert.DoesNotContain(MsiEnrollPlaceholders.Token, after);
        Assert.Equal(0, diff);
    }

    [Fact]
    public void EncodingFor_ловит_NotSupportedException()
    {
        var utf = MsiStringPool.EncodingFor(65001);
        Assert.Equal(Encoding.UTF8.WebName, utf.WebName);
        Assert.Equal(Encoding.UTF8.WebName, MsiStringPool.EncodingFor(0).WebName);
        Encoding enc1251;
        try
        {
            enc1251 = Encoding.GetEncoding(1251);
        }
        catch (NotSupportedException)
        {
            enc1251 = MsiStringPool.EncodingFor(1251);
            Assert.Equal(Encoding.UTF8.WebName, enc1251.WebName);
            return;
        }

        Assert.Equal(enc1251.WebName, MsiStringPool.EncodingFor(1251).WebName);
    }

    [Fact]
    public void SanitizeTokenSlug_убирает_небезопасные_символы()
    {
        Assert.Equal("lab-gpo", MsiPropertyPatcher.SanitizeTokenSlug("lab gpo"));
        Assert.Equal("token", MsiPropertyPatcher.SanitizeTokenSlug("!!!"));
    }

    [Fact]
    public void Placeholder_считается_пустым()
    {
        Assert.True(MsiEnrollPlaceholders.IsUnset(MsiEnrollPlaceholders.Server));
        Assert.True(MsiEnrollPlaceholders.IsUnset("  "));
        Assert.False(MsiEnrollPlaceholders.IsUnset("mkfw.example.lan:8444"));
    }

    [Fact]
    public void Installer_linux_в_репозитории()
    {
        var linux = Path.Combine(FindRepoRoot(), "installer", "linux");
        Assert.True(File.Exists(Path.Combine(linux, "nfpm-enroll.yaml")));
        Assert.True(File.Exists(Path.Combine(linux, "mkfw-agent.service")));
        Assert.True(File.Exists(Path.Combine(linux, "agent.json.default")));
        Assert.True(Directory.Exists(Path.Combine(linux, "scripts")));
    }

    [Fact]
    public void Installer_linux_в_BaseDirectory_тестов()
    {
        var yaml = Path.Combine(AppContext.BaseDirectory, "installer", "linux", "nfpm-enroll.yaml");
        Assert.True(File.Exists(yaml), yaml);
    }

    [SkippableFact]
    public void Dist_server_содержит_installer_linux()
    {
        var server = FindDistServerDir();
        Skip.If(server is null, "нет dist/*/server-linux-x64");
        Assert.True(File.Exists(Path.Combine(server, "installer", "linux", "nfpm-enroll.yaml")));
        Assert.True(File.Exists(Path.Combine(server, "installer", "linux", "mkfw-agent.service")));
        Assert.True(File.Exists(Path.Combine(server, "installer", "linux", "nfpm.yaml")));
        Assert.True(Directory.Exists(Path.Combine(server, "installer", "linux", "scripts")));
    }

    private static string? TryWixFixture(out string? skipReason)
    {
        skipReason = null;
        var repo = FindRepoRoot();
        var dir = Path.Combine(repo, "tests", "fixtures", "msi");
        Directory.CreateDirectory(dir);
        var wxs = Path.Combine(dir, "enroll-fixture.wxs");
        var empty = Path.Combine(dir, "empty.txt");
        var msi = Path.Combine(dir, "enroll-fixture.msi");
        if (!File.Exists(wxs))
        {
            skipReason = "нет tests/fixtures/msi/enroll-fixture.wxs";
            return null;
        }

        if (!File.Exists(empty))
        {
            File.WriteAllText(empty, ".");
        }

        if (File.Exists(msi)
            && File.GetLastWriteTimeUtc(msi) >= File.GetLastWriteTimeUtc(wxs)
            && new FileInfo(msi).Length > 10_000)
        {
            return msi;
        }

        try
        {
            var dotnet = FindDotnet();
            Run(dotnet, "tool restore", repo);
            Run(
                dotnet,
                "wix build \"" + wxs + "\" -arch x64 -d FixtureFile=" + empty
                + " -d ProductVersion=0.0.1 -o \"" + msi + "\" -pdbtype none",
                repo);
        }
        catch (Exception ex)
        {
            skipReason = "WiX недоступен: " + Truncate(ex.Message);
            return null;
        }

        if (!File.Exists(msi) || new FileInfo(msi).Length <= 10_000)
        {
            skipReason = "WiX не собрал enroll-fixture.msi";
            return null;
        }

        return msi;
    }

    private static bool IsSummaryStream(string name) =>
        name.Contains("SummaryInformation", StringComparison.OrdinalIgnoreCase);

    private static string CopyToTemp(MemoryStream ms)
    {
        var path = Path.Combine(Path.GetTempPath(), "mkfw-msi-sum-" + Guid.NewGuid().ToString("N") + ".msi");
        File.WriteAllBytes(path, ms.ToArray());
        return path;
    }

    private static string Truncate(string s) =>
        s.Length <= 180 ? s : s[..180];

    private static string? FindDistAgentMsi()
    {
        var packages = FindDistDir()?.GetDirectories("packages").FirstOrDefault();
        return packages?
            .GetFiles("mkfw-agent-*-x64.msi")
            .OrderByDescending(f => f.LastWriteTimeUtc)
            .FirstOrDefault()?.FullName;
    }

    private static string? FindDistServerDir() =>
        FindDistDir()?.GetDirectories("server-linux-x64").FirstOrDefault()?.FullName;

    private static DirectoryInfo? FindDistDir()
    {
        var dist = Path.Combine(FindRepoRoot(), "dist");
        if (!Directory.Exists(dist))
        {
            return null;
        }

        return Directory.GetDirectories(dist)
            .Select(d => new DirectoryInfo(d))
            .Where(d => Version.TryParse(d.Name, out _))
            .OrderByDescending(d => Version.Parse(d.Name))
            .FirstOrDefault();
    }

    private static string FindDotnet()
    {
        var home = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".dotnet",
            "dotnet.exe");
        if (File.Exists(home))
        {
            return home;
        }

        return "dotnet";
    }

    private static void Run(string file, string args, string work)
    {
        using var p = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                WorkingDirectory = work,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            },
        };
        p.Start();
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0)
        {
            throw new InvalidOperationException($"команда {file} {args} код {p.ExitCode}\n{stdout}\n{stderr}");
        }
    }

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir, "MkFw.sln")))
            {
                return dir;
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new InvalidOperationException("Корень репозитория не найден.");
    }
}
