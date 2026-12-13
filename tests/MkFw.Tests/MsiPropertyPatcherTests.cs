using System.Diagnostics;
using MkFw.MsiPatch;

namespace MkFw.Tests;

public sealed class MsiPropertyPatcherTests
{
    private static readonly Lazy<string?> TemplateMsiPath = new(EnsureTemplateMsi);

    [SkippableFact]
    public void Patch_читает_обратно_SERVER_CA_FINGERPRINT_TOKEN()
    {
        var template = TemplateMsiPath.Value;
        Skip.If(template is null || !File.Exists(template), "нет шаблона MSI (wix build / publish)");

        var props = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["SERVER"] = "mkfw.example.lan:8444",
            ["CA_FINGERPRINT"] = new string('a', 64),
            ["TOKEN"] = "enroll_raw_token_stage1c",
        };

        using var input = File.OpenRead(template);
        using var output = new MemoryStream();
        MsiPropertyPatcher.Patch(input, output, props);
        output.Position = 0;

        var read = MsiPropertyPatcher.ReadProperties(output, props.Keys);
        Assert.Equal(3, read.Count);
        Assert.Equal(props["SERVER"], read["SERVER"]);
        Assert.Equal(props["CA_FINGERPRINT"], read["CA_FINGERPRINT"]);
        Assert.Equal(props["TOKEN"], read["TOKEN"]);
    }

    [Fact]
    public void SanitizeTokenSlug_убирает_небезопасные_символы()
    {
        Assert.Equal("lab-gpo", MsiPropertyPatcher.SanitizeTokenSlug("lab gpo"));
        Assert.Equal("token", MsiPropertyPatcher.SanitizeTokenSlug("!!!"));
    }

    private static string? EnsureTemplateMsi()
    {
        var repoRoot = FindRepoRoot();
        var fixtureDir = Path.Combine(repoRoot, "tests", "fixtures", "msi");
        Directory.CreateDirectory(fixtureDir);
        var cached = Path.Combine(fixtureDir, "agent-template.msi");
        if (File.Exists(cached) && new FileInfo(cached).Length > 10_000)
        {
            return cached;
        }

        var distRoot = Path.Combine(repoRoot, "dist");
        if (Directory.Exists(distRoot))
        {
            var fromDist = Directory.GetFiles(distRoot, "mkfw-agent-*-x64.msi", SearchOption.AllDirectories)
                .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault();
            if (fromDist is not null && new FileInfo(fromDist).Length > 10_000)
            {
                File.Copy(fromDist, cached, overwrite: true);
                return cached;
            }
        }

        if (!TryBuildTemplateMsi(repoRoot, cached))
        {
            return null;
        }

        return File.Exists(cached) ? cached : null;
    }

    private static bool TryBuildTemplateMsi(string repoRoot, string outMsi)
    {
        var dotnet = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".dotnet", "dotnet.exe");
        if (!File.Exists(dotnet))
        {
            return false;
        }

        var agentDir = Path.Combine(repoRoot, "tests", "fixtures", "msi", "agent-win");
        var exe = Path.Combine(agentDir, "mkfw-agent.exe");
        if (!File.Exists(exe))
        {
            Directory.CreateDirectory(agentDir);
            if (!Run(dotnet, $"publish \"{Path.Combine(repoRoot, "src", "MkFw.Agent", "MkFw.Agent.csproj")}\" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o \"{agentDir}\"", repoRoot))
            {
                return false;
            }

            var published = Directory.GetFiles(agentDir, "MkFw.Agent.exe", SearchOption.TopDirectoryOnly).FirstOrDefault();
            if (published is not null && published != exe)
            {
                File.Move(published, exe, overwrite: true);
            }
        }

        if (!Run(dotnet, "tool restore", repoRoot))
        {
            return false;
        }

        Run(dotnet, "wix extension add WixToolset.Util.wixext/5.0.2", repoRoot, ignoreErrors: true);

        var wxs = Path.Combine(repoRoot, "installer", "windows", "Package.wxs");
        var version = ReadVersion(repoRoot);
        var args =
            $"wix build \"{wxs}\" -arch x64 -ext WixToolset.Util.wixext/5.0.2 -d AgentPublishDir={agentDir} -d ProductVersion={version} -o \"{outMsi}\" -pdbtype none";
        return Run(dotnet, args, repoRoot) && File.Exists(outMsi);
    }

    private static string ReadVersion(string repoRoot)
    {
        var props = Path.Combine(repoRoot, "Directory.Build.props");
        var text = File.ReadAllText(props);
        var start = text.IndexOf("<Version>", StringComparison.Ordinal);
        var end = text.IndexOf("</Version>", start, StringComparison.Ordinal);
        if (start < 0 || end < 0)
        {
            return "0.12.0";
        }

        start += "<Version>".Length;
        return text[start..end].Trim();
    }

    private static bool Run(string file, string args, string wd, bool ignoreErrors = false)
    {
        using var p = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                WorkingDirectory = wd,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            },
        };
        p.Start();
        p.WaitForExit(TimeSpan.FromMinutes(8));
        if (p.ExitCode != 0 && !ignoreErrors)
        {
            return false;
        }

        return ignoreErrors || p.ExitCode == 0;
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