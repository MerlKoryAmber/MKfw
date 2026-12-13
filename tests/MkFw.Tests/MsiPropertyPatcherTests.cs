using MkFw.Contracts.Agent;
using MkFw.MsiPatch;

namespace MkFw.Tests;

public sealed class MsiPropertyPatcherTests
{
    [Fact]
    public void Patch_читает_обратно_и_не_трогает_прочие_строки()
    {
        var fixture = EnsureFixture();
        using var input = File.OpenRead(fixture);
        var before = MsiPropertyPatcher.ReadAllStrings(input);

        var props = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["SERVER"] = "mkfw.example.lan:8444",
            ["CA_FINGERPRINT"] = new string('a', 64),
            ["TOKEN"] = "enroll_raw_token_stage1c",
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
                or MsiEnrollPlaceholders.Token)
            {
                continue;
            }

            Assert.Contains(s, after);
        }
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

    private static string EnsureFixture()
    {
        var repoRoot = FindRepoRoot();
        var path = Path.Combine(repoRoot, "tests", "fixtures", "msi", "enroll-placeholders.msi");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if (!File.Exists(path) || new FileInfo(path).Length < 100)
        {
            MsiPropertyPatcher.WritePlaceholderFixture(path);
        }

        Assert.True(File.Exists(path));
        Assert.InRange(new FileInfo(path).Length, 100, 1_000_000);
        return path;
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
