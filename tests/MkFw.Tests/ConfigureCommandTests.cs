using MkFw.Agent;

namespace MkFw.Tests;

public sealed class ConfigureCommandTests
{
    [Fact]
    public void Неверный_адрес_отклоняется()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            ConfigureCommand.ValidateInputs("$(reboot)", new string('a', 64), "tok_1"));
        Assert.Contains("Адрес сервера", ex.Message);
    }

    [Fact]
    public void Отпечаток_не_hex64_отклоняется()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            ConfigureCommand.ValidateInputs("mkfw.example.lan:8444", "deadbeef", "tok_1"));
        Assert.Contains("Отпечаток CA", ex.Message);
    }

    [Fact]
    public void Пустой_токен_отклоняется()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            ConfigureCommand.ValidateInputs("mkfw.example.lan:8444", new string('a', 64), "  "));
        Assert.Contains("пуст", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Файл_токена_права_600_на_Linux()
    {
        // Честный skip на Windows: UnixFileMode 600 здесь не применяется (только ACL каталога).
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var dir = Path.Combine(Path.GetTempPath(), "mkfw-tok-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "enroll.token");
            await ConfigureCommand.WriteTokenFileAsync(path, "tok_ABC-1");
            var mode = File.GetUnixFileMode(path);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
