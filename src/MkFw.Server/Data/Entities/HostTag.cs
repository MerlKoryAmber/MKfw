namespace MkFw.Server.Data.Entities;

/// <summary>Тег хоста. Сравнение по TagNormalized; отображение — TagDisplay.</summary>
public sealed class HostTag
{
    public Guid HostId { get; set; }

    public Host? Host { get; set; }

    public required string TagNormalized { get; set; }

    public required string TagDisplay { get; set; }

    public static string Normalize(string raw) => raw.Trim().ToLowerInvariant();

    public static bool TryCreate(Guid hostId, string raw, out HostTag? tag, out string? errorRu)
    {
        tag = null;
        errorRu = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            errorRu = "Тег пуст.";
            return false;
        }

        var display = raw.Trim();
        if (display.Length > 64)
        {
            errorRu = "Тег длиннее 64 символов.";
            return false;
        }

        tag = new HostTag
        {
            HostId = hostId,
            TagDisplay = display,
            TagNormalized = Normalize(display),
        };
        return true;
    }
}
