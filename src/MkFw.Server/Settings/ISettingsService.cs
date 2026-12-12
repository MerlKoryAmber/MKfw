namespace MkFw.Server.Settings;

public interface ISettingsService
{
    Task<string> GetStringAsync(string key, CancellationToken cancellationToken = default);

    Task<int> GetIntAsync(string key, CancellationToken cancellationToken = default);

    Task SetAsync(string key, string value, string updatedBy, CancellationToken cancellationToken = default);
}
