using MkFw.Server.Data.Entities;

namespace MkFw.Server.Settings;

public interface ISettingsService
{
    Task<string> GetStringAsync(string key, CancellationToken cancellationToken = default);

    Task<int> GetIntAsync(string key, CancellationToken cancellationToken = default);

    Task<bool> GetBoolAsync(string key, CancellationToken cancellationToken = default);

    Task SetAsync(string key, string value, string updatedBy, UserRole actorRole, CancellationToken cancellationToken = default);

    Task ResetToDefaultAsync(string key, string updatedBy, UserRole actorRole, CancellationToken cancellationToken = default);
}
