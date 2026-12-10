using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.EntityFramework.Interfaces;
using Open.IdentityServer.EntityFramework.Mappers;
using Open.IdentityServer.EntityFramework.Stores;
using Open.IdentityServer.Models;
using Open.IdentityServer.Services;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.Stores;

public class DynamicClientManagementStore : ClientStore, IDynamicClientManagementStore
{
    protected readonly IConfigurationDbContext Context;
    protected readonly ILogger<DynamicClientManagementStore> Logger;
    protected readonly ITelemetryService TelemetryService;

    public DynamicClientManagementStore(IConfigurationDbContext context, ITelemetryService telemetryService, ILogger<DynamicClientManagementStore> logger) : base(context, telemetryService, logger)
    {
        Context = context ?? throw new ArgumentNullException(nameof(context));
        TelemetryService = telemetryService ?? throw new ArgumentNullException(nameof(telemetryService));
        Logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }
    


    public async Task RegisterClientAsync(Client client, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        ArgumentNullException.ThrowIfNull(client);

        var existing = Context.Clients.FirstOrDefault(c => c.ClientId == client.ClientId);
        if (existing != null)
        {
            throw new InvalidOperationException($"Client with id {client.ClientId} is already registered.");
        }
        
        Context.Clients.Add(client.ToEntity());
        
        await Context.SaveChangesAsync();
    }

    /// <inheritdoc />
    public async Task<bool> UpdateClientAsync(Client client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrWhiteSpace(client.ClientId);
        var candidates = await Context.Clients.AsTracking().AsSplitQuery()
            .Where(candidate => candidate.ClientId == client.ClientId)
            .Include(candidate => candidate.AllowedCorsOrigins)
            .Include(candidate => candidate.AllowedGrantTypes)
            .Include(candidate => candidate.AllowedScopes)
            .Include(candidate => candidate.Claims)
            .Include(candidate => candidate.ClientSecrets)
            .Include(candidate => candidate.IdentityProviderRestrictions)
            .Include(candidate => candidate.PostLogoutRedirectUris)
            .Include(candidate => candidate.Properties)
            .Include(candidate => candidate.RedirectUris)
            .ToArrayAsync(cancellationToken);
        var existing = candidates.SingleOrDefault(candidate => candidate.ClientId == client.ClientId);
        if (existing is null)
        {
            return false;
        }

        var replacement = client.ToEntity();
        replacement.Id = existing.Id;
        replacement.Created = existing.Created;
        replacement.LastAccessed = existing.LastAccessed;
        replacement.Updated = DateTime.UtcNow;
        // Preserve fields that the shared client mapper does not write.
        replacement.NonEditable = existing.NonEditable;
        replacement.CoordinateLifetimeWithUserSession = existing.CoordinateLifetimeWithUserSession;
        replacement.CibaLifetime = existing.CibaLifetime;
        replacement.InitiateLoginUri = existing.InitiateLoginUri;
        replacement.DPoPClockSkew = existing.DPoPClockSkew;
        replacement.DPoPValidationMode = existing.DPoPValidationMode;
        replacement.RequireDPoP = existing.RequireDPoP;

        var entry = Context.Clients.Entry(existing);
        entry.CurrentValues.SetValues(replacement);
        SyncCollection(existing.AllowedCorsOrigins, replacement.AllowedCorsOrigins, item => item.Origin);
        SyncCollection(existing.AllowedGrantTypes, replacement.AllowedGrantTypes, item => item.GrantType);
        SyncCollection(existing.AllowedScopes, replacement.AllowedScopes, item => item.Scope);
        SyncCollection(existing.Claims, replacement.Claims, item => (item.Type, item.Value));
        SyncCollection(existing.ClientSecrets, replacement.ClientSecrets,
            item => (item.Type, item.Value, item.Expiration, item.Description));
        SyncCollection(existing.IdentityProviderRestrictions, replacement.IdentityProviderRestrictions, item => item.Provider);
        SyncCollection(existing.PostLogoutRedirectUris, replacement.PostLogoutRedirectUris, item => item.PostLogoutRedirectUri);
        SyncCollection(existing.Properties, replacement.Properties, item => item.Key, (current, next) => current.Value = next.Value);
        SyncCollection(existing.RedirectUris, replacement.RedirectUris, item => item.RedirectUri);

        await entry.Context.SaveChangesAsync(cancellationToken);
        return true;
    }

    private static void SyncCollection<TItem, TKey>(List<TItem> current, List<TItem> replacement,
        Func<TItem, TKey> key, Action<TItem, TItem>? update = null) where TItem : class
    {
        var unmatched = current.ToList();
        foreach (var item in replacement)
        {
            var itemKey = key(item);
            var existing = unmatched.Find(candidate => EqualityComparer<TKey>.Default.Equals(key(candidate), itemKey));
            if (existing is null)
            {
                current.Add(item);
                continue;
            }

            update?.Invoke(existing, item);
            unmatched.Remove(existing);
        }

        foreach (var item in unmatched)
        {
            current.Remove(item);
        }
    }

    /// <inheritdoc />
    public async Task<bool> DeleteClientAsync(string clientId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        var client = await Context.Clients.AsNoTracking()
            .Where(candidate => candidate.ClientId == clientId)
            .Select(candidate => new { candidate.Id, candidate.ClientId })
            .SingleOrDefaultAsync(cancellationToken);

        // A database collation can match identifiers that the token store treats as different clients.
        if (client is null || !string.Equals(client.ClientId, clientId, StringComparison.Ordinal))
        {
            return false;
        }

        var deleted = await Context.Clients.Where(candidate => candidate.Id == client.Id)
            .ExecuteDeleteAsync(cancellationToken);
        return deleted != 0;
    }
}

