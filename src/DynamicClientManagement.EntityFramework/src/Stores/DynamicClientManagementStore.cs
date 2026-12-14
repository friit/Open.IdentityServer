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
    public Task<bool> UpdateClientAsync(Client client, CancellationToken cancellationToken = default) =>
        throw new NotImplementedException();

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

        var deleted = await Context.Clients.Where(candidate => candidate.Id == client.Id && candidate.ClientId == clientId)
            .ExecuteDeleteAsync(cancellationToken);
        return deleted != 0;
    }
}

