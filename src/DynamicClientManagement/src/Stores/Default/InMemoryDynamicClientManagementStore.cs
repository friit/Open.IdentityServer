// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.Models;

namespace Open.IdentityServer.DynamicClientManagement.Stores.Default;

public class InMemoryDynamicClientManagementStore : IDynamicClientManagementStore
{
    private readonly ICollection<Client> _clients;

    public InMemoryDynamicClientManagementStore(ICollection<Client> clients)
    {
        _clients = clients;
    }

    public Task<Client> FindClientByIdAsync(string clientId)
    {
        lock (_clients)
        {
            var client = _clients.SingleOrDefault(candidate => candidate.ClientId == clientId);
            return Task.FromResult(client!);
        }
    }

    public Task RegisterClientAsync(Client client, CancellationToken cancellationToken = default)
    {
        lock (_clients)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_clients.Any(candidate => candidate.ClientId == client.ClientId))
            {
                throw new InvalidOperationException($"Client with id {client.ClientId} is already registered.");
            }

            _clients.Add(client);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> UpdateClientAsync(Client client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        lock (_clients)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var existingClient = _clients.SingleOrDefault(candidate => candidate.ClientId == client.ClientId);
            if (existingClient is null)
            {
                return Task.FromResult(false);
            }

            if (_clients is IList<Client> list)
            {
                list[list.IndexOf(existingClient)] = client;
                return Task.FromResult(true);
            }

            if (!_clients.Remove(existingClient))
            {
                return Task.FromResult(false);
            }

            try
            {
                _clients.Add(client);
            }
            catch
            {
                _clients.Add(existingClient);
                throw;
            }

            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task<bool> DeleteClientAsync(string clientId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        lock (_clients)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var client = _clients.SingleOrDefault(candidate => candidate.ClientId == clientId);
            return Task.FromResult(client is not null && _clients.Remove(client));
        }
    }
}
