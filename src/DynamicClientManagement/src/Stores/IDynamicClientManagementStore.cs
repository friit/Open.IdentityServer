// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.Models;
using Open.IdentityServer.Stores;

namespace Open.IdentityServer.DynamicClientManagement.Stores;

public interface IDynamicClientManagementStore : IClientStore
{
    /// <summary>Creates a new client registration.</summary>
    Task RegisterClientAsync(Client client, CancellationToken cancellationToken = default);

    /// <summary>Replaces the configuration of the client with the supplied identifier. Returns false if it does not exist.</summary>
    Task<bool> UpdateClientAsync(Client client, CancellationToken cancellationToken = default);

    /// <summary>Deletes the client with the exact identifier and returns whether it was removed.</summary>
    Task<bool> DeleteClientAsync(string clientId, CancellationToken cancellationToken = default);
}
