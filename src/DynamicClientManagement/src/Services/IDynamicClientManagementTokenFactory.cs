// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Services.Results;

namespace Open.IdentityServer.DynamicClientManagement.Services;

/// <summary>Creates registration access tokens using the configured token lifetime.</summary>
public interface IDynamicClientManagementTokenFactory
{
    /// <summary>
    /// Creates a bearer token and its matching persistence record for the supplied client identifier.
    /// The caller is responsible for storing the record and delivering the bearer token securely.
    /// </summary>
    /// <param name="clientId">The identifier of the client whose registration the token authorizes.</param>
    /// <returns>The new bearer token and its matching record.</returns>
    DynamicClientManagementTokenCreationResult Create(string clientId);
}
