// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.Models;

namespace Open.IdentityServer.DynamicClientManagement.Services;

public interface IDynamicClientManagementService
{
    Task<DynamicClientManagementClientResult> RegisterAsync(RegisterRequestDTO requestDto, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes a client after the caller has authenticated its registration access token.
    /// After deletion, attempts to revoke the client's tokens and remove its persisted grants.
    /// Returns false and attempts to revoke the supplied token if the registration is missing.
    /// </summary>
    Task<bool> DeleteAsync(string clientId, string registrationAccessToken, CancellationToken cancellationToken = default);
}
