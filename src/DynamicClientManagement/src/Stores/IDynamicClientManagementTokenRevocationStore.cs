// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Stores;

/// <summary>Optional client-wide revocation capability for a registration access token store.</summary>
public interface IDynamicClientManagementTokenRevocationStore : IDynamicClientManagementTokenStore
{
    /// <summary>Revokes every registration token for the exact client identifier.</summary>
    Task RevokeAllAsync(string clientId, CancellationToken cancellationToken = default);
}
