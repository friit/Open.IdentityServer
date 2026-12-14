// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Models;

namespace Open.IdentityServer.DynamicClientManagement.Stores;

/// <summary>Persists registration access tokens without storing their bearer values.</summary>
public interface IDynamicClientManagementTokenStore
{
    /// <summary>Stores a token record. The token hash and identifier must be unique.</summary>
    Task StoreAsync(DynamicClientManagementToken token, CancellationToken cancellationToken = default);

    /// <summary>Finds a token, including expired and revoked records, for the exact client and hash.</summary>
    Task<DynamicClientManagementToken?> FindAsync(
        string clientId, string tokenHash, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically revokes an unexpired, unrevoked token and stores its replacement for the same client.
    /// Returns false without storing the replacement if the current token is missing or inactive.
    /// </summary>
    Task<bool> ReplaceAsync(
        string clientId,
        string currentTokenHash,
        DynamicClientManagementToken replacement,
        CancellationToken cancellationToken = default);

    /// <summary>Revokes a token; returns false if it was not found or was already revoked.</summary>
    Task<bool> RevokeAsync(
        string clientId, string tokenHash, CancellationToken cancellationToken = default);

    /// <summary>Revokes every registration token for the exact client identifier. Safe to retry.</summary>
    Task RevokeAllAsync(string clientId, CancellationToken cancellationToken = default);
}
