// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Services;

/// <summary>Generates shared secrets for dynamic client registrations.</summary>
public interface IDynamicClientManagementSecretGenerator
{
    /// <summary>Generates a new shared client secret.</summary>
    /// <returns>
    /// The raw secret. The registration service hashes the secret before storing it.
    /// </returns>
    string GenerateSharedSecret();
}
