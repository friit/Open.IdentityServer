// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Services.Default;

/// <summary>Generates a unique shared secret for supported shared-secret authentication methods.</summary>
public sealed class DefaultClientSecretGenerator : IDynamicClientManagementSecretGenerator
{
    /// <inheritdoc />
    public string GenerateSharedSecret() => Guid.NewGuid().ToString();
}
