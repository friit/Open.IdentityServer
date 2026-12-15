// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement.Models;

namespace Open.IdentityServer.DynamicClientManagement.Services.Results;

/// <summary>A newly issued Dynamic Client Management bearer token and its matching persistence record.</summary>
public sealed class DynamicClientManagementTokenCreationResult
{
    /// <summary>Pairs a bearer token with the record that stores its hash.</summary>
    /// <param name="bearerToken">The raw bearer token to deliver to the client.</param>
    /// <param name="record">The matching token record to persist.</param>
    public DynamicClientManagementTokenCreationResult(string bearerToken, DynamicClientManagementToken record)
    {
        BearerToken = bearerToken;
        Record = record;
    }

    /// <summary>The raw bearer token to deliver securely to the client.</summary>
    public string BearerToken { get; }

    /// <summary>The token record containing the hash and lifetime information.</summary>
    public DynamicClientManagementToken Record { get; }
}
