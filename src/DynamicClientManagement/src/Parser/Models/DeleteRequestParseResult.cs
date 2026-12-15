// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Parser.Models;

/// <summary>The client identifier and bearer credential for a registration deletion request.</summary>
public sealed class DeleteRequestParseResult
{
    /// <summary>The client identifier supplied by the route.</summary>
    public required string ClientId { get; init; }

    /// <summary>The Dynamic Client Management bearer token from the <c>Authorization</c> header, if present.</summary>
    public string? DCMToken { get; init; }
}
