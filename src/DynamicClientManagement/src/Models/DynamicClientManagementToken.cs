// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Models;

/// <summary>A persisted registration access token. The bearer token itself is never stored.</summary>
public sealed class DynamicClientManagementToken
{
    public Guid Id { get; init; } = Guid.NewGuid();

    public required string ClientId { get; init; }

    /// <summary>The Base64-encoded SHA-256 hash of the decoded bearer token.</summary>
    public required string TokenHash { get; init; }

    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? ExpiresAt { get; init; }

    public DateTimeOffset? RevokedAt { get; init; }

    public DateTimeOffset? LastUsedAt { get; init; }
}
