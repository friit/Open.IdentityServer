// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Models;

/// <summary>A persisted registration access token. The bearer token itself is never stored.</summary>
public sealed class DynamicClientManagementToken
{
    /// <summary>The unique identifier of the persisted token record. Defaults to a new GUID.</summary>
    public Guid Id { get; init; } = Guid.NewGuid();

    /// <summary>The identifier of the client registration this token authorizes.</summary>
    public required string ClientId { get; init; }

    /// <summary>The Base64-encoded SHA-256 hash of the decoded bearer token.</summary>
    public required string TokenHash { get; init; }

    /// <summary>The time the token was issued. Defaults to the current UTC time.</summary>
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>The time the token expires, or <see langword="null"/> if it has no expiration.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>The time the token was revoked, or <see langword="null"/> if it has never been revoked.</summary>
    public DateTimeOffset? RevokedAt { get; init; }

    /// <summary>The last recorded time the token was used, or <see langword="null"/> if no use has been recorded.</summary>
    public DateTimeOffset? LastUsedAt { get; init; }
}
