// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.Models;

namespace Open.IdentityServer.DynamicClientManagement.Services.Results;

/// <summary>
/// Contains the client and credentials issued by a successful dynamic client registration.
/// </summary>
public sealed record DynamicClientManagementClientResult
{
    /// <summary>The registered client and its stored configuration.</summary>
    public required Client Client { get; init; }

    /// <summary>The time the client identifier was issued.</summary>
    public required DateTimeOffset ClientIdIssuedAt { get; init; }

    /// <summary>The raw shared secret issued to the client, or <see langword="null"/> if none was issued.</summary>
    public string? ClientSecret { get; init; }

    /// <summary>
    /// The expiration time of the issued shared secret. <see cref="DateTimeOffset.UnixEpoch"/> indicates a
    /// non-expiring secret, and <see langword="null"/> indicates that no expiration value is available.
    /// </summary>
    public DateTimeOffset? ClientSecretExpiresAt { get; init; }

    /// <summary>The bearer token issued to manage this registration, if available.</summary>
    public string? RegistrationAccessToken { get; init; }

    /// <summary>The absolute URI used to manage this registration, if available.</summary>
    public string? RegistrationClientUri { get; init; }

    /// <summary>The encoded software statement JWT applied during registration, if one was supplied.</summary>
    public string? AppliedSoftwareStatement { get; init; }
}

