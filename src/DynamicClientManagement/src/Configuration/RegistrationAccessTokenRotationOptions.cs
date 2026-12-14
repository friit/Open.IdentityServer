// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Configuration;

/// <summary>Configures registration access token rotation and hard expiry.</summary>
public class RegistrationAccessTokenRotationOptions
{
    /// <summary>Enables automatic rotation on authenticated GET requests. Defaults to false.</summary>
    public bool EnableRotation { get; set; }

    /// <summary>
    /// The age at which a token becomes eligible for rotation. Required when rotation is enabled.
    /// The value must be positive and shorter than <see cref="Lifetime"/> when a lifetime is configured.
    /// </summary>
    public TimeSpan? RotateAfter { get; set; }

    /// <summary>
    /// The hard lifetime of a newly issued token, measured from issuance. The default is <see langword="null"/>,
    /// which means tokens have no time-based expiry. A configured lifetime must be positive and applies
    /// even when <see cref="EnableRotation"/> is false.
    /// </summary>
    /// <remarks>
    /// A finite lifetime can leave a client orphaned if its last valid registration access token expires.
    /// The client remains registered, but its holder loses self-service access to read or delete
    /// the registration. This can happen even with rotation enabled if no eligible request is made in time.
    /// </remarks>
    public TimeSpan? Lifetime { get; set; }
}
