// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Microsoft.IdentityModel.Tokens;

namespace Open.IdentityServer.DynamicClientManagement.Configuration;

public class DynamicClientManagementOptions
{
    
    public string RegisterPath { get; set; } = "/connect/register";

    /// <summary>Configures the lifecycle of registration access tokens.</summary>
    public RegistrationAccessTokenRotationOptions RegistrationAccessTokenRotation { get; } = new();


        /// <summary>
        /// If true, dynamic client registration requests must include a software statement.
        /// </summary>
        public bool RequireSoftwareStatement { get; set; } = false;
    
    /// <summary>

    /// Configures the built-in software statement signature validator.
    /// Custom ISoftwareStatementSignatureValidator implementations may ignore these settings.
    /// </summary>
    public SoftwareStatementSignatureValidationOptions SoftwareStatementSignatureValidationOptions { get; } = new();

    /// <summary>
    /// Names of additional metadata fields accepted by POST registration. Names are case-sensitive.
    /// </summary>
    /// <remarks>
    /// This extends the built-in metadata allowlist. Server-controlled and unsupported fields still follow
    /// their built-in validation rules.
    /// </remarks>
    public HashSet<string> AllowedAdditionalMetadataFields { get; } = new(StringComparer.Ordinal);
}

/// <summary>
/// Configures issuer trust, signing keys, and lifetime checks for the built-in software statement validator.
/// </summary>
/// <remarks>
/// The validator looks up the JWT's <c>iss</c> claim in <see cref="IssuerSigningKeys"/> and
/// <see cref="IssuerJwksUris"/>. If both are configured for an issuer, the validator combines their keys.
/// </remarks>
public class SoftwareStatementSignatureValidationOptions
{
    /// <summary>
    /// Maps trusted issuer identifiers to locally configured signature verification keys.
    /// </summary>
    public Dictionary<string, ICollection<SecurityKey>> IssuerSigningKeys { get; } = [];

    /// <summary>
    /// Maps trusted issuer identifiers to JSON Web Key Set (JWKS) URLs that supply signature verification keys.
    /// </summary>
    public Dictionary<string, Uri> IssuerJwksUris { get; } = [];

    /// <summary>
    /// Gets or sets how long the validator caches fetched JWKS keys. The default is one hour.
    /// </summary>
    public TimeSpan JwksCacheDuration { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// Gets or sets whether the validator requires an expiration claim (<c>exp</c>) and checks
    /// the token's lifetime, including any not-before claim (<c>nbf</c>). The default is <see langword="true"/>.
    /// </summary>
    /// <remarks>
    /// Lifetime validation uses zero clock skew.
    /// </remarks>
    public bool ValidateLifetime { get; set; } = true;
}
