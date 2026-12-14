// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Open.IdentityServer.DynamicClientManagement.Configuration;

public class DynamicClientManagementOptions
{
    
    public string RegisterPath { get; set; } = "/connect/register";

    /// <summary>Enables clients to delete their own registrations using their registration access tokens.</summary>
    public bool EnableClientDeletion { get; set; }

    /// <summary>Configures the lifecycle of registration access tokens.</summary>
    public RegistrationAccessTokenRotationOptions RegistrationAccessTokenRotation { get; } = new();


    /// <summary>
    /// If true, the software statement must contain a valid JWT.
    /// </summary>
    public bool RequireValidSoftwareStatement { get; set; } = false;
    
    /// <summary>
    /// If true, the software statement must contain a valid signature.
    /// </summary>
    public bool RequireValidSoftwareStatementSignature { get; set; } = true;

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


    public JsonSerializerOptions? ParserJsonSerializerOptions { get; set; }
    
}

public class SoftwareStatementSignatureValidationOptions
{
    public Dictionary<string, ICollection<SecurityKey>> IssuerSigningKeys { get; } = [];

    public Dictionary<string, Uri> IssuerJwksUris { get; } = [];

    public TimeSpan JwksCacheDuration { get; set; } = TimeSpan.FromHours(1);

    public bool ValidateLifetime { get; set; } = true;
}
