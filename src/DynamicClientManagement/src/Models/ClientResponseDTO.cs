// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Open.IdentityServer.DynamicClientManagement.Models;

/// <summary>
/// Client metadata and any credentials returned by dynamic client registration.
/// </summary>
public record ClientResponseDTO
{
    /// <summary>
    /// The client identifier issued by the authorization server.
    /// </summary>
    [JsonPropertyName("client_id")]
    public required string ClientId { get; init; }

    /// <summary>
    /// The client secret issued during registration, if applicable.
    /// </summary>
    [JsonPropertyName("client_secret")]
    public string? ClientSecret { get; init; }

    /// <summary>
    /// The time at which the client identifier was issued.
    /// </summary>
    [JsonPropertyName("client_id_issued_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ClientIdIssuedAt { get; init; }

    /// <summary>
    /// The client secret expiration time, or zero if the secret does not expire.
    /// </summary>
    [JsonPropertyName("client_secret_expires_at")]
    public long? ClientSecretExpiresAt { get; init; }

    /// <summary>
    /// The access token issued to manage the client registration.
    /// </summary>
    [JsonPropertyName("registration_access_token")]
    public string? RegistrationAccessToken { get; init; }

    /// <summary>
    /// The URI where the client can retrieve its registration information.
    /// </summary>
    [JsonPropertyName("registration_client_uri")]
    public string? RegistrationClientUri { get; init; }

    /// <summary>The client's registered redirect URIs.</summary>
    [JsonPropertyName("redirect_uris")]
    public string[]? RedirectUris { get; init; }

    /// <summary>The grant types the client is authorized to use.</summary>
    [JsonPropertyName("grant_types")]
    public string[]? GrantTypes { get; init; }

    /// <summary>The response types the client can use.</summary>
    [JsonPropertyName("response_types")]
    public string[]? ResponseTypes { get; init; }

    /// <summary>The client's authentication method at the token endpoint.</summary>
    [JsonPropertyName("token_endpoint_auth_method")]
    public string? TokenEndpointAuthMethod { get; init; }

    /// <summary>The client's display name.</summary>
    [JsonPropertyName("client_name")]
    public string? ClientName { get; init; }

    /// <summary>The URL of the client's home page.</summary>
    [JsonPropertyName("client_uri")]
    public string? ClientUri { get; init; }

    /// <summary>The URL of the client's logo.</summary>
    [JsonPropertyName("logo_uri")]
    public string? LogoUri { get; init; }

    /// <summary>The client's allowed scopes as a space-delimited string.</summary>
    [JsonPropertyName("scope")]
    public string? Scope { get; set; }

    /// <summary>Email addresses of people responsible for the client.</summary>
    [JsonPropertyName("contacts")]
    public string[]? Contacts { get; init; }

    /// <summary>The URL of the client's terms of service.</summary>
    [JsonPropertyName("tos_uri")]
    public string? TermsOfServiceUri { get; init; }

    /// <summary>The URL of the client's policy.</summary>
    [JsonPropertyName("policy_uri")]
    public string? PolicyUri { get; init; }

    /// <summary>The URL of the client's JSON Web Key Set.</summary>
    [JsonPropertyName("jwks_uri")]
    public string? JsonWebKeySetUri { get; init; }

    /// <summary>The client's JSON Web Key Set.</summary>
    [JsonPropertyName("jwks")]
    public JsonElement? JsonWebKeySet { get; init; }

    /// <summary>The identifier for the client's software.</summary>
    [JsonPropertyName("software_id")]
    public string? SoftwareId { get; init; }

    /// <summary>The version of the client's software.</summary>
    [JsonPropertyName("software_version")]
    public string? SoftwareVersion { get; init; }

    /// <summary>Whether the client is enabled, when specified in the registration.</summary>
    [JsonPropertyName("enabled")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Enabled { get; set; }

    /// <summary>Additional metadata written as top-level response fields.</summary>
    [JsonExtensionData]
    public Dictionary<string, JsonElement> AdditionalData { get; init; } = new();
}
