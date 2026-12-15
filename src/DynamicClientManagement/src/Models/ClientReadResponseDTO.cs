// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Text.Json.Serialization;
using Open.IdentityServer.Storage.Models;

namespace Open.IdentityServer.DynamicClientManagement.Models;

/// <summary>
/// The client configuration returned by a dynamic client management read request.
/// </summary>
public record ClientReadResponseDTO : ClientMetadataDocument
{
    /// <summary>Creates a read response whose metadata can be populated by the caller.</summary>
    public ClientReadResponseDTO()
    {
    }

    /// <summary>Creates a read response from a mapped client metadata document.</summary>
    public ClientReadResponseDTO(ClientMetadataDocument metadata) : base(metadata)
    {
    }

    /// <summary>The client identifier issued by the authorization server.</summary>
    [JsonPropertyName("client_id")]
    public required string ClientId { get; init; }

    /// <summary>The time at which the client identifier was issued.</summary>
    [JsonPropertyName("client_id_issued_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ClientIdIssuedAt { get; init; }

    /// <summary>A newly issued client secret, when the read operation rotates the credential.</summary>
    [JsonPropertyName(Constants.ClientMetadata.ClientSecret)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientSecret { get; init; }

    /// <summary>The shared secret expiration time, or zero if the secret does not expire.</summary>
    [JsonPropertyName(Constants.ClientMetadata.ClientSecretExpiresAt)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ClientSecretExpiresAt { get; init; }

    /// <summary>The access token used to manage the client registration.</summary>
    [JsonPropertyName(Constants.ClientMetadata.RegistrationAccessToken)]
    public string? RegistrationAccessToken { get; init; }

    /// <summary>The URI where the client can retrieve its registration information.</summary>
    [JsonPropertyName(Constants.ClientMetadata.RegistrationClientUri)]
    public string? RegistrationClientUri { get; init; }
}
