// Copyright (c) 2026, Rock Solid Knowledge Ltd

// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Text.Json;
using System.Text.Json.Serialization;
using Open.IdentityServer.Storage.Models;


namespace Open.IdentityServer.DynamicClientManagement.Models;

/// <summary>
/// Client metadata and any credentials returned by dynamic client registration.
/// </summary>
public record ClientRegistrationResponseDTO : ClientMetadataDocument
{
    /// <summary>Creates a registration response.</summary>
    public ClientRegistrationResponseDTO()
    {
    }

    /// <summary>Creates a registration response from mapped client metadata.</summary>
    public ClientRegistrationResponseDTO(ClientMetadataDocument metadata) : base(metadata)
    {
    }


    /// <summary>
    /// The client identifier issued by the authorization server.
    /// </summary>
    [JsonPropertyName("client_id")]
    public required string ClientId { get; init; }

    /// <summary>
    /// The client secret issued during registration, if applicable.
    /// </summary>
    [JsonPropertyName(Constants.ClientMetadata.ClientSecret)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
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
    [JsonPropertyName(Constants.ClientMetadata.ClientSecretExpiresAt)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ClientSecretExpiresAt { get; init; }

    /// <inheritdoc />
    [JsonPropertyName(Constants.ClientMetadata.JsonWebKeySetUri)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public override string? JsonWebKeySetUri
    {
        get => base.JsonWebKeySetUri;
        set => base.JsonWebKeySetUri = value;
    }

    /// <inheritdoc />
    [JsonPropertyName(Constants.ClientMetadata.JsonWebKeySet)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public override JsonElement? JsonWebKeySet
    {
        get => base.JsonWebKeySet;
        set => base.JsonWebKeySet = value;
    }

    /// <summary>
    /// The access token issued to manage the client registration.
    /// </summary>
    [JsonPropertyName(Constants.ClientMetadata.RegistrationAccessToken)]
    public string? RegistrationAccessToken { get; init; }

    /// <summary>
    /// The URI where the client can retrieve its registration information.
    /// </summary>
    [JsonPropertyName(Constants.ClientMetadata.RegistrationClientUri)]
    public string? RegistrationClientUri { get; init; }

    /// <summary>The original software statement used to register the client.</summary>
    [JsonPropertyName(Constants.ClientMetadata.SoftwareStatement)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public override string? SoftwareStatement { get; set; }

    /// <inheritdoc />
    [JsonPropertyName("pairwise_subject_salt")]
    [JsonIgnore]
    public override string? PairwiseSubjectSalt { get; set; }

    /// <summary>Additional metadata exposed through the original response property.</summary>
    [JsonIgnore]
    public Dictionary<string, JsonElement> AdditionalData
    {
        get => AdditionalMetadata ??= new();
        init => AdditionalMetadata = value;
    }
}

