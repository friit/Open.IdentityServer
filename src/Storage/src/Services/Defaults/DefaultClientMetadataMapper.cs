// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using Open.IdentityServer.Models;
using Open.IdentityServer.Storage.Models;

namespace Open.IdentityServer.Storage.Services;
#nullable  enable

/// <summary>
/// Default mapper between client metadata documents and IdentityServer clients.
/// </summary>
public class DefaultClientMetadataMapper : IMapClientMetadataDocumentToClient
{
    private const string JsonWebKeySecretType = "JWK";

    // Use reflection to get the reserved metadata names from the ClientMetadataDocument to respect any additions 
    // or json attribute changes and avoid hardcoding them here.
    private static readonly HashSet<string> ReservedMetadataNames = new(
        typeof(ClientMetadataDocument).GetProperties()
            .Select(property => property.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name)
            .OfType<string>()
            .Concat(["client_id", "client_secret", "client_secret_expires_at", "client_id_issued_at",
                "registration_access_token", "registration_client_uri", "dcm_token_hash"]),
        StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> PublicJwkMembers = new(StringComparer.Ordinal)
    {
        "kty", "use", "key_ops", "alg", "kid", "x5u", "x5c", "x5t", "x5t#S256",
        "n", "e", "crv", "x", "y"
    };
    
    /// <summary>
    /// Default implementation of map from Client Metadata Document to Client
    /// </summary>
    /// <param name="document">Client Metadata Document</param>
    /// <returns>Client</returns>
    public Client Map(ClientMetadataDocument document)
    {
        
        var tokenEndpointAuthMethod = document.TokenEndpointAuthMethod ?? "client_secret_basic";
        
         // Defaults to authorization_code if not specified according to the spec.
        var grantTypes = document.GrantTypes ?? [GrantType.AuthorizationCode];

        var scopes = document.Scope?.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        
        var client = new Client()
        {
            ClientName = document.ClientName,
            ClientUri = document.ClientUri,
            LogoUri = document.LogoUri,
            RedirectUris = document.RedirectUris,
            PostLogoutRedirectUris = document.PostLogoutRedirectUris,
            AllowedGrantTypes = grantTypes,
            AllowedScopes = scopes,
            RequireClientSecret = tokenEndpointAuthMethod != "none",
            ClientSecrets = CreateClientSecrets(document, tokenEndpointAuthMethod),
            RequirePkce = grantTypes.Contains(GrantType.AuthorizationCode),
            AllowOfflineAccess = scopes?.Contains("offline_access") == true || grantTypes.Contains("refresh_token"),
            FrontChannelLogoutUri = document.FrontChannelLogoutUri,
            BackChannelLogoutUri = document.BackChannelLogoutUri,
            UserSsoLifetime = document.UserSsoLifetime ?? document.DefaultMaxAge,
            InitiateLoginUri = document.InitiateLoginUri,
            Claims = document.ClientClaims?
                .Select(claim => new ClientClaim(claim.Key, claim.Value.ToString()))
                .ToList()
        };

        ApplyOpenIdentityServerParameters(document, client);

        ApplyClientMetadataProperties(document, client, tokenEndpointAuthMethod);

        return client;
    }

    /// <inheritdoc />
    public ClientMetadataDocument Map(Client client)
    {
        var properties = new ClientPropertyAccessor(client);
        var jwkSecrets = client.ClientSecrets?.Where(secret => secret.Type == JsonWebKeySecretType) ?? [];

        return new ClientMetadataDocument
        {
            ClientName = client.ClientName,
            ClientUri = client.ClientUri,
            LogoUri = client.LogoUri,
            RedirectUris = client.RedirectUris?.ToArray(),
            PostLogoutRedirectUris = client.PostLogoutRedirectUris?.ToArray(),
            GrantTypes = client.AllowedGrantTypes?.ToArray(),
            Scope = client.AllowedScopes is { Count: > 0 } ? string.Join(" ", client.AllowedScopes) : null,
            TokenEndpointAuthMethod = NullIfEmpty(properties.TokenEndpointAuthMethod)
                ?? GetTokenEndpointAuthMethod(client, jwkSecrets),
            JsonWebKeySet = GetPublicJsonWebKeySet(jwkSecrets.Select(secret => JsonSerializer.Deserialize<JsonElement>(secret.Value))),
            Contacts = properties.Contacts is { Length: > 0 } contacts ? contacts : null,
            PolicyUri = NullIfEmpty(properties.PolicyUri),
            TermsOfServiceUri = NullIfEmpty(properties.TermsOfService),
            SoftwareId = NullIfEmpty(properties.SoftwareId),
            SoftwareVersion = NullIfEmpty(properties.SoftwareVersion),
            InitiateLoginUri = client.InitiateLoginUri,
            FrontChannelLogoutUri = client.FrontChannelLogoutUri,
            FrontChannelLogoutSessionRequired = client.FrontChannelLogoutSessionRequired,
            BackChannelLogoutUri = client.BackChannelLogoutUri,
            BackChannelLogoutSessionRequired = client.BackChannelLogoutSessionRequired,
            Enabled = client.Enabled,
            RequireConsent = client.RequireConsent,
            AllowRememberConsent = client.AllowRememberConsent,
            RequirePkce = client.RequirePkce,
            RequireRequestObject = client.RequireRequestObject,
            AlwaysIncludeUserClaimsInIdToken = client.AlwaysIncludeUserClaimsInIdToken,
            IdentityTokenLifetime = client.IdentityTokenLifetime,
            AccessTokenLifetime = client.AccessTokenLifetime,
            AuthorizationCodeLifetime = client.AuthorizationCodeLifetime,
            AbsoluteRefreshTokenLifetime = client.AbsoluteRefreshTokenLifetime,
            SlidingRefreshTokenLifetime = client.SlidingRefreshTokenLifetime,
            ConsentLifetime = client.ConsentLifetime,
            RefreshTokenUsage = client.RefreshTokenUsage.ToString(),
            UpdateAccessTokenClaimsOnRefresh = client.UpdateAccessTokenClaimsOnRefresh,
            RefreshTokenExpiration = client.RefreshTokenExpiration.ToString(),
            AccessTokenType = client.AccessTokenType.ToString(),
            EnableLocalLogin = client.EnableLocalLogin,
            IdentityProviderRestrictions = client.IdentityProviderRestrictions?.ToArray(),
            IncludeJwtId = client.IncludeJwtId,
            ClientClaims = client.Claims?
                .GroupBy(claim => claim.Type, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => JsonSerializer.SerializeToElement(group.Last().Value),
                    StringComparer.Ordinal),
            ClientClaimsPrefix = client.ClientClaimsPrefix,
            UserSsoLifetime = client.UserSsoLifetime,
            UserCodeType = client.UserCodeType,
            DeviceCodeLifetime = client.DeviceCodeLifetime,
            AllowedCorsOrigins = client.AllowedCorsOrigins?.ToArray(),
            AllowAccessTokensViaBrowser = client.AllowAccessTokensViaBrowser,
            AdditionalMetadata = ReadAdditionalMetadata(properties)
        };
    }

    private static string GetTokenEndpointAuthMethod(Client client, IEnumerable<Secret> jwkSecrets)
    {
        if (!client.RequireClientSecret)
        {
            return "none";
        }

        return jwkSecrets.Any() ? "private_key_jwt" : "client_secret_basic";
    }

    private static string? NullIfEmpty(string value) => value.Length == 0 ? null : value;

    private static Dictionary<string, JsonElement>? ReadAdditionalMetadata(ClientPropertyAccessor properties)
    {
        var metadata = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var (name, value) in properties.GetAdditionalMetadata())
        {
            if (!ReservedMetadataNames.Contains(name))
            {
                try
                {
                    metadata[name] = JsonSerializer.Deserialize<JsonElement>(value);
                }
                catch (JsonException ex)
                {
                    throw new InvalidOperationException($"Client property '{name}' must contain valid JSON metadata.", ex);
                }
            }
        }

        return metadata.Count == 0 ? null : metadata;
    }

    /// <summary>Projects an inline JSON Web Key Set to its public key fields.</summary>
    /// <param name="keySet">The JSON Web Key Set to project.</param>
    /// <returns>The public key set, or <see langword="null"/> when it has no supported public keys.</returns>
    public static JsonElement? GetPublicJsonWebKeySet(JsonElement keySet) =>
        GetPublicJsonWebKeySet(ReadKeys(keySet));

    /// <summary>
    /// Builds the client metadata JWKS from stored RSA, EC, and OKP keys.
    /// Copies only allowlisted public fields, omitting private key parameters and symmetric keys.
    /// </summary>
    /// <param name="keys">JSON Web Keys from registered metadata or stored client secrets.</param>
    /// <returns>A JSON object with a <c>keys</c> array, or <see langword="null"/> if no supported keys remain.</returns>
    private static JsonElement? GetPublicJsonWebKeySet(IEnumerable<JsonElement> keys)
    {
        var publicKeys = keys
            .Where(key => key.ValueKind == JsonValueKind.Object &&
                          key.TryGetProperty("kty", out var type) &&
                          type.ValueKind == JsonValueKind.String &&
                          type.GetString() is "RSA" or "EC" or "OKP")
            .Select(key => key.EnumerateObject()
                .Where(member => PublicJwkMembers.Contains(member.Name))
                .GroupBy(member => member.Name, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.Last().Value, StringComparer.Ordinal))
            .ToArray();

        return publicKeys.Length == 0 ? null : JsonSerializer.SerializeToElement(new { keys = publicKeys });
    }

    private static IEnumerable<JsonElement> ReadKeys(JsonElement keySet) =>
        keySet.ValueKind == JsonValueKind.Object &&
        keySet.TryGetProperty("keys", out var keys) &&
        keys.ValueKind == JsonValueKind.Array
            ? keys.EnumerateArray()
            : [];

    private static void ApplyClientMetadataProperties(
        ClientMetadataDocument document, Client client, string tokenEndpointAuthMethod)
    {
        var properties = new ClientPropertyAccessor(client);
        properties.TokenEndpointAuthMethod = tokenEndpointAuthMethod;

        if (document.Contacts != null)
        {
            properties.Contacts = document.Contacts;
        }

        if(document.PolicyUri != null)
        {
            properties.PolicyUri = document.PolicyUri;
        }
        
        if(document.SoftwareId != null)
        {
            properties.SoftwareId = document.SoftwareId;
        }
        
        if(document.SoftwareVersion != null)
        {
            properties.SoftwareVersion = document.SoftwareVersion;
        }
        
        if(document.TermsOfServiceUri != null)
        {
            properties.TermsOfService = document.TermsOfServiceUri;
        }

        foreach (var metadata in document.AdditionalMetadata ?? [])
        {
            properties.SetAdditionalMetadata(metadata.Key, metadata.Value.GetRawText());
        }
    }

    /// <summary>
    /// Creates the client secrets from data included in the metadata document
    /// currently this is only for private_key_jwt
    /// </summary>
    /// <param name="requestDto">the metadata document describing the client</param>
    /// <param name="tokenEndpointAuthMethod">How client authentication is performed</param>
    /// <returns>A collection of client secrets</returns>
    /// <exception cref="InvalidClientMetadataDocumentException"></exception>
    protected virtual ICollection<Secret> CreateClientSecrets(
        ClientMetadataDocument requestDto,
        string tokenEndpointAuthMethod)
    {
        return tokenEndpointAuthMethod switch
        {
            "none" => [],
            "client_secret_basic" or "client_secret_post"  => [],
            "private_key_jwt" => CreateJwkSecrets(requestDto),
            _ => throw new InvalidClientMetadataDocumentException(
                $"token_endpoint_auth_method '{tokenEndpointAuthMethod}' is not supported.")
        };
    }
    
    /// <summary>
    /// Generates the Secret values from the jwks material supplied in the metadata document
    /// </summary>
    /// <param name="requestDto">The metadata document containing the key material</param>
    /// <returns>a collection of secrets</returns>
    /// <exception cref="InvalidClientMetadataDocumentException">thrown if endpoint is of the wrong type or no key material supplied</exception>
    protected virtual ICollection<Secret> CreateJwkSecrets(ClientMetadataDocument requestDto)
    {
        if (requestDto.JsonWebKeySet is null || requestDto.JsonWebKeySet.Value.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidClientMetadataDocumentException(
                "jwks must be provided for token_endpoint_auth_method 'private_key_jwt'.");
        }

        if (!requestDto.JsonWebKeySet.Value.TryGetProperty("keys", out var keysElement) ||
            keysElement.ValueKind != JsonValueKind.Array ||
            keysElement.GetArrayLength() == 0)
        {
            throw new InvalidClientMetadataDocumentException(
                "jwks must contain at least one key for token_endpoint_auth_method 'private_key_jwt'.");
        }

        return keysElement.EnumerateArray()
            .Select(key => new Secret
            {
                Type =  JsonWebKeySecretType,
                Value = key.GetRawText()
            })
            .ToList();
    }
    
    private static void ApplyOpenIdentityServerParameters(ClientMetadataDocument document, Client client)
    {
        if (document.Enabled.HasValue)
        {
            client.Enabled = document.Enabled.Value;
        }

        if (document.RequireConsent.HasValue)
        {
            client.RequireConsent = document.RequireConsent.Value;
        }

        if (document.AllowRememberConsent.HasValue)
        {
            client.AllowRememberConsent = document.AllowRememberConsent.Value;
        }

        if (document.RequirePkce.HasValue)
        {
            client.RequirePkce = document.RequirePkce.Value;
        }

        if (document.RequireRequestObject.HasValue)
        {
            client.RequireRequestObject = document.RequireRequestObject.Value;
        }

        if (document.AlwaysIncludeUserClaimsInIdToken.HasValue)
        {
            client.AlwaysIncludeUserClaimsInIdToken = document.AlwaysIncludeUserClaimsInIdToken.Value;
        }

        if (document.IdentityTokenLifetime.HasValue)
        {
            client.IdentityTokenLifetime = document.IdentityTokenLifetime.Value;
        }

        if (document.AccessTokenLifetime.HasValue)
        {
            client.AccessTokenLifetime = document.AccessTokenLifetime.Value;
        }

        if (document.AuthorizationCodeLifetime.HasValue)
        {
            client.AuthorizationCodeLifetime = document.AuthorizationCodeLifetime.Value;
        }

        if (document.AbsoluteRefreshTokenLifetime.HasValue)
        {
            client.AbsoluteRefreshTokenLifetime = document.AbsoluteRefreshTokenLifetime.Value;
        }

        if (document.SlidingRefreshTokenLifetime.HasValue)
        {
            client.SlidingRefreshTokenLifetime = document.SlidingRefreshTokenLifetime.Value;
        }

        if (document.ConsentLifetime.HasValue)
        {
            client.ConsentLifetime = document.ConsentLifetime.Value;
        }

        if (document.RefreshTokenUsage is not null)
        {
            client.RefreshTokenUsage = ParseEnum<TokenUsage>(
                document.RefreshTokenUsage,
                nameof(document.RefreshTokenUsage));
        }

        if (document.UpdateAccessTokenClaimsOnRefresh.HasValue)
        {
            client.UpdateAccessTokenClaimsOnRefresh = document.UpdateAccessTokenClaimsOnRefresh.Value;
        }

        if (document.RefreshTokenExpiration is not null)
        {
            client.RefreshTokenExpiration = ParseEnum<TokenExpiration>(
                document.RefreshTokenExpiration,
                nameof(document.RefreshTokenExpiration));
        }

        if (document.AccessTokenType is not null)
        {
            client.AccessTokenType = ParseEnum<AccessTokenType>(
                document.AccessTokenType,
                nameof(document.AccessTokenType));
        }

        if (document.EnableLocalLogin.HasValue)
        {
            client.EnableLocalLogin = document.EnableLocalLogin.Value;
        }

        if (document.IdentityProviderRestrictions is not null)
        {
            client.IdentityProviderRestrictions = document.IdentityProviderRestrictions;
        }

        if (document.IncludeJwtId.HasValue)
        {
            client.IncludeJwtId = document.IncludeJwtId.Value;
        }

        if (document.ClientClaims is not null)
        {
            client.Claims = document.ClientClaims
                .Select(claim => new ClientClaim(claim.Key, claim.Value.ToString()))
                .ToList();
        }

        if (document.ClientClaimsPrefix is not null)
        {
            client.ClientClaimsPrefix = document.ClientClaimsPrefix;
        }

        if (document.PairwiseSubjectSalt is not null)
        {
            client.PairWiseSubjectSalt = document.PairwiseSubjectSalt;
        }

        if (document.UserSsoLifetime.HasValue)
        {
            client.UserSsoLifetime = document.UserSsoLifetime.Value;
        }

        if (document.UserCodeType is not null)
        {
            client.UserCodeType = document.UserCodeType;
        }

        if (document.DeviceCodeLifetime.HasValue)
        {
            client.DeviceCodeLifetime = document.DeviceCodeLifetime.Value;
        }

        if (document.AllowedCorsOrigins is not null)
        {
            client.AllowedCorsOrigins = document.AllowedCorsOrigins;
        }

        if (document.FrontChannelLogoutSessionRequired.HasValue)
        {
            client.FrontChannelLogoutSessionRequired = document.FrontChannelLogoutSessionRequired.Value;
        }

        if (document.BackChannelLogoutSessionRequired.HasValue)
        {
            client.BackChannelLogoutSessionRequired = document.BackChannelLogoutSessionRequired.Value;
        }

        if (document.AllowAccessTokensViaBrowser.HasValue)
        {
            client.AllowAccessTokensViaBrowser = document.AllowAccessTokensViaBrowser.Value;
        }

    }
    
    private static TEnum ParseEnum<TEnum>(string value, string propertyName)
        where TEnum : struct, Enum
    {
        if (Enum.TryParse(value, ignoreCase: true, out TEnum parsed) ||
            Enum.TryParse(
                value.Replace("_", string.Empty, StringComparison.Ordinal)
                    .Replace("-", string.Empty, StringComparison.Ordinal),
                ignoreCase: true,
                out parsed))
        {
            return parsed;
        }

        throw new InvalidClientMetadataDocumentException(
            $"{propertyName} '{value}' is not a valid {typeof(TEnum).Name} value.");
    }
}
