using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.Models;
using Open.IdentityServer.Storage.Services;


namespace Open.IdentityServer.DynamicClientManagement.Generators.Default;

public class DynamicClientManagementResponseGenerator : IDynamicClientManagementResponseGenerator
{
    private const string SharedSecretType = "SharedSecret";

    private static readonly HashSet<string> ProtectedMetadataNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "pairwise_subject_salt",
        Constants.ClientMetadata.JsonWebKeySet,
        Constants.ClientMetadata.JsonWebKeySetUri,
        Constants.ClientMetadata.SoftwareStatement,
        Constants.ClientMetadata.ClientSecret,
        Constants.ClientMetadata.ClientSecretExpiresAt
    };

    private readonly IMapClientMetadataDocumentToClient _metadataMapper;

    public DynamicClientManagementResponseGenerator()
        : this(new DefaultClientMetadataMapper())
    {
    }

    public DynamicClientManagementResponseGenerator(IMapClientMetadataDocumentToClient metadataMapper)
    {
        _metadataMapper = metadataMapper;
    }

    public Task<ClientReadResponseDTO> GenerateGetResponseAsync(Client client, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(new ClientReadResponseDTO(_metadataMapper.Map(client))
        {
            ClientId = client.ClientId,
            ClientIdIssuedAt = new ClientPropertyAccessor(client).ClientIdIssuedAt?.ToUnixTimeSeconds(),
            ClientSecretExpiresAt = GetSharedSecretExpiration(client)
        });
    }

    private static long? GetSharedSecretExpiration(Client client)
    {
        long? latestExpiration = null;
        foreach (var secret in client.ClientSecrets ?? [])
        {
            if (secret.Type != SharedSecretType)
            {
                continue;
            }

            if (secret.Expiration is not { } expiration)
            {
                return 0;
            }

            // Database providers can return UTC timestamps without a DateTime kind.
            var utcExpiration = expiration.Kind == DateTimeKind.Unspecified
                ? DateTime.SpecifyKind(expiration, DateTimeKind.Utc)
                : expiration.ToUniversalTime();
            var seconds = new DateTimeOffset(utcExpiration).ToUnixTimeSeconds();
            latestExpiration = latestExpiration.HasValue ? Math.Max(latestExpiration.Value, seconds) : seconds;
        }

        return latestExpiration;

    }

    public Task<ClientRegistrationResponseDTO> GenerateRegisterResponseAsync(DynamicClientManagementClientResult registrationClientResult, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
    
        var metadata = _metadataMapper.Map(registrationClientResult.Client);
        var keySetUri = string.IsNullOrWhiteSpace(metadata.JsonWebKeySetUri) ? null : metadata.JsonWebKeySetUri;
        return Task.FromResult(new ClientRegistrationResponseDTO(metadata)
        {
            ClientId = registrationClientResult.Client.ClientId,
            ClientSecret = registrationClientResult.ClientSecret,
            ClientIdIssuedAt = registrationClientResult.ClientIdIssuedAt.ToUnixTimeSeconds(),
            ClientSecretExpiresAt = registrationClientResult.ClientSecret is null
                ? null
                : registrationClientResult.ClientSecretExpiresAt?.ToUnixTimeSeconds(),
            RegistrationAccessToken = registrationClientResult.RegistrationAccessToken,
            RegistrationClientUri = registrationClientResult.RegistrationClientUri,
            SoftwareStatement = registrationClientResult.AppliedSoftwareStatement,
            ResponseTypes = metadata.ResponseTypes ?? GetRegisteredResponseTypes(registrationClientResult.Client),
            JsonWebKeySetUri = keySetUri,
            JsonWebKeySet = keySetUri is null && metadata.JsonWebKeySet is { } keySet
                ? DefaultClientMetadataMapper.GetPublicJsonWebKeySet(keySet)
                : null,
            AdditionalMetadata = metadata.AdditionalMetadata
                ?.Where(property => !ProtectedMetadataNames.Contains(property.Key))
                .ToDictionary(property => property.Key, property => property.Value, StringComparer.Ordinal)
        });
    }

    /// <inheritdoc />
    public Task<ClientReadResponseDTO> GenerateUpdateResponseAsync(Client client, CancellationToken cancellationToken = default) =>
        throw new NotImplementedException();

    private static string[] GetRegisteredResponseTypes(Client client)
    {
        var grantTypes = client.AllowedGrantTypes;
        if (grantTypes.Contains(GrantType.AuthorizationCode))
        {
            return ["code"];
        }

        if (grantTypes.Contains(GrantType.Hybrid))
        {
            return client.AllowAccessTokensViaBrowser ? ["code id_token", "code token", "code id_token token"] : ["code id_token"];
        }

        if (grantTypes.Contains(GrantType.Implicit))
        {
            return client.AllowAccessTokensViaBrowser ? ["id_token", "token", "id_token token"] : ["id_token"];
        }

        return [];
    }
}

