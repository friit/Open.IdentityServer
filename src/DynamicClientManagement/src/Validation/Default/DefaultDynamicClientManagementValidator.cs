// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Validation.Models;
using Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;
using Open.IdentityServer.Models;

namespace Open.IdentityServer.DynamicClientManagement.Validation.Default;

/// <summary>
/// Validates parsed dynamic client registration requests.
/// </summary>
public class DefaultDynamicClientManagementValidator : IDynamicClientManagementValidator
{
    private readonly IOptions<DynamicClientManagementOptions> _options;
    private readonly ISoftwareStatementValidator _softwareStatementValidator;
    private readonly IDynamicClientManagementTokenStore _tokenStore;
    private readonly ILogger<IDynamicClientManagementValidator> _logger;
    
    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultDynamicClientManagementValidator"/> class.
    /// </summary>
    /// <param name="options">The dynamic client management options.</param>
    /// <param name="softwareStatementValidator">Validates supplied software statements.</param>
    /// <param name="tokenStore">Looks up registration access tokens.</param>
    /// <param name="logger">The logger used to write diagnostic messages.</param>
    public DefaultDynamicClientManagementValidator(
        IOptions<DynamicClientManagementOptions> options,
        ISoftwareStatementValidator softwareStatementValidator,
        IDynamicClientManagementTokenStore tokenStore,
        ILogger<IDynamicClientManagementValidator> logger)
    {
        _options = options;
        _softwareStatementValidator = softwareStatementValidator;
        _tokenStore = tokenStore;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<RegistrationRequestValidationResult> ValidateRegisterRequestAsync(
        RegistrationRequestParseResult parseResult,
        CancellationToken cancellationToken = default)
    {
        _logger.LogTrace("Validating Dynamic Client Management Request");

        cancellationToken.ThrowIfCancellationRequested();

        var grantTypes = parseResult.RequestDto.GrantTypes ?? [GrantType.AuthorizationCode];
        var validationResult = new RegistrationRequestValidationResult(
            CopySupportedMetadata(parseResult.RequestDto, grantTypes));

        ValidateServerControlledMetadata(parseResult.RequestDto, validationResult);
        ValidateUnsupportedMetadata(parseResult.RequestDto, validationResult);
        ValidateGrantTypes(grantTypes, parseResult.RequestDto.TokenEndpointAuthMethod, validationResult);
        ValidateRedirectUris(parseResult.RequestDto.RedirectUris, grantTypes, validationResult);
        ValidateJsonWebKey(parseResult.RequestDto, validationResult);
        ValidateDescriptiveUris(validationResult.RequestDto, validationResult);
        ValidateInitiateLoginUri(parseResult.RequestDto, validationResult);
        ValidateSectorIdentifierUri(parseResult.RequestDto, validationResult);
        ValidatePostLogoutRedirectUris(parseResult.RequestDto, validationResult);
        ValidateFrontChannelLogoutUri(parseResult.RequestDto, validationResult);
        ValidateBackChannelLogoutUri(parseResult.RequestDto, validationResult);
        ValidateDefaultMaxAge(parseResult.RequestDto, validationResult);

        await ValidateSoftwareStatementAsync(parseResult, validationResult, cancellationToken);

        if (validationResult.IsError)
        {
            _logger.LogError("Dynamic Client Management Request validation failed with errors: {errors}",
                string.Join(",\n ", validationResult.Errors.Select(error => error.ToMessage()))
            );
        }

        return validationResult;
    }

    /// <inheritdoc />
    public async Task<bool> ValidateTokenAsync(
        string clientId, string token, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(token))
        {
            return false;
        }

        var tokenHash = RegistrationAccessTokenHash.Compute(token);
        if (tokenHash is null)
        {
            return false;
        }

        var storedToken = await _tokenStore.FindAsync(clientId, tokenHash, cancellationToken);
        return storedToken is not null &&
               storedToken.RevokedAt is null &&
               (storedToken.ExpiresAt is null || storedToken.ExpiresAt > DateTimeOffset.UtcNow);
    }

    private void ValidateUnsupportedMetadata(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        foreach (var unsupportedMetadataField in GetUnsupportedMetadata(requestDto))
        {
            validationResult.AddError(new UnsupportedMetadataFieldError(unsupportedMetadataField));
        }
    }

    private static void ValidateGrantTypes(
        string[] grantTypes, string? tokenEndpointAuthMethod, RegistrationRequestValidationResult validationResult)
    {
        if (grantTypes.Length == 0)
        {
            validationResult.AddError(new GrantTypesRequiredError());
            return;
        }

        if (grantTypes.Any(grant => string.IsNullOrWhiteSpace(grant) || grant.Any(char.IsWhiteSpace)))
        {
            validationResult.AddError(new InvalidGrantTypesError(
                "grant_types must contain non-empty values without whitespace."));
            return;
        }

        try
        {
            Client.ValidateGrantTypes(grantTypes);
        }
        catch (InvalidOperationException exception)
        {
            validationResult.AddError(new InvalidGrantTypesError(exception.Message));
            return;
        }

        if (tokenEndpointAuthMethod == Constants.TokenEndpointAuthMethod.None && grantTypes.Contains(GrantType.ClientCredentials))
        {
            validationResult.AddError(new InvalidGrantTypesError("client_credentials requires client authentication."));
        }

        // Registered clients cannot receive access tokens through the browser.
        if (grantTypes.Contains(GrantType.Implicit))
        {
            validationResult.AddError(new InvalidGrantTypesError("The implicit grant requires the token response type, which is unavailable for dynamic registration."));
        }
    }

    private void ValidateRedirectUris(
        string[]? redirectUris, string[] grantTypes, RegistrationRequestValidationResult validationResult)
    {
        if (redirectUris is not { Length: > 0 })
        {
            if (grantTypes.Any(grant => grant is GrantType.AuthorizationCode or GrantType.Implicit or GrantType.Hybrid))
            {
                validationResult.AddError(new RedirectUrisRequiredError());
            }

            return;
        }
        
        foreach (var uri in redirectUris)
        {
            ValidateUri(uri, "RedirectUri", validationResult, isRegistrationRedirectUri: true);
        }
    }

    private void ValidatePostLogoutRedirectUris(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        if (requestDto.PostLogoutRedirectUris == null || !requestDto.PostLogoutRedirectUris.Any())
        {
            return;
        }

        foreach (var uri in requestDto.PostLogoutRedirectUris)
        {
            ValidateUri(uri, "PostLogoutRedirectUri", validationResult);
        }
    }

    private void ValidateJsonWebKey(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        if (requestDto.JsonWebKeySetUri is not null)
        {
            validationResult.AddError(requestDto.JsonWebKeySet is not null
                ? new JsonWebKeySetDisallowedError()
                : new UnsupportedMetadataFieldError(Constants.ClientMetadata.JsonWebKeySetUri));
            return;
        }
        
        var usesPrivateKeyJwt = requestDto.TokenEndpointAuthMethod == Constants.TokenEndpointAuthMethod.PrivateKeyJwt;
        if (requestDto.JsonWebKeySet is { } keySet)
        {
            if (!usesPrivateKeyJwt)
            {
                validationResult.AddError(new JsonWebKeySetRequiresPrivateKeyJwtError());
            }
            else if (!RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: true))
            {
                validationResult.AddError(new InvalidJsonWebKeySetError(RequiresSigningKey: true));
            }

            return;
        }

        if (usesPrivateKeyJwt)
        {
            validationResult.AddError(new JsonWebKeySetRequiredError());
        }
    }

    private static void ValidateDescriptiveUris(RegisterRequestDTO request, RegistrationRequestValidationResult result)
    {
        ValidateWebUri("client_uri", request.ClientUri);
        ValidateWebUri("logo_uri", request.LogoUri);
        ValidateWebUri("policy_uri", request.PolicyUri);
        ValidateWebUri("tos_uri", request.TermsOfServiceUri);

        foreach (var (name, value) in request.AdditionalMetadata ?? [])
        {
            if (IsLocalizedMetadata(name) && !name.StartsWith("client_name#", StringComparison.Ordinal))
            {
                ValidateWebUri(name, value.GetString());
            }
        }

        void ValidateWebUri(string name, string? value)
        {
            if (value is not null && (!Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
                uri.Scheme is not ("http" or "https") || !uri.IsWellFormedOriginalString()))
            {
                result.AddError(new UriMustBeWebUrlError(name));
            }
        }
    }

    private void ValidateInitiateLoginUri(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        if (string.IsNullOrWhiteSpace(requestDto.InitiateLoginUri))
        {
            return;
        }

        ValidateUri(requestDto.InitiateLoginUri, "InitiateLoginUri", validationResult);
    }

    private void ValidateSectorIdentifierUri(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        if (string.IsNullOrWhiteSpace(requestDto.SectorIdentifierUri))
        {
            return;
        }

        ValidateUri(requestDto.SectorIdentifierUri, "SectorIdentifierUri", validationResult);
    }

    private void ValidateFrontChannelLogoutUri(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        if (requestDto.FrontChannelLogoutSessionRequired == true && string.IsNullOrWhiteSpace(requestDto.FrontChannelLogoutUri))
        {
            validationResult.AddError(new FrontChannelLogoutUriRequiredError());
            return;
        }

        if (string.IsNullOrWhiteSpace(requestDto.FrontChannelLogoutUri))
        {
            return;
        }

        ValidateUri(requestDto.FrontChannelLogoutUri, "FrontChannelLogoutUri", validationResult);
    }

    private void ValidateBackChannelLogoutUri(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        if (requestDto.BackChannelLogoutSessionRequired == true && string.IsNullOrWhiteSpace(requestDto.BackChannelLogoutUri))
        {
            validationResult.AddError(new BackChannelLogoutUriRequiredError());
            return;
        }

        if (string.IsNullOrWhiteSpace(requestDto.BackChannelLogoutUri))
        {
            return;
        }

        ValidateUri(requestDto.BackChannelLogoutUri, "BackChannelLogoutUri", validationResult);
    }

    private void ValidateDefaultMaxAge(RegisterRequestDTO requestDto, RegistrationRequestValidationResult validationResult)
    {
        if (requestDto.DefaultMaxAge is < 0)
        {
            validationResult.AddError(new DefaultMaxAgeInvalidError());
        }
    }

    private RegisterRequestDTO CopySupportedMetadata(RegisterRequestDTO request, string[] grantTypes) => new()
    {
        RedirectUris = request.RedirectUris,
        TokenEndpointAuthMethod = request.TokenEndpointAuthMethod,
        GrantTypes = grantTypes,
        ClientName = request.ClientName,
        ClientUri = request.ClientUri,
        LogoUri = request.LogoUri,
        Scope = request.Scope,
        Contacts = request.Contacts,
        TermsOfServiceUri = request.TermsOfServiceUri,
        PolicyUri = request.PolicyUri,
        JsonWebKeySet = request.JsonWebKeySet,
        SoftwareId = request.SoftwareId,
        SoftwareVersion = request.SoftwareVersion,
        SoftwareStatement = request.SoftwareStatement,
        DefaultMaxAge = request.DefaultMaxAge,
        InitiateLoginUri = request.InitiateLoginUri,
        FrontChannelLogoutUri = request.FrontChannelLogoutUri,
        FrontChannelLogoutSessionRequired = request.FrontChannelLogoutSessionRequired,
        BackChannelLogoutUri = request.BackChannelLogoutUri,
        BackChannelLogoutSessionRequired = request.BackChannelLogoutSessionRequired,
        PostLogoutRedirectUris = request.PostLogoutRedirectUris,
        AdditionalMetadata = request.AdditionalMetadata
            ?.Where(property => IsLocalizedMetadata(property.Key)
                ? property.Value.ValueKind == JsonValueKind.String
                : property.Value.ValueKind != JsonValueKind.Null && _options.Value.AllowedAdditionalMetadataFields.Contains(property.Key))
            .ToDictionary(property => property.Key, property => property.Value, StringComparer.Ordinal)
    };

    private static bool IsLocalizedMetadata(string name)
    {
        var separator = name.IndexOf('#');
        return separator > 0 && separator < name.Length - 1 &&
               (name[..separator] is "client_name" or "client_uri" or "logo_uri" or "policy_uri" or "tos_uri");
    }

    private static void ValidateServerControlledMetadata(
        RegisterRequestDTO request, RegistrationRequestValidationResult validationResult)
    {
        var fields = new (string Name, bool IsPresent)[]
        {
            ("enabled", request.Enabled is not null),
            ("require_consent", request.RequireConsent is not null),
            ("allow_remember_consent", request.AllowRememberConsent is not null),
            ("require_pkce", request.RequirePkce is not null),
            ("require_request_object", request.RequireRequestObject is not null),
            ("always_include_user_claims_in_id_token", request.AlwaysIncludeUserClaimsInIdToken is not null),
            ("identity_token_lifetime", request.IdentityTokenLifetime is not null),
            ("access_token_lifetime", request.AccessTokenLifetime is not null),
            ("authorization_code_lifetime", request.AuthorizationCodeLifetime is not null),
            ("absolute_refresh_token_lifetime", request.AbsoluteRefreshTokenLifetime is not null),
            ("sliding_refresh_token_lifetime", request.SlidingRefreshTokenLifetime is not null),
            ("consent_lifetime", request.ConsentLifetime is not null),
            ("refresh_token_usage", request.RefreshTokenUsage is not null),
            ("update_access_token_claims_on_refresh", request.UpdateAccessTokenClaimsOnRefresh is not null),
            ("refresh_token_expiration", request.RefreshTokenExpiration is not null),
            ("access_token_type", request.AccessTokenType is not null),
            ("enable_local_login", request.EnableLocalLogin is not null),
            ("identity_provider_restrictions", request.IdentityProviderRestrictions is not null),
            ("include_jwt_id", request.IncludeJwtId is not null),
            ("client_claims", request.ClientClaims is not null),
            ("client_claims_prefix", request.ClientClaimsPrefix is not null),
            ("pairwise_subject_salt", request.PairwiseSubjectSalt is not null),
            ("user_sso_lifetime", request.UserSsoLifetime is not null),
            ("user_code_type", request.UserCodeType is not null),
            ("device_code_lifetime", request.DeviceCodeLifetime is not null),
            ("allowed_cors_origins", request.AllowedCorsOrigins is not null),
            ("allow_access_tokens_via_browser", request.AllowAccessTokensViaBrowser is not null),
            ("client_id", false),
            (Constants.ClientMetadata.ClientSecret, false),
            ("client_id_issued_at", false),
            (Constants.ClientMetadata.ClientSecretExpiresAt, false),
            (Constants.ClientMetadata.RegistrationAccessToken, false),
            (Constants.ClientMetadata.RegistrationClientUri, false),
            ("dcm_token_hash", false),
        };
        var extensionFields = new HashSet<string>(
            request.AdditionalMetadata?.Keys ?? Enumerable.Empty<string>(), StringComparer.OrdinalIgnoreCase);

        foreach (var (name, isPresent) in fields)
        {
            if (isPresent || extensionFields.Contains(name))
            {
                validationResult.AddError(new ServerControlledMetadataFieldError(name));
            }
        }
    }

    private async Task ValidateSoftwareStatementAsync(
        RegistrationRequestParseResult parseResult,
        RegistrationRequestValidationResult validationResult,
        CancellationToken cancellationToken)
    {
        if (_options.Value.RequireSoftwareStatement && parseResult.SoftwareStatement is null)
        {
            validationResult.AddError(new SoftwareStatementRequiredError());
            return;
        }

        if (parseResult.SoftwareStatement is null)
        {
            return;
        }

        var softwareStatementValidationResult = await _softwareStatementValidator.ValidateAsync(
            parseResult.SoftwareStatement,
            cancellationToken
        );

        if (softwareStatementValidationResult.IsError)
        {
            validationResult.AddError(softwareStatementValidationResult.Error!);
        }
    }
    
    private void ValidateUri(
        string uri,
        string uriName,
        RegistrationRequestValidationResult validationResult,
        bool isRegistrationRedirectUri = false)
    {
        ClientMetadataValidationError? error = null;
        if (!Uri.TryCreate(uri, UriKind.Absolute, out Uri? result))
        {
            error = new UriMustBeAbsoluteError(uriName, uri);
        }
        else if (result.Scheme != Uri.UriSchemeHttps)
        {
            error = new UriMustUseHttpsError(uriName, uri);
        }
        else if (!string.IsNullOrEmpty(result.Fragment))
        {
            error = new UriMustNotContainFragmentError(uriName, uri);
        }

        if (error is not null)
        {
            validationResult.AddError(isRegistrationRedirectUri
                ? error with { Error = Constants.RegisterErrors.InvalidRedirectUri }
                : error);
        }
    }
    
    /// <summary>
    /// Metadata fields that are not supported by Open.IdentityServer from the Dynamic Client Management specification.
    /// Override this property to add or move unsupported metadata fields.
    /// </summary>
    protected virtual (string Name, Func<RegisterRequestDTO, bool> IsPresent)[] UnsupportedMetadataRules =>
    [
        ("application_type", r => r.ApplicationType is not null),
        ("sector_identifier_uri", r => r.SectorIdentifierUri is not null),
        ("require_auth_time", r => r.RequireAuthTime.HasValue),
        ("default_acr_values", r => r.DefaultAcrValues is not null),
        ("subject_type", r => r.SubjectType is not null),
        ("response_types", r => r.ResponseTypes is not null),
        ("request_uris", r => r.RequestUris is not null),
        ("token_endpoint_auth_signing_alg", r => r.TokenEndpointAuthSigningAlgorithm is not null),
        ("request_object_encryption", r => r.RequestObjectEncryption is not null),
        ("request_object_encryption_alg", r => r.RequestObjectEncryptionAlgorithm is not null),
        ("request_object_signing_alg", r => r.RequestObjectSigningAlgorithm is not null),
        ("userinfo_encrypted_response_enc", r => r.UserInfoEncryptedResponseEncryption is not null),
        ("userinfo_encrypted_response_alg", r => r.UserInfoEncryptedResponseAlgorithm is not null),
        ("userinfo_signed_response_alg", r => r.UserInfoSignedResponseAlgorithm is not null),
        ("id_token_encrypted_response_enc", r => r.IdTokenEncryptedResponseEncryption is not null),
        ("id_token_encrypted_response_alg", r => r.IdTokenEncryptedResponseAlgorithm is not null),
        ("id_token_signed_response_alg", r => r.IdTokenSignedResponseAlgorithm is not null),
    ];
    
    private IReadOnlyList<string> GetUnsupportedMetadata(RegisterRequestDTO requestDto) =>
        UnsupportedMetadataRules
            .Where(r => r.IsPresent(requestDto))
            .Select(r => r.Name)
            .ToList();

}
