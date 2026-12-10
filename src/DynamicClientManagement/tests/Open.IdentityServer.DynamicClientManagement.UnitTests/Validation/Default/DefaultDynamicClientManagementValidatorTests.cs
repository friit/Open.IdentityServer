// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser.Models;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Stores.Default;
using Open.IdentityServer.DynamicClientManagement.Validation;
using Open.IdentityServer.DynamicClientManagement.Validation.Default;
using Open.IdentityServer.DynamicClientManagement.Validation.Models;
using Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;
using System.Text.Json;
using Xunit;
using GrantType = Open.IdentityServer.Models.GrantType;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Validation.Default;

public class DefaultDynamicClientManagementValidatorTests
{
    private const string Category = "Default Dynamic Client Management Validator";

    private readonly DynamicClientManagementOptions _options;
    private readonly ISoftwareStatementValidator _softwareStatementValidator;
    private readonly IDynamicClientManagementTokenStore _tokenStore;
    private readonly DefaultDynamicClientManagementValidator _subject;
    

    public DefaultDynamicClientManagementValidatorTests()
    {
        _options = new DynamicClientManagementOptions();
        _softwareStatementValidator = Mock.Of<ISoftwareStatementValidator>();
        _tokenStore = new InMemoryDynamicClientManagementTokenStore();
        _subject = new DefaultDynamicClientManagementValidator(
            Options.Create(_options),
            _softwareStatementValidator,
            _tokenStore,
            NullLogger<IDynamicClientManagementValidator>.Instance);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_token_when_token_matches_stored_hash_should_return_true()
    {
        const string clientId = "client_id";
        var tokenBytes = new byte[] { 1, 2, 3, 4 };
        var token = WebEncoders.Base64UrlEncode(tokenBytes);
        await _tokenStore.StoreAsync(new DynamicClientManagementToken
        {
            ClientId = clientId,
            TokenHash = Convert.ToBase64String(SHA256.HashData(tokenBytes))
        }, TestContext.Current.CancellationToken);

        var result = await _subject.ValidateTokenAsync(clientId, token, TestContext.Current.CancellationToken);

        result.Should().BeTrue();
    }

    [Theory]
    [InlineData("wrong-hash")]
    [InlineData("wrong-client")]
    [InlineData("expired")]
    [InlineData("revoked")]
    [Trait("Category", Category)]
    public async Task validate_token_when_store_has_no_active_match_should_return_false(string reason)
    {
        const string clientId = "client_id";
        var tokenBytes = new byte[] { 1, 2, 3, 4 };
        var token = WebEncoders.Base64UrlEncode(tokenBytes);
        await _tokenStore.StoreAsync(new DynamicClientManagementToken
        {
            ClientId = reason == "wrong-client" ? "other-client" : clientId,
            TokenHash = Convert.ToBase64String(SHA256.HashData(
                reason == "wrong-hash" ? new byte[] { 5, 6, 7, 8 } : tokenBytes)),
            ExpiresAt = reason == "expired" ? DateTimeOffset.UtcNow.AddMinutes(-1) : null,
            RevokedAt = reason == "revoked" ? DateTimeOffset.UtcNow : null
        }, TestContext.Current.CancellationToken);

        var result = await _subject.ValidateTokenAsync(clientId, token, TestContext.Current.CancellationToken);

        result.Should().BeFalse();
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_token_when_token_record_does_not_exist_should_return_false()
    {
        const string clientId = "client_id";

        var result = await _subject.ValidateTokenAsync(clientId, "AQIDBA", TestContext.Current.CancellationToken);

        result.Should().BeFalse();
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_token_when_token_is_not_valid_base64url_should_return_false()
    {
        const string clientId = "client_id";
        var result = await _subject.ValidateTokenAsync(
            clientId, "not a base64url token", TestContext.Current.CancellationToken);

        result.Should().BeFalse();
    }

    [Theory]
    [InlineData(null)]
    [InlineData(GrantType.AuthorizationCode)]
    [InlineData(GrantType.Implicit)]
    [InlineData(GrantType.Hybrid)]
    [Trait("Category", Category)]
    public async Task validate_when_redirect_uris_are_missing_for_a_redirect_flow_should_return_failure(string? grantType)
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.GrantTypes = grantType is null ? null : [grantType];
            r.RedirectUris = null;
        });
        
        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<RedirectUrisRequiredError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_redirect_uri_is_not_absolute_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r => r.RedirectUris = ["not-a-uri"]);

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustBeAbsoluteError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_redirect_uri_is_not_https_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r => r.RedirectUris = ["http://redirect.test/callback"]);

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustUseHttpsError>(result.Errors);
    }
    

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_frontchannel_logout_session_required_is_set_without_uri_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.FrontChannelLogoutSessionRequired = true;
            r.FrontChannelLogoutUri = null;
        });
        
        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<FrontChannelLogoutUriRequiredError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_frontchannel_logout_uri_is_not_absolute_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.FrontChannelLogoutUri = "not-a-uri";
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustBeAbsoluteError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_frontchannel_logout_uri_is_not_https_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.FrontChannelLogoutUri = "http://logout.test/frontchannel";
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustUseHttpsError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_frontchannel_logout_uri_has_fragment_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.FrontChannelLogoutUri = "https://logout.test/frontchannel#fragment";
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustNotContainFragmentError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_jwks_uri_is_set_with_key_set_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.JsonWebKeySetUri = "https://client.test/jwks";
            r.JsonWebKeySet = JsonDocument.Parse("""{"keys":[{"kty":"RSA"}]}""").RootElement.Clone();
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<JsonWebKeySetDisallowedError>(result.Errors);
    }
    
    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_token_endpoint_auth_is_private_key_and_jwks_is_missing_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.TokenEndpointAuthMethod = "private_key_jwt";
            r.JsonWebKeySet = null;
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<JsonWebKeySetRequiredError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_jwks_and_token_endpoint_auth_not_private_key_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.JsonWebKeySet = JsonDocument.Parse("""{"keys":[{"kty":"RSA"}]}""").RootElement.Clone();
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<JsonWebKeySetRequiresPrivateKeyJwtError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_initiate_login_uri_is_not_https_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.InitiateLoginUri = "http://client.test/login";
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustUseHttpsError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_sector_identifier_uri_is_not_absolute_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.SectorIdentifierUri = "not-a-uri";
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustBeAbsoluteError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_backchannel_logout_session_required_is_set_without_uri_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.BackChannelLogoutSessionRequired = true;
            r.BackChannelLogoutUri = null;
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<BackChannelLogoutUriRequiredError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_backchannel_logout_uri_is_not_https_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.BackChannelLogoutUri = "http://logout.test/backchannel";
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustUseHttpsError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_backchannel_logout_uri_has_fragment_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.BackChannelLogoutUri = "https://logout.test/backchannel#fragment";
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustNotContainFragmentError>(result.Errors);
    }
    
    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_post_logout_redirect_uri_is_not_https_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.PostLogoutRedirectUris = ["http://client.test/postlogout"];
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UriMustUseHttpsError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_default_max_age_is_negative_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.DefaultMaxAge = -1;
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<DefaultMaxAgeInvalidError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_lifetime_is_zero_should_return_failure()
    {
        var registerRequest = CreateRegisterRequest(r =>
        {
            r.IdentityTokenLifetime = 0;
            r.AccessTokenLifetime = 0;
            r.AuthorizationCodeLifetime = 0;
            r.AbsoluteRefreshTokenLifetime = 0;
            r.SlidingRefreshTokenLifetime = 0;
            r.ConsentLifetime = 0;
            r.UserSsoLifetime = 0;
            r.DeviceCodeLifetime = 0;
        });

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        result.Errors.Count(error => error is ServerControlledMetadataFieldError).Should().Be(8);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_software_statement_is_required_but_missing_should_return_failure()
    {
        _options.RequireValidSoftwareStatement = true;
        var registerRequest = CreateRegisterRequest();

        var result = await _subject.ValidateRegisterRequestAsync(CreateParseResult(registerRequest), CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<SoftwareStatementRequiredError>(result.Errors);
    }
    
    [Theory]
    [Trait("Category", Category)]
    [MemberData(nameof(GetUnsupportedMetadataCases))]
    public async Task validate_when_request_contains_unsupported_metadata_should_return_failure(
        RegisterRequestDTO requestDto,
        string expectedMetadata)
    {
        var parseResult = CreateParseResult(requestDto);

        var result = await _subject.ValidateRegisterRequestAsync(parseResult, CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<UnsupportedMetadataFieldError>(result.Errors);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_signed_software_statement_is_required_should_call_signature_validator()
    {
        _options.RequireValidSoftwareStatement = true;
        var token = new JwtSecurityToken();
        var registerRequest = CreateRegisterRequest();
        var parseResult = CreateParseResult(registerRequest, token);

        Mock.Get(_softwareStatementValidator)
            .Setup(x => x.ValidateAsync(token, CancellationToken.None))
            .ReturnsAsync(new SoftwareStatementValidationResult(token));

        _ = await _subject.ValidateRegisterRequestAsync(parseResult, CancellationToken.None);

        Mock.Get(_softwareStatementValidator)
            .Verify(x => x.ValidateAsync(token, CancellationToken.None), Times.Once);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_software_statement_is_not_required_but_present_should_call_signature_validator()
    {
        _options.RequireValidSoftwareStatement = false;
        var token = new JwtSecurityToken();
        
        Mock.Get(_softwareStatementValidator)
            .Setup(x => x.ValidateAsync(token, CancellationToken.None))
            .ReturnsAsync(new SoftwareStatementValidationResult(token));

        var parseResult = CreateParseResult(new RegisterRequestDTO
        {
            RedirectUris = ["https://redirect.test/callback"],
            GrantTypes = ["authorization_code"],
        }, token);

        var result = await _subject.ValidateRegisterRequestAsync(parseResult, CancellationToken.None);

        Mock.Get(_softwareStatementValidator)
            .Verify(
                x => x.ValidateAsync(It.IsAny<JwtSecurityToken>(), It.IsAny<CancellationToken>()),
                Times.Once);
    }

    [Fact]
    [Trait("Category", Category)]
    public async Task validate_when_software_statement_signature_validation_fails_should_return_failure()
    {
        _options.RequireValidSoftwareStatement = true;
        var token = new JwtSecurityToken();
        var parseResult = CreateParseResult(new RegisterRequestDTO
        {
            RedirectUris = ["https://redirect.test/callback"],
            GrantTypes = ["authorization_code"],
        }, token);

        Mock.Get(_softwareStatementValidator)
            .Setup(x => x.ValidateAsync(token, CancellationToken.None))
            .ReturnsAsync(new SoftwareStatementValidationResult(token, new SoftwareStatementInvalidSignatureError()));

        var result = await _subject.ValidateRegisterRequestAsync(parseResult, CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<SoftwareStatementInvalidSignatureError>(result.Errors);
    }

    [Fact]
    public async Task validate_when_software_statement_is_missing_issuer_should_return_failure()
    {
        _options.RequireValidSoftwareStatement = true;
        var token = new JwtSecurityToken();
        Mock.Get(_softwareStatementValidator)
            .Setup(x => x.ValidateAsync(token, CancellationToken.None))
            .ReturnsAsync(new SoftwareStatementValidationResult(token, new SoftwareStatementIssuerRequiredError()));

        var parseResult = CreateParseResult(new RegisterRequestDTO
        {
            RedirectUris = ["https://redirect.test/callback"],
            GrantTypes = ["authorization_code"],
        }, token);

        var result = await _subject.ValidateRegisterRequestAsync(parseResult, CancellationToken.None);

        result.IsError.Should().BeTrue();
        AssertSingleError<SoftwareStatementIssuerRequiredError>(result.Errors);
    }
    
    
    private static RegistrationRequestParseResult CreateParseResult(
        RegisterRequestDTO requestDto,
        JwtSecurityToken? softwareStatement = null)
    {
        return new RegistrationRequestParseResult
        {
            RequestDto = requestDto,
            SoftwareStatement = softwareStatement
        };
    }
    
    public static TheoryData<RegisterRequestDTO, string> GetUnsupportedMetadataCases => new()
    {
        {
            new RegisterRequestDTO
            {
                ResponseTypes = ["id_token"]
            },
            "response_types"
        },
        {
            new RegisterRequestDTO
            {
                SubjectType = "pairwise"
            },
            "subject_type"
        },
        {
            new RegisterRequestDTO
            {
                RequestUris = ["https://client.test/request.jwt"]
            },
            "request_uris"
        },
        {
            new RegisterRequestDTO
            {
                TokenEndpointAuthSigningAlgorithm = "RS256"
            },
            "token_endpoint_auth_signing_alg"
        },
        {
            new RegisterRequestDTO
            {
                RequestObjectEncryption = "A128CBC-HS256"
            },
            "request_object_encryption"
        },
        {
            new RegisterRequestDTO
            {
                RequestObjectEncryptionAlgorithm = "RSA-OAEP"
            },
            "request_object_encryption_alg"
        },
        {
            new RegisterRequestDTO
            {
                RequestObjectSigningAlgorithm = "RS256"
            },
            "request_object_signing_alg"
        },
        {
            new RegisterRequestDTO
            {
                UserInfoEncryptedResponseEncryption = "A128CBC-HS256"
            },
            "userinfo_encrypted_response_enc"
        },
        {
            new RegisterRequestDTO
            {
                UserInfoEncryptedResponseAlgorithm = "RSA-OAEP"
            },
            "userinfo_encrypted_response_alg"
        },
        {
            new RegisterRequestDTO
            {
                UserInfoSignedResponseAlgorithm = "RS256"
            },
            "userinfo_signed_response_alg"
        },
        {
            new RegisterRequestDTO
            {
                IdTokenEncryptedResponseEncryption = "A128CBC-HS256"
            },
            "id_token_encrypted_response_enc"
        },
        {
            new RegisterRequestDTO
            {
                IdTokenEncryptedResponseAlgorithm = "RSA-OAEP"
            },
            "id_token_encrypted_response_alg"
        },
        {
            new RegisterRequestDTO
            {
                IdTokenSignedResponseAlgorithm = "RS256"
            },
            "id_token_signed_response_alg"
        }
    };

    private static RegisterRequestDTO CreateRegisterRequest(Action<RegisterRequestDTO>? configure = null)
    {
        var request = new RegisterRequestDTO
        {
            RedirectUris = ["https://redirect.test/callback"],
            TokenEndpointAuthMethod = "client_secret_basic",
            GrantTypes = ["grant_type"],

            ClientName = "client_name",
            Scope = "scope1 scope2",
            Contacts = ["contact"],
            LogoUri = "https://client.test/logo.png",
            AdditionalMetadata = new Dictionary<string, JsonElement>
            {
                { "custom_metadata", JsonDocument.Parse("\"value\"").RootElement.Clone() }
            },

            BackChannelLogoutSessionRequired = true,
            FrontChannelLogoutSessionRequired = true,
            FrontChannelLogoutUri = "https://logout.test/frontchannel",
            BackChannelLogoutUri = "https://logout.test/backchannel",
            PostLogoutRedirectUris = ["https://redirect.test/postlogout"],
            ClientUri = "https://client.test",
            PolicyUri = "https://client.test/policy",

            DefaultMaxAge = 100,

            InitiateLoginUri = "https://client.test/initiate_login",
            SoftwareId = "software_id",
            SoftwareVersion = "software_version",
            SoftwareStatement = "software_statement",
        };

        configure?.Invoke(request);
        
        return request;
    }

    private static void AssertSingleError<TError>(
        ValidationError[] errors)
        where TError : ValidationError
    {
        errors.Any(error => error is TError).Should().BeTrue();
    }
}
