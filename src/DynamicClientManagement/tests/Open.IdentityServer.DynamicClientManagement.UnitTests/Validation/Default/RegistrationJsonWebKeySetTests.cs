// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.IdentityModel.Tokens;
using Open.IdentityServer.DynamicClientManagement.Validation.Default;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Validation.Default;

public class RegistrationJsonWebKeySetTests
{
    private const string Category = "Registration JSON Web Key Set";

    private static readonly RSAParameters RsaPublicParameters = CreateRsaPublicParameters();

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"Keys":[]}""")]
    [InlineData("""{"keys":[],"keys":[]}""")]
    [InlineData("""{"keys":null}""")]
    [InlineData("""{"keys":{}}""")]
    [InlineData("""{"keys":[]}""")]
    [InlineData("""{"keys":[null]}""")]
    [InlineData("""{"keys":["RSA"]}""")]
    [Trait("Category", Category)]
    public void validate_when_key_set_structure_is_invalid_should_return_false(string json)
    {
        using var document = JsonDocument.Parse(json);

        RegistrationJsonWebKeySet.IsValid(document.RootElement, requiresSigningKey: false).Should().BeFalse();
    }

    [Theory]
    [InlineData("""{"kty":"RSA","kid":"first","kid":"second"}""")]
    [InlineData("""{"kty":"RSA","kid":"first","KID":"second"}""")]
    [InlineData("""{"kty":"oct","k":"AQID"}""")]
    [InlineData("""{"kty":"unknown"}""")]
    [InlineData("""{"kty":"RSA","e":"AQAB"}""")]
    [InlineData("""{"kty":"RSA","n":"!","e":"AQAB"}""")]
    [InlineData("""{"kty":"RSA","n":123,"e":"AQAB"}""")]
    [InlineData("""{"kty":"RSA","n":"AQ","e":""}""")]
    [InlineData("""{"kty":"EC","crv":"P-256","x":"AQ"}""")]
    [Trait("Category", Category)]
    public void validate_when_key_is_malformed_or_unsupported_should_return_false(string keyJson)
    {
        using var document = JsonDocument.Parse($$"""{"keys":[{{keyJson}}]}""");

        RegistrationJsonWebKeySet.IsValid(document.RootElement, requiresSigningKey: false).Should().BeFalse();
    }

    [Theory]
    [InlineData("d")]
    [InlineData("D")]
    [InlineData("p")]
    [InlineData("q")]
    [InlineData("dp")]
    [InlineData("dq")]
    [InlineData("qi")]
    [InlineData("oth")]
    [InlineData("k")]
    [Trait("Category", Category)]
    public void validate_when_key_has_a_private_or_symmetric_member_should_return_false(string member)
    {
        var key = CreateRsaKey(RsaPublicParameters);
        key[member] = "AQID";

        RegistrationJsonWebKeySet.IsValid(CreateKeySet(key), requiresSigningKey: false).Should().BeFalse();
    }

    [Theory]
    [InlineData(null, null, null, true)]
    [InlineData("RS256", "sig", "verify", true)]
    [InlineData("RS384", null, null, true)]
    [InlineData("RS512", null, null, true)]
    [InlineData("PS256", null, null, true)]
    [InlineData("PS384", null, null, true)]
    [InlineData("PS512", null, null, true)]
    [InlineData("RSA-OAEP", "enc", null, false)]
    [InlineData("RSA-OAEP", null, null, false)]
    [InlineData("RS256", "enc", "verify", false)]
    [InlineData("RS256", "sig", "sign", false)]
    [Trait("Category", Category)]
    public void validate_rsa_signing_key_should_check_algorithm_use_and_operations(
        string? algorithm, string? use, string? operation, bool canVerify)
    {
        var key = CreateRsaKey(RsaPublicParameters);
        if (algorithm is not null)
        {
            key["alg"] = algorithm;
        }

        if (use is not null)
        {
            key["use"] = use;
        }

        if (operation is not null)
        {
            key["key_ops"] = new[] { operation };
        }

        var keySet = CreateKeySet(key);

        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: false).Should().BeTrue();
        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: true).Should().Be(canVerify);
    }

    [Fact]
    [Trait("Category", Category)]
    public void validate_when_rsa_signing_key_is_below_2048_bits_should_return_false()
    {
        using var rsa = RSA.Create(1024);
        var keySet = CreateKeySet(CreateRsaKey(rsa.ExportParameters(false)));

        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: false).Should().BeTrue();
        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: true).Should().BeFalse();
    }

    [Theory]
    [InlineData("P-256", null, true)]
    [InlineData("P-256", "ES256", true)]
    [InlineData("P-384", "ES384", true)]
    [InlineData("P-521", "ES512", true)]
    [InlineData("P-256", "ES384", false)]
    [InlineData("P-256", "RS256", false)]
    [Trait("Category", Category)]
    public void validate_ec_signing_key_should_check_curve_and_algorithm(string curve, string? algorithm, bool canVerify)
    {
        var namedCurve = curve switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => throw new ArgumentOutOfRangeException(nameof(curve))
        };
        using var ec = ECDsa.Create(namedCurve);
        var key = CreateEcKey(ec, curve);
        if (algorithm is not null)
        {
            key["alg"] = algorithm;
        }

        var keySet = CreateKeySet(key);

        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: false).Should().BeTrue();
        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: true).Should().Be(canVerify);
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("P-512")]
    [Trait("Category", Category)]
    public void validate_when_ec_curve_is_unsupported_should_return_false(string curve)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var keySet = CreateKeySet(CreateEcKey(ec, curve));

        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: false).Should().BeFalse();
    }

    [Theory]
    [InlineData("Ed25519", 32, true)]
    [InlineData("X25519", 32, true)]
    [InlineData("Ed448", 57, true)]
    [InlineData("X448", 56, true)]
    [InlineData("Ed25519", 31, false)]
    [InlineData("Ed448", 56, false)]
    [InlineData("unknown", 32, false)]
    [Trait("Category", Category)]
    public void validate_okp_key_should_check_length_and_reject_it_for_signing(
        string curve, int keyLength, bool isValid)
    {
        var keySet = CreateKeySet(CreateOkpKey(curve, keyLength));

        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: false).Should().Be(isValid);
        RegistrationJsonWebKeySet.IsValid(keySet, requiresSigningKey: true).Should().BeFalse();
    }

    [Fact]
    [Trait("Category", Category)]
    public void validate_when_okp_key_has_an_x5c_certificate_should_return_false()
    {
        var key = CreateOkpKey("Ed25519", 32);
        key["x5c"] = new[] { "AQID" };

        RegistrationJsonWebKeySet.IsValid(CreateKeySet(key), requiresSigningKey: false).Should().BeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Trait("Category", Category)]
    public void validate_when_key_has_an_x5c_certificate_should_check_the_first_public_key(bool matches)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Registration Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var key = CreateRsaKey(matches ? rsa.ExportParameters(false) : RsaPublicParameters);
        key["x5c"] = new[] { Convert.ToBase64String(certificate.RawData) };

        RegistrationJsonWebKeySet.IsValid(CreateKeySet(key), requiresSigningKey: true).Should().Be(matches);
    }

    [Fact]
    [Trait("Category", Category)]
    public void validate_when_first_x5c_certificate_matches_ec_key_should_return_true()
    {
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=Registration Test", leafKey, HashAlgorithmName.SHA256);
        var issuerRequest = new CertificateRequest("CN=Registration Test CA", issuerKey, HashAlgorithmName.SHA256);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var now = DateTimeOffset.UtcNow;
        using var issuer = issuerRequest.CreateSelfSigned(now.AddDays(-2), now.AddDays(2));
        using var leaf = leafRequest.Create(issuer, now.AddDays(-1), now.AddDays(1), [1]);
        var key = CreateEcKey(leafKey, "P-256");
        key["x5c"] = new[] { Convert.ToBase64String(leaf.RawData), Convert.ToBase64String(issuer.RawData) };

        RegistrationJsonWebKeySet.IsValid(CreateKeySet(key), requiresSigningKey: true).Should().BeTrue();
    }

    [Theory]
    [InlineData("!", false)]
    [InlineData("AQID", false)]
    [InlineData("AQID", true)]
    [Trait("Category", Category)]
    public void validate_when_x5c_certificate_is_malformed_should_return_false(
        string malformedCertificate, bool includeMatchingFirstCertificate)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Registration Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var key = CreateRsaKey(rsa.ExportParameters(false));
        key["x5c"] = includeMatchingFirstCertificate
            ? new[] { Convert.ToBase64String(certificate.RawData), malformedCertificate }
            : new[] { malformedCertificate };

        RegistrationJsonWebKeySet.IsValid(CreateKeySet(key), requiresSigningKey: false).Should().BeFalse();
    }

    [Fact]
    [Trait("Category", Category)]
    public void validate_when_key_set_contains_an_eligible_signing_key_should_return_true()
    {
        var signingKey = CreateRsaKey(RsaPublicParameters);
        var otherKey = CreateOkpKey("X25519", 32);

        RegistrationJsonWebKeySet.IsValid(CreateKeySet(signingKey, otherKey), requiresSigningKey: true).Should().BeTrue();
        RegistrationJsonWebKeySet.IsValid(CreateKeySet(otherKey, signingKey), requiresSigningKey: true).Should().BeTrue();
    }

    [Fact]
    [Trait("Category", Category)]
    public void validate_when_key_set_contains_an_invalid_key_and_an_eligible_signing_key_should_return_false()
    {
        var signingKey = CreateRsaKey(RsaPublicParameters);
        var invalidKey = CreateOkpKey("Ed25519", 31);

        RegistrationJsonWebKeySet.IsValid(CreateKeySet(signingKey, invalidKey), requiresSigningKey: true).Should().BeFalse();
    }

    private static RSAParameters CreateRsaPublicParameters()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportParameters(false);
    }

    private static Dictionary<string, object> CreateRsaKey(RSAParameters parameters) => new()
    {
        ["kty"] = "RSA",
        ["n"] = Base64UrlEncoder.Encode(parameters.Modulus!),
        ["e"] = Base64UrlEncoder.Encode(parameters.Exponent!)
    };

    private static Dictionary<string, object> CreateOkpKey(string curve, int length) => new()
    {
        ["kty"] = "OKP",
        ["crv"] = curve,
        ["x"] = Base64UrlEncoder.Encode(new byte[length])
    };

    private static Dictionary<string, object> CreateEcKey(ECDsa ec, string curve)
    {
        var publicPoint = ec.ExportParameters(false).Q;
        return new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = curve,
            ["x"] = Base64UrlEncoder.Encode(publicPoint.X!),
            ["y"] = Base64UrlEncoder.Encode(publicPoint.Y!)
        };
    }

    private static JsonElement CreateKeySet(params Dictionary<string, object>[] keys) =>
        JsonSerializer.SerializeToElement(new { keys });
}
