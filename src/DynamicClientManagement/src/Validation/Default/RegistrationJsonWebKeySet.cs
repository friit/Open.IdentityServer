// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Open.IdentityServer.DynamicClientManagement.Validation.Default;

/// <summary>
/// Validates inline JSON Web Key Sets before they are stored during dynamic client registration.
/// </summary>
/// <remarks>
/// Accepts supported public RSA, EC, and OKP keys. Only eligible RSA and EC keys can verify
/// <c>private_key_jwt</c> client assertions.
/// </remarks>
internal static class RegistrationJsonWebKeySet
{
    private static readonly HashSet<string> PrivateMembers = new(StringComparer.OrdinalIgnoreCase)
    {
        "d", "p", "q", "dp", "dq", "qi", "oth", "k"
    };

    /// <summary>
    /// Checks that the set has a nonempty <c>keys</c> array and that every entry is a supported public key.
    /// </summary>
    /// <param name="keySet">The inline <c>jwks</c> value from the registration metadata.</param>
    /// <param name="requiresSigningKey">
    /// Whether at least one key must support verification of <c>private_key_jwt</c> client assertions.
    /// </param>
    /// <returns>
    /// <see langword="true"/> when every key passes validation and the signature verification requirement,
    /// if applicable, is met. Otherwise, <see langword="false"/>.
    /// </returns>
    internal static bool IsValid(JsonElement keySet, bool requiresSigningKey)
    {
        if (keySet.ValueKind != JsonValueKind.Object ||
            keySet.EnumerateObject().Count(member => member.NameEquals("keys")) != 1 ||
            !keySet.TryGetProperty("keys", out var keys) || keys.ValueKind != JsonValueKind.Array ||
            keys.GetArrayLength() == 0)
        {
            return false;
        }

        var hasSigningKey = false;
        foreach (var element in keys.EnumerateArray())
        {
            if (!TryValidatePublicKey(element, out var canVerifySignature))
            {
                return false;
            }

            hasSigningKey |= canVerifySignature;
        }

        return !requiresSigningKey || hasSigningKey;
    }

    /// <summary>
    /// Rejects duplicate members and private or symmetric key material, then checks the public key parameters.
    /// </summary>
    /// <param name="element">One entry from the <c>keys</c> array.</param>
    /// <param name="canVerifySignature">Whether the key is eligible to verify client assertions.</param>
    /// <returns><see langword="true"/> if the entry passes the public key checks.</returns>
    private static bool TryValidatePublicKey(JsonElement element, out bool canVerifySignature)
    {
        canVerifySignature = false;
        if (element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var member in element.EnumerateObject())
        {
            if (!names.Add(member.Name) || PrivateMembers.Contains(member.Name))
            {
                return false;
            }
        }

        try
        {
            var result = ValidateKey(new JsonWebKey(element.GetRawText()));
            canVerifySignature = result.CanVerifySignature;
            return result.IsValid;
        }
        catch (Exception exception) when (exception is ArgumentException or FormatException or JsonException or CryptographicException)
        {
            return false;
        }
    }

    private static (bool IsValid, bool CanVerifySignature) ValidateKey(JsonWebKey key) =>
        key.Kty switch
        {
            "RSA" => ValidateRsaKey(key),
            "EC" => ValidateEcKey(key),
            // The token validator does not support OKP client assertions.
            "OKP" => (IsValidOkpKey(key), false),
            _ => (false, false)
        };

    private static (bool IsValid, bool CanVerifySignature) ValidateRsaKey(JsonWebKey key)
    {
        // Import the JWK parameters independently so the certificate cannot stand in for them.
        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = Base64UrlEncoder.DecodeBytes(key.N),
            Exponent = Base64UrlEncoder.DecodeBytes(key.E)
        });

        var algorithm = key.Alg ?? SecurityAlgorithms.RsaSha256;
        var canVerifySignature = rsa.KeySize >= 2048 &&
                                 algorithm is ("RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512") &&
                                 CanVerify(key, new RsaSecurityKey(rsa), algorithm);
        return (CertificatesMatchPublicKey(key, rsa), canVerifySignature);
    }

    private static (bool IsValid, bool CanVerifySignature) ValidateEcKey(JsonWebKey key)
    {
        var algorithm = key.Crv switch
        {
            "P-256" => SecurityAlgorithms.EcdsaSha256,
            "P-384" => SecurityAlgorithms.EcdsaSha384,
            "P-521" => SecurityAlgorithms.EcdsaSha512,
            _ => null
        };

        if (algorithm is null ||
            !JsonWebKeyConverter.TryConvertToSecurityKey(key, out var securityKey) ||
            securityKey is not ECDsaSecurityKey ec)
        {
            return (false, false);
        }

        using var ecdsa = ec.ECDsa;
        var canVerifySignature = (key.Alg is null || key.Alg == algorithm) && CanVerify(key, ec, algorithm);
        return (CertificatesMatchPublicKey(key, ecdsa), canVerifySignature);
    }

    private static bool IsValidOkpKey(JsonWebKey key)
    {
        var expectedLength = key.Crv switch
        {
            "Ed25519" or "X25519" => 32,
            "Ed448" => 57,
            "X448" => 56,
            _ => 0
        };

        return expectedLength > 0 &&
               key.X5c.Count == 0 &&
               Base64UrlEncoder.DecodeBytes(key.X).Length == expectedLength;
    }

    /// <summary>
    /// Parses any certificates in <c>x5c</c> and checks that the first certificate contains the JWK's public key.
    /// </summary>
    /// <remarks>This check establishes agreement with the JWK. Certificate chain trust is outside its scope.</remarks>
    private static bool CertificatesMatchPublicKey(JsonWebKey key, AsymmetricAlgorithm publicKey)
    {
        for (var index = 0; index < key.X5c.Count; index++)
        {
            using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(key.X5c[index]));
            if (index == 0 && !certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey.ExportSubjectPublicKeyInfo()))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Checks that the key's declared use and operations permit signature verification and that the
    /// cryptographic provider supports the algorithm for the key.
    /// </summary>
    private static bool CanVerify(JsonWebKey key, SecurityKey securityKey, string algorithm) =>
        key.Use is null or "sig" &&
        (key.KeyOps.Count == 0 || key.KeyOps.Contains("verify")) &&
        CryptoProviderFactory.Default.IsSupportedAlgorithm(algorithm, securityKey);
}
