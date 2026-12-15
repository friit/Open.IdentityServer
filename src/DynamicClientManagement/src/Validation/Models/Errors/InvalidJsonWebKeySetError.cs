// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the inline JSON Web Key Set contains invalid or non-public keys, or lacks a usable signing key when one is required.
/// </summary>
/// <param name="RequiresSigningKey">Whether the key set must contain a key usable for <c>private_key_jwt</c> signature verification.</param>
public sealed record InvalidJsonWebKeySetError(bool RequiresSigningKey) : ClientMetadataValidationError(
    RequiresSigningKey
        ? "jwks must contain only valid public keys and include a key usable for private_key_jwt signature verification."
        : "jwks must contain only valid public keys.");
