// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the request supplies an inline <c>jwks</c> without selecting <c>private_key_jwt</c> authentication.
/// </summary>
public sealed record JsonWebKeySetRequiresPrivateKeyJwtError()
    : ClientMetadataValidationError("jwks requires token_endpoint_auth_method to be 'private_key_jwt'.");
