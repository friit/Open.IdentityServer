// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

public sealed record InvalidJsonWebKeySetError(bool RequiresSigningKey) : ClientMetadataValidationError(
    RequiresSigningKey
        ? "jwks must contain only valid public keys and include a key usable for private_key_jwt signature verification."
        : "jwks must contain only valid public keys.");
