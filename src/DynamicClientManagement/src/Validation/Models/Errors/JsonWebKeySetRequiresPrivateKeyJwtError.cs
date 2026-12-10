// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

public sealed record JsonWebKeySetRequiresPrivateKeyJwtError()
    : ClientMetadataValidationError("jwks requires token_endpoint_auth_method to be 'private_key_jwt'.");
