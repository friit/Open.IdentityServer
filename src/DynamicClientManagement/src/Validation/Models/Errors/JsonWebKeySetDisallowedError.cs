// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the request supplies both an inline <c>jwks</c> and a <c>jwks_uri</c>.
/// </summary>
public sealed record JsonWebKeySetDisallowedError()
    : ClientMetadataValidationError("jwks must not be provided when jwks_uri is specified.");
