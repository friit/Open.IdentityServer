// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that <c>default_max_age</c> is negative.
/// </summary>
public sealed record DefaultMaxAgeInvalidError()
    : ClientMetadataValidationError("default_max_age must be a non-negative integer.");
