// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that a lifetime setting must be greater than zero.
/// </summary>
/// <param name="LifetimeName">The name of the invalid lifetime setting.</param>
public sealed record LifetimeInvalidError(string LifetimeName)
    : ClientMetadataValidationError($"{LifetimeName} must be greater than zero.");
