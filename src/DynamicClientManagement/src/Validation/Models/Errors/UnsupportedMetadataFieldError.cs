// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the request contains a registration metadata field that the validator does not support.
/// </summary>
/// <param name="UnsupportedMetadataField">The name of the unsupported metadata field.</param>
public sealed record UnsupportedMetadataFieldError(string UnsupportedMetadataField)
    : ClientMetadataValidationError($"Unsupported metadata field: {UnsupportedMetadataField}");
