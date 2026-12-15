// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that a descriptive metadata field must contain an absolute HTTP or HTTPS URL.
/// </summary>
/// <param name="Name">The name of the metadata field.</param>
public sealed record UriMustBeWebUrlError(string Name)
    : ClientMetadataValidationError($"{Name} must be an absolute HTTP or HTTPS URL.");
