// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Open.IdentityServer.DynamicClientManagement;

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Base type for validation errors returned with the <c>invalid_client_metadata</c> error code.
/// </summary>
/// <param name="ErrorDescription">The human-readable description of the invalid metadata.</param>
public abstract record ClientMetadataValidationError(string ErrorDescription)
    : ValidationError(Constants.RegisterErrors.InvalidClientMetadata, ErrorDescription);
