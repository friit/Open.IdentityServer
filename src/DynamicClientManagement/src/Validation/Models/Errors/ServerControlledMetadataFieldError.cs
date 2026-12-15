// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the request attempts to set a metadata field reserved for the server.
/// </summary>
/// <param name="FieldName">The name of the server-controlled metadata field.</param>
public sealed record ServerControlledMetadataFieldError(string FieldName)
    : ClientMetadataValidationError($"Registration cannot set the server-controlled metadata field '{FieldName}'.");
