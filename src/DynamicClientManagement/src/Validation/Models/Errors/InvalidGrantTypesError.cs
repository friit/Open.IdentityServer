// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the requested grant types are invalid or incompatible with the requested client configuration.
/// </summary>
/// <param name="Reason">The reason the requested grant types were rejected.</param>
public sealed record InvalidGrantTypesError(string Reason) : ClientMetadataValidationError(Reason);
