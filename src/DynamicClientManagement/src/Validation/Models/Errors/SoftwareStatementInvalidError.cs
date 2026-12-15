// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that software statement validation failed.
/// </summary>
/// <param name="Message">The reason the software statement was rejected.</param>
public sealed record SoftwareStatementInvalidError(string Message)
    : SoftwareStatementValidationError($"Invalid Software Statement: {Message}");
