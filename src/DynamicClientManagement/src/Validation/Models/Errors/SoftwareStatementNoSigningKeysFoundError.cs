// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that no signing keys were available to verify the software statement.
/// </summary>
/// <param name="Issuer">The software statement issuer whose signing keys were unavailable.</param>
public sealed record SoftwareStatementNoSigningKeysFoundError(string Issuer)
    : SoftwareStatementValidationError($"No signing keys found for issuer: {Issuer}");
