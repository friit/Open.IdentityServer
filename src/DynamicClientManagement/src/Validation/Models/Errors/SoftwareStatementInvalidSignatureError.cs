// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the software statement signature could not be verified.
/// </summary>
public sealed record SoftwareStatementInvalidSignatureError()
    : SoftwareStatementValidationError("Software Statement signature is invalid.");
