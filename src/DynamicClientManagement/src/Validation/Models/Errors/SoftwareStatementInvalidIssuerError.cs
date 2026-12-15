// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the software statement failed issuer validation.
/// </summary>
public sealed record SoftwareStatementInvalidIssuerError()
    : SoftwareStatementValidationError("Software Statement issuer is invalid.");
