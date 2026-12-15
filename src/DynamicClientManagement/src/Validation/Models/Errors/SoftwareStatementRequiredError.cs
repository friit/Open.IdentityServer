// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the registration requires a <c>software_statement</c> and the request omitted it.
/// </summary>
public sealed record SoftwareStatementRequiredError()
    : SoftwareStatementValidationError("software_statement is required.");
