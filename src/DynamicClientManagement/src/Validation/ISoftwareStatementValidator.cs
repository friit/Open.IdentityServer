// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.IdentityModel.Tokens.Jwt;
using Open.IdentityServer.DynamicClientManagement.Validation.Models;

namespace Open.IdentityServer.DynamicClientManagement.Validation;

/// <summary>Validates software statements supplied with dynamic client registration requests.</summary>
public interface ISoftwareStatementValidator
{
    /// <summary>Validates a parsed software statement against the server's trust policy.</summary>
    /// <param name="softwareStatement">The parsed JWT to validate.</param>
    /// <param name="cancellationToken">A token that can cancel the validation operation.</param>
    /// <returns>The result of validating the statement, including a validation error if it was rejected.</returns>
    Task<SoftwareStatementValidationResult> ValidateAsync(
        JwtSecurityToken softwareStatement,
        CancellationToken cancellationToken);
}
