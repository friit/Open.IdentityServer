// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that the software statement issuer is absent from the configured issuer lists.
/// </summary>
/// <param name="Issuer">The unapproved issuer identifier from the software statement.</param>
public sealed record SoftwareStatementUnapprovedIssuerError(string Issuer)
    : ValidationError(Constants.RegisterErrors.UnapprovedSoftwareStatement, "The software statement issuer is not approved.");
