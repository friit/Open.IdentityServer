// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that <c>backchannel_logout_session_required</c> is enabled without a back-channel logout URI.
/// </summary>
public sealed record BackChannelLogoutUriRequiredError()
    : ClientMetadataValidationError("backchannel_logout_uri must be provided when backchannel_logout_session_required is enabled.");
