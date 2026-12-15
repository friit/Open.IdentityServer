// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;

/// <summary>
/// Indicates that <c>frontchannel_logout_session_required</c> is enabled without a front-channel logout URI.
/// </summary>
public sealed record FrontChannelLogoutUriRequiredError()
    : ClientMetadataValidationError("frontchannel_logout_session_required requires front_channel_logout_uri to be provided.");
