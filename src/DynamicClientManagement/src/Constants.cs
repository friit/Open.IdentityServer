// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

namespace Open.IdentityServer.DynamicClientManagement;

internal static class Constants
{
    internal static class RegisterErrors
    {
        internal const string InvalidClientMetadata = "invalid_client_metadata";
        internal const string InvalidRedirectUri = "invalid_redirect_uri";
        internal const string InvalidRequest = "invalid_request";
        internal const string InvalidSoftwareStatement = "invalid_software_statement";
        internal const string InvalidToken = "invalid_token";
        internal const string ServerError = "server_error";
        internal const string UnapprovedSoftwareStatement = "unapproved_software_statement";
    }

    internal static class TokenEndpointAuthMethod
    {
        internal const string ClientSecretBasic = "client_secret_basic";
        internal const string ClientSecretPost = "client_secret_post";
        internal const string None = "none";
        internal const string PrivateKeyJwt = "private_key_jwt";
    }

    internal static class ClientMetadata
    {
        internal const string ClientSecret = "client_secret";
        internal const string ClientSecretExpiresAt = "client_secret_expires_at";
        internal const string JsonWebKeySet = "jwks";
        internal const string JsonWebKeySetUri = "jwks_uri";
        internal const string RegistrationAccessToken = "registration_access_token";
        internal const string RegistrationClientUri = "registration_client_uri";
        internal const string SoftwareStatement = "software_statement";
    }
}
