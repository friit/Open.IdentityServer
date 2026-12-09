// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;

namespace Open.IdentityServer.DynamicClientManagement.Models;

internal static class RegistrationAccessTokenHash
{
    internal static string? Compute(string token)
    {
        try
        {
            return Convert.ToBase64String(SHA256.HashData(WebEncoders.Base64UrlDecode(token)));
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
