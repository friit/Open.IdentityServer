// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net.Http.Headers;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Open.IdentityServer.DynamicClientManagement.IntegrationTests;

[Trait("Category", "Dynamic Client Management Endpoint")]
public abstract class DynamicClientManagementEndpointIntegrationTestBase(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    protected WebApplicationFactory<Program> Factory { get; } = factory;

    protected static HttpClient CreateClient(
        WebApplicationFactory<Program> factory, string address = "https://localhost", bool allowAutoRedirect = true) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri(address),
            AllowAutoRedirect = allowAutoRedirect
        });

    protected static async Task<HttpResponseMessage> SendAsync(
        HttpClient client, HttpMethod method, string uri, string? token)
    {
        using var request = new HttpRequestMessage(method, uri);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }
}
