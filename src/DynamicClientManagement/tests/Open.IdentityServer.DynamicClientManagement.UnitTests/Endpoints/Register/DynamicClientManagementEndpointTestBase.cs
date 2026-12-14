// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Open.IdentityServer.DynamicClientManagement.Configuration;
using Open.IdentityServer.DynamicClientManagement.Endpoints;
using Open.IdentityServer.DynamicClientManagement.Generators;
using Open.IdentityServer.DynamicClientManagement.Parser;
using Open.IdentityServer.DynamicClientManagement.Services;
using Open.IdentityServer.DynamicClientManagement.Stores;
using Open.IdentityServer.DynamicClientManagement.Validation;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Endpoints.Register;

public abstract class DynamicClientManagementEndpointTestBase
{
    protected HttpContext Context { get; }
    protected DynamicClientManagementEndpoint Endpoint { get; }
    protected IDynamicClientManagementRequestParser Parser { get; } = Mock.Of<IDynamicClientManagementRequestParser>();
    protected IDynamicClientManagementValidator Validator { get; } = Mock.Of<IDynamicClientManagementValidator>();
    protected IDynamicClientManagementService Service { get; } = Mock.Of<IDynamicClientManagementService>();
    protected IDynamicClientManagementResponseGenerator ResponseGenerator { get; } = Mock.Of<IDynamicClientManagementResponseGenerator>();
    protected IDynamicClientManagementStore ClientStore { get; } = Mock.Of<IDynamicClientManagementStore>();
    protected IDynamicClientManagementTokenStore TokenStore { get; } = Mock.Of<IDynamicClientManagementTokenStore>();
    protected IRegistrationAccessTokenFactory TokenFactory { get; } = Mock.Of<IRegistrationAccessTokenFactory>();
    protected DynamicClientManagementOptions EndpointOptions { get; } = new();

    protected DynamicClientManagementEndpointTestBase(string method)
    {
        Context = new DefaultHttpContext();
        Context.Request.Method = method;
        Context.Request.Scheme = "https";
        Context.Request.ContentType = "application/json";
        Context.Response.Body = new MemoryStream();

        Endpoint = new DynamicClientManagementEndpoint(Parser, Validator, Service, ResponseGenerator, ClientStore,
            TokenStore, NullLogger<DynamicClientManagementEndpoint>.Instance, Options.Create(EndpointOptions), TokenFactory);
    }

    protected static void ExpectNoCacheJsonResponse(HttpContext context)
    {
        context.Response.ContentType.Should().StartWith("application/json");
        context.Response.Headers.CacheControl.ToString().Should().Be("no-store");
        context.Response.Headers.Pragma.ToString().Should().Be("no-cache");
    }

    protected static async Task<JsonElement> ReadResponseJsonAsync(HttpContext context)
    {
        context.Response.Body.Seek(0, SeekOrigin.Begin);

        using var document = await JsonDocument.ParseAsync(
            context.Response.Body,
            cancellationToken: TestContext.Current.CancellationToken);

        return document.RootElement.Clone();
    }
}
