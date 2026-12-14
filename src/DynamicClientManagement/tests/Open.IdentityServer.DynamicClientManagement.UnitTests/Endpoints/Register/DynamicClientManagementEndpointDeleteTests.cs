// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Moq;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Endpoints.Register;

public class DynamicClientManagementEndpointDeleteTests() : DynamicClientManagementEndpointTestBase(HttpMethods.Delete)
{
    private const string ClientId = "client_id";
    private const string AccessToken = "registration-token";
    private const string InvalidTokenChallenge = "Bearer error=\"invalid_token\"";

    [Fact]
    public async Task process_when_not_DELETE_should_return_405()
    {
        Context.Request.Method = HttpMethods.Get;

        await Endpoint.ProcessDeleteAsync(Context, ClientId);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status405MethodNotAllowed);
        Context.Response.Headers.Allow.ToString().Should().Be(HttpMethods.Delete);
        Mock.Get(Parser).VerifyNoOtherCalls();
        Mock.Get(Service).VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("http", ClientId)]
    [InlineData("https", " ")]
    public async Task process_when_DELETE_request_is_invalid_should_reject_before_parsing(string scheme, string clientId)
    {
        Context.Request.Scheme = scheme;

        await Endpoint.ProcessDeleteAsync(Context, clientId);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("error").GetString().Should().Be("invalid_request");
        Mock.Get(Parser).VerifyNoOtherCalls();
        Mock.Get(Service).VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    public async Task process_when_DELETE_has_no_token_should_return_bare_bearer_challenge(string? token)
    {
        Mock.Get(Parser)
            .Setup(parser => parser.ParseDeleteRequestAsync(Context, ClientId, Context.RequestAborted))
            .ReturnsAsync(token);

        await Endpoint.ProcessDeleteAsync(Context, ClientId);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        Context.Response.Headers.WWWAuthenticate.ToString().Should().Be("Bearer");
        Context.Response.Headers.CacheControl.ToString().Should().Be("no-store");
        Context.Response.Body.Length.Should().Be(0);
        Mock.Get(Validator).VerifyNoOtherCalls();
        Mock.Get(Service).VerifyNoOtherCalls();
    }

    [Fact]
    public async Task process_when_DELETE_token_is_invalid_should_not_call_the_service()
    {
        SetupDeleteToken(isValid: false);

        await Endpoint.ProcessDeleteAsync(Context, ClientId);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        Context.Response.Headers.WWWAuthenticate.ToString().Should().Be(InvalidTokenChallenge);
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("error").GetString().Should().Be("invalid_token");
        Mock.Get(Service).VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true, StatusCodes.Status204NoContent)]
    [InlineData(false, StatusCodes.Status401Unauthorized)]
    public async Task process_when_DELETE_is_authenticated_should_use_the_service_result(bool deleted, int expectedStatusCode)
    {
        SetupDeleteToken(isValid: true);
        Mock.Get(Service)
            .Setup(service => service.DeleteAsync(ClientId, AccessToken, Context.RequestAborted))
            .ReturnsAsync(deleted);

        await Endpoint.ProcessDeleteAsync(Context, ClientId);

        Context.Response.StatusCode.Should().Be(expectedStatusCode);
        Context.Response.Headers.CacheControl.ToString().Should().Be("no-store");
        Mock.Get(Service).Verify(service => service.DeleteAsync(ClientId, AccessToken, Context.RequestAborted), Times.Once);

        if (deleted)
        {
            Context.Response.Body.Length.Should().Be(0);
        }
        else
        {
            Context.Response.Headers.WWWAuthenticate.ToString().Should().Be(InvalidTokenChallenge);
        }
    }

    [Fact]
    public async Task process_when_DELETE_service_throws_should_return_server_error()
    {
        SetupDeleteToken(isValid: true);
        Mock.Get(Service)
            .Setup(service => service.DeleteAsync(ClientId, AccessToken, Context.RequestAborted))
            .ThrowsAsync(new InvalidOperationException("Deletion failed."));

        await Endpoint.ProcessDeleteAsync(Context, ClientId);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status500InternalServerError);
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("error").GetString().Should().Be("server_error");
        response.GetProperty("error_description").GetString().Should().Be("An error occurred processing the request.");
    }

    private void SetupDeleteToken(bool isValid)
    {
        Mock.Get(Parser)
            .Setup(parser => parser.ParseDeleteRequestAsync(Context, ClientId, Context.RequestAborted))
            .ReturnsAsync(AccessToken);
        Mock.Get(Validator)
            .Setup(validator => validator.ValidateTokenAsync(ClientId, AccessToken, Context.RequestAborted))
            .ReturnsAsync(isValid);
    }
}
