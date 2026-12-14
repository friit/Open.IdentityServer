// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Moq;
using Open.IdentityServer.DynamicClientManagement.Exceptions;
using Open.IdentityServer.DynamicClientManagement.Models;
using Open.IdentityServer.DynamicClientManagement.Parser.Models;
using Open.IdentityServer.DynamicClientManagement.Services.Results;
using Open.IdentityServer.DynamicClientManagement.Validation.Models;
using Open.IdentityServer.DynamicClientManagement.Validation.Models.Errors;
using Open.IdentityServer.Models;
using Xunit;

namespace Open.IdentityServer.DynamicClientManagement.UnitTests.Endpoints.Register;

public class DynamicClientManagementEndpointPostTests() : DynamicClientManagementEndpointTestBase(HttpMethods.Post)
{
    private const string Category = "Dynamic Client Management Endpoint";

    [Theory]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    [Trait("Category", Category)]
    public async Task process_when_not_POST_should_return_405(string method)
    {
        Context.Request.Method = method;
        await Endpoint.ProcessRegistrationAsync(Context);

        Context.Response.StatusCode.Should().Be(405);
        Context.Response.Headers.Allow.ToString().Should().Be(HttpMethods.Post);
        Mock.Get(Parser)
            .Verify(
                x => x.ParseRegisterRequestAsync(
                    It.IsAny<Stream>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);
    }

    [Fact]
    public async Task process_when_POST_is_insecure_rejects_before_parsing_or_registering()
    {
        Context.Request.Scheme = "http";

        await Endpoint.ProcessRegistrationAsync(Context);

        Context.Response.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        ExpectNoCacheJsonResponse(Context);
        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("error").GetString().Should().Be("invalid_request");
        Mock.Get(Parser).Verify(
            parser => parser.ParseRegisterRequestAsync(It.IsAny<Stream>(), It.IsAny<string>(), It.IsAny<CancellationToken>()),
            Times.Never);
        Mock.Get(Service).Verify(
            service => service.RegisterAsync(It.IsAny<RegisterRequestDTO>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task process_when_parse_throws_exception_should_return_500()
    {
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted))
            .ThrowsAsync(new Exception());

        await Endpoint.ProcessRegistrationAsync(Context);

        await ExpectServerErrorResponse(Context);
    }

    [Fact]
    public async Task process_when_parse_throws_dcr_exception_should_return_400_with_error()
    {
        var exception = new DynamicClientTestException();

        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted))
            .ThrowsAsync(exception);

        await Endpoint.ProcessRegistrationAsync(Context);

        await ExpectErrorResponse(Context, exception);
    }

    [Fact]
    public async Task process_when_validation_throws_dcr_exception_should_return_400_with_error()
    {
        var registerRequest = new RegisterRequestDTO();
        var parseResult = CreateParseResult(registerRequest);
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted)
            ).ReturnsAsync(parseResult);

        var exception = new DynamicClientTestException();
        Mock.Get(Validator)
            .Setup(x => x.ValidateRegisterRequestAsync(parseResult, Context.RequestAborted))
            .ThrowsAsync(exception);

        await Endpoint.ProcessRegistrationAsync(Context);

        await ExpectErrorResponse(Context, exception);
    }

    [Fact]
    public async Task process_when_validation_fails_should_return_400_with_validation_errors()
    {
        var registerRequest = new RegisterRequestDTO();
        var parseResult = CreateParseResult(registerRequest);
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted)
            ).ReturnsAsync(parseResult);

        var validationResult = new RegistrationRequestValidationResult(registerRequest, new GrantTypesRequiredError());
        Mock.Get(Validator)
            .Setup(x => x.ValidateRegisterRequestAsync(parseResult, Context.RequestAborted))
            .ReturnsAsync(validationResult);

        await Endpoint.ProcessRegistrationAsync(Context);

        Context.Response.StatusCode.Should().Be((int)HttpStatusCode.BadRequest);
        ExpectNoCacheJsonResponse(Context);

        var response = await ReadResponseJsonAsync(Context);
        response.GetProperty("error").GetString().Should().Be(validationResult.Errors[0].Error);
        response.GetProperty("error_description").GetString()
            .Should()
            .Be(validationResult.Errors[0].ErrorDescription);
        Mock.Get(Service)
            .Verify(
                x => x.RegisterAsync(
                    It.IsAny<RegisterRequestDTO>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);
        Mock.Get(ResponseGenerator)
            .Verify(
                x => x.GenerateRegisterResponseAsync(
                    It.IsAny<DynamicClientManagementClientResult>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);
    }

    [Fact]
    public async Task process_when_register_throws_exception_should_return_500()
    {
        var registerRequest = new RegisterRequestDTO();
        var parseResult = CreateParseResult(registerRequest);
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted)
            ).ReturnsAsync(parseResult);

        Mock.Get(Validator)
            .Setup(x => x.ValidateRegisterRequestAsync(parseResult, Context.RequestAborted))
            .ReturnsAsync(new RegistrationRequestValidationResult(registerRequest));

        Mock.Get(Service)
            .Setup(x => x.RegisterAsync(registerRequest, Context.RequestAborted))
            .ThrowsAsync(new Exception());

        await Endpoint.ProcessRegistrationAsync(Context);

        await ExpectServerErrorResponse(Context);
    }

    [Fact]
    public async Task process_when_register_throws_dcr_exception_should_return_400_with_error()
    {
        var registerRequest = new RegisterRequestDTO();
        var parseResult = CreateParseResult(registerRequest);
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted)
            ).ReturnsAsync(parseResult);

        Mock.Get(Validator)
            .Setup(x => x.ValidateRegisterRequestAsync(parseResult, Context.RequestAborted))
            .ReturnsAsync(new RegistrationRequestValidationResult(registerRequest));

        var exception = new DynamicClientTestException();
        Mock.Get(Service)
            .Setup(x => x.RegisterAsync(registerRequest, Context.RequestAborted))
            .ThrowsAsync(exception);

        await Endpoint.ProcessRegistrationAsync(Context);

        await ExpectErrorResponse(Context, exception);
    }

    [Fact]
    public async Task process_when_response_generator_throws_exception_should_return_500()
    {
        var registerRequest = new RegisterRequestDTO();
        var parseResult = CreateParseResult(registerRequest);
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted)
            ).ReturnsAsync(parseResult);

        Mock.Get(Validator)
            .Setup(x => x.ValidateRegisterRequestAsync(parseResult, Context.RequestAborted))
            .ReturnsAsync(new RegistrationRequestValidationResult(registerRequest));

        var result = new DynamicClientManagementClientResult
        {
            Client = new Client(),
            ClientSecret = "secret",
            ClientIdIssuedAt = DateTimeOffset.UtcNow,
            RegistrationAccessToken = "token",
            RegistrationClientUri = "uri"
        };
        Mock.Get(Service)
            .Setup(x => x.RegisterAsync(registerRequest, Context.RequestAborted))
            .ReturnsAsync(result);

        Mock.Get(ResponseGenerator)
            .Setup(x => x.GenerateRegisterResponseAsync(result, Context.RequestAborted))
            .ThrowsAsync(new Exception());

        await Endpoint.ProcessRegistrationAsync(Context);

        await ExpectServerErrorResponse(Context);
    }

    [Fact]
    public async Task process_when_response_generator_throws_dcr_exception_should_return_400_with_error()
    {
        var registerRequest = new RegisterRequestDTO();
        var parseResult = CreateParseResult(registerRequest);
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted)
            ).ReturnsAsync(parseResult);

        Mock.Get(Validator)
            .Setup(x => x.ValidateRegisterRequestAsync(parseResult, Context.RequestAborted))
            .ReturnsAsync(new RegistrationRequestValidationResult(registerRequest));

        var result = new DynamicClientManagementClientResult
        {
            Client = new Client(),
            ClientSecret = "secret",
            ClientIdIssuedAt = DateTimeOffset.UtcNow,
            RegistrationAccessToken = "token",
            RegistrationClientUri = "uri"
        };
        Mock.Get(Service)
            .Setup(x => x.RegisterAsync(registerRequest, Context.RequestAborted))
            .ReturnsAsync(result);

        var exception = new DynamicClientTestException();
        Mock.Get(ResponseGenerator)
            .Setup(x => x.GenerateRegisterResponseAsync(result, Context.RequestAborted))
            .ThrowsAsync(exception);

        await Endpoint.ProcessRegistrationAsync(Context);

        await ExpectErrorResponse(Context, exception);
    }

    [Fact]
    public async Task process_when_register_succeeds_should_return_201_with_client_metadata()
    {
        var registerRequest = new RegisterRequestDTO();
        var parseResult = CreateParseResult(registerRequest);
        Mock.Get(Parser)
            .Setup(x => x.ParseRegisterRequestAsync(
                Context.Request.Body,
                "application/json",
                Context.RequestAborted)
            ).ReturnsAsync(parseResult);

        Mock.Get(Validator)
            .Setup(x => x.ValidateRegisterRequestAsync(parseResult, Context.RequestAborted))
            .ReturnsAsync(new RegistrationRequestValidationResult(registerRequest));

        var result = new DynamicClientManagementClientResult()
        {
            Client = new Client(),
            ClientSecret = "secret",
            ClientIdIssuedAt = DateTime.UtcNow,
            RegistrationAccessToken = "token",
            RegistrationClientUri = "uri"
        };
        Mock.Get(Service)
            .Setup(x => x.RegisterAsync(registerRequest, Context.RequestAborted))
            .ReturnsAsync(result);

        var registerResponse = new ClientResponseDTO()
        {
            ClientId = "client_id",
            ClientSecret = "client_secret",
            ClientIdIssuedAt = long.MaxValue,
            ClientSecretExpiresAt = long.MaxValue,
            RedirectUris = [ "https://redirect_uri.test", "https://redirect_uri2.test"],
            GrantTypes = [ "grant_type", "grant_type2"],
            ResponseTypes = [ "response_type", "response_type2"],
            TokenEndpointAuthMethod = "token_endpoint_auth_method",
            ClientName = "client_name",
            Scope = "scope scope2",
            RegistrationAccessToken = "token",
            RegistrationClientUri = "uri",
            AdditionalData = new Dictionary<string, JsonElement>
            {
                ["custom_metadata"] = JsonDocument.Parse("""{"custom_metadata_value":"custom_metadata_value"}""").RootElement.Clone()
            }
        };

        Mock.Get(ResponseGenerator)
            .Setup(x => x.GenerateRegisterResponseAsync(result, Context.RequestAborted))
            .ReturnsAsync(registerResponse);

        await Endpoint.ProcessRegistrationAsync(Context);

        Context.Response.StatusCode.Should().Be((int)HttpStatusCode.Created);
        ExpectNoCacheJsonResponse(Context);

        var response = await ReadResponseJsonAsync<ClientResponseDTO>(Context);
        response.Should().BeEquivalentTo(
            registerResponse,
            options => options.Excluding(x => x.AdditionalData).Excluding(x => x.AdditionalMetadata));

        response.AdditionalData.Should().ContainKey("custom_metadata");
        response.AdditionalData["custom_metadata"]
            .GetProperty("custom_metadata_value")
            .GetString()
            .Should()
            .Be("custom_metadata_value");
    }

    private async Task ExpectServerErrorResponse(HttpContext context)
    {
        context.Response.StatusCode.Should().Be(500);
        ExpectNoCacheJsonResponse(context);

        var response = await ReadResponseJsonAsync(context);

        response.GetProperty("error").GetString().Should().Be("server_error");
        response.GetProperty("error_description").GetString().Should().Be("An error occurred processing the request.");
    }

    private async Task ExpectErrorResponse(HttpContext context, DynamicClientManagementException exception)
    {
        context.Response.StatusCode.Should().Be((int)exception.StatusCode);
        ExpectNoCacheJsonResponse(context);

        var response = await ReadResponseJsonAsync(context);

        response.GetProperty("error").GetString().Should().Be(exception.Error);
        response.GetProperty("error_description").GetString().Should().Be(exception.ErrorDescription);
    }

    private static async Task<T> ReadResponseJsonAsync<T>(HttpContext context)
    {
        context.Response.Body.Seek(0, SeekOrigin.Begin);

        return await JsonSerializer.DeserializeAsync<T>(
            context.Response.Body,
            cancellationToken: TestContext.Current.CancellationToken);
    }

    private static RegistrationRequestParseResult CreateParseResult(RegisterRequestDTO requestDto)
    {
        return new RegistrationRequestParseResult
        {
            RequestDto = requestDto
        };
    }

    private class DynamicClientTestException : DynamicClientManagementException
    {
        public DynamicClientTestException() : base("test_error", "test_description")
        {
        }
    }
}
