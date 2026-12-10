using Microsoft.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.DbContexts;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Options;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Stores;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.TokenCleanup;

using Open.IdentityServer.DynamicClientManagement.Stores;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.Configuration;

/// <summary>
/// Extension methods to add EF database support to Open IdentityServer Dynamic Client Management.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers the EF dynamic client store. The default client lookup resolves this store in the same scope.

    /// </summary>
    /// <param name="services"></param>
    /// <returns></returns>
    public static IServiceCollection AddDynamicClientManagementStore(this IServiceCollection services)
    {
        services.AddScoped<IDynamicClientManagementStore, DynamicClientManagementStore>();
        return services;
    }

    /// <summary>Adds the separate EF registration-token store and its database context.</summary>
    public static IServiceCollection AddDynamicClientManagementTokenStore(
        this IServiceCollection services,
        Action<DbContextOptionsBuilder> configureDbContext)
        => services.AddDynamicClientManagementTokenStore(configureDbContext, _ => { });

    /// <summary>Adds the registration-token store and configures automatic cleanup.</summary>
    public static IServiceCollection AddDynamicClientManagementTokenStore(
        this IServiceCollection services,
        Action<DbContextOptionsBuilder> configureDbContext,
        Action<DynamicClientManagementTokenCleanupOptions> configureCleanup)
    {
        ArgumentNullException.ThrowIfNull(configureDbContext);
        ArgumentNullException.ThrowIfNull(configureCleanup);
        services.AddDbContext<DynamicClientManagementTokenDbContext>(configureDbContext);
        services.AddScoped<IDynamicClientManagementTokenStore, DynamicClientManagementTokenStore>();
        services.Configure(configureCleanup);
        services.AddTransient<DynamicClientManagementTokenCleanupService>();
        services.AddHostedService<DynamicClientManagementTokenCleanupHost>();
        return services;
    }
}

