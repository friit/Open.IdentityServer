// Copyright (c) 2026, Rock Solid Knowledge Ltd
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using AwesomeAssertions;
using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.Options;
using Open.IdentityServer.DynamicClientManagement.EntityFramework.TokenCleanup;
using OptionsFactory = Microsoft.Extensions.Options.Options;

namespace Open.IdentityServer.DynamicClientManagement.EntityFramework.UnitTests.TokenCleanup;

public class DynamicClientManagementTokenCleanupHostTests
{
    private readonly FakeTimeProvider _clock = new();
    private readonly RecordingLogger _logger = new();
    private readonly DynamicClientManagementTokenCleanupOptions _options = new()
    {
        EnableTokenCleanup = true,
        TokenCleanupInterval = 60,
        FuzzTokenCleanupStart = false
    };

    [Fact]
    public void FuzzTokenCleanupStart_should_default_to_true()
    {
        new DynamicClientManagementTokenCleanupOptions().FuzzTokenCleanupStart.Should().BeTrue();
    }

    [Fact]
    public async Task When_fuzz_disabled_should_run_once_per_interval()
    {
        using var cancellation = new CancellationTokenSource();
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = CreateSut(provider, cancellation, completedDelays: 3);

        await sut.RunAsync();

        sut.Delays.Should().AllBeEquivalentTo(TimeSpan.FromSeconds(60));
        sut.Runs.Should().Be(3);
    }

    [Fact]
    public async Task When_fuzz_enabled_should_delay_the_first_run_by_the_fuzz()
    {
        _options.FuzzTokenCleanupStart = true;
        using var cancellation = new CancellationTokenSource();
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = CreateSut(provider, cancellation, completedDelays: 3, fuzzSeconds: 42);

        await sut.RunAsync();

        sut.Delays.Should().Equal(TimeSpan.FromSeconds(42), TimeSpan.FromSeconds(60),
            TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60));
        sut.Runs.Should().Be(2);
    }

    [Fact]
    public void Fuzz_should_fall_within_one_interval()
    {
        using var cancellation = new CancellationTokenSource();
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = CreateSut(provider, cancellation, completedDelays: 0);

        var samples = Enumerable.Range(0, 1000).Select(_ => sut.BaseFuzzDelaySeconds()).ToArray();

        samples.Should().AllSatisfy(value => value.Should().BeInRange(0, 59));
        samples.Distinct().Should().HaveCountGreaterThan(1);
    }

    [Theory]
    [InlineData(20, 40, false)]
    [InlineData(90, 0, true)]
    public async Task Should_measure_the_interval_from_the_start_of_each_run(
        int runSeconds, int expectedDelaySeconds, bool warning)
    {
        using var cancellation = new CancellationTokenSource();
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = CreateSut(provider, cancellation, completedDelays: 2, runDuration: TimeSpan.FromSeconds(runSeconds));

        await sut.RunAsync();

        sut.Delays.Should().Equal(TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(expectedDelaySeconds),
            TimeSpan.FromSeconds(expectedDelaySeconds));
        _logger.Levels.Contains(LogLevel.Warning).Should().Be(warning);
    }

    [Fact]
    public async Task When_cleanup_fails_should_log_and_continue()
    {
        using var cancellation = new CancellationTokenSource();
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = CreateSut(provider, cancellation, completedDelays: 2);
        sut.FailFirstRun = true;

        await sut.RunAsync();

        sut.Runs.Should().Be(2);
        _logger.Levels.Should().Contain(LogLevel.Error);
        _logger.Levels.Should().Contain(LogLevel.Information);
    }

    [Fact]
    public async Task When_cancelled_during_cleanup_should_stop_without_logging_an_error()
    {
        using var cancellation = new CancellationTokenSource();
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = CreateSut(provider, cancellation, completedDelays: 2);
        sut.CancelDuringRun = true;

        await sut.RunAsync();

        sut.Runs.Should().Be(1);
        _logger.Levels.Should().NotContain(LogLevel.Error);
    }

    [Fact]
    public async Task When_cancelled_after_a_long_run_should_not_repeat_a_zero_delay()
    {
        using var cancellation = new CancellationTokenSource();
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = CreateSut(provider, cancellation, completedDelays: 2, runDuration: TimeSpan.FromSeconds(90));
        sut.CancelAfterRun = true;

        await sut.RunAsync();

        sut.Runs.Should().Be(1);
        sut.Delays.Should().Equal(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task Real_delay_uses_configured_clock_and_stops_when_cancelled()
    {
        using var provider = new ServiceCollection().BuildServiceProvider();
        using var sut = new ClockDrivenCleanupHost(
            provider.GetRequiredService<IServiceScopeFactory>(), _options, _clock);
        await sut.StartAsync(TestContext.Current.CancellationToken);
        try
        {
            var delay = await sut.Delays.Reader.ReadAsync(TestContext.Current.CancellationToken)
                .AsTask().WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            delay.Should().Be(TimeSpan.FromSeconds(60));
            _clock.Advance(TimeSpan.FromSeconds(59));
            sut.Runs.Should().Be(0);
            _clock.Advance(TimeSpan.FromSeconds(1));
            await sut.Ran.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            sut.Runs.Should().Be(1);
            await sut.Delays.Reader.ReadAsync(TestContext.Current.CancellationToken)
                .AsTask().WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        }
        finally
        {
            await sut.StopAsync(TestContext.Current.CancellationToken);
        }
    }

    private TestableCleanupHost CreateSut(
        IServiceProvider provider, CancellationTokenSource cancellation, int completedDelays,
        TimeSpan runDuration = default, int fuzzSeconds = 0) =>
        new(provider.GetRequiredService<IServiceScopeFactory>(), _options, _logger, _clock,
            cancellation, completedDelays, runDuration, fuzzSeconds);

    private sealed class TestableCleanupHost(
        IServiceScopeFactory scopeFactory,
        DynamicClientManagementTokenCleanupOptions options,
        ILogger<DynamicClientManagementTokenCleanupHost> logger,
        FakeTimeProvider clock,
        CancellationTokenSource cancellation,
        int completedDelays,
        TimeSpan runDuration,
        int fuzzSeconds)
        : DynamicClientManagementTokenCleanupHost(scopeFactory, OptionsFactory.Create(options), logger, clock)
    {
        public List<TimeSpan> Delays { get; } = [];
        public int Runs { get; private set; }
        public bool FailFirstRun { get; set; }
        public bool CancelDuringRun { get; set; }
        public bool CancelAfterRun { get; set; }
        public Task RunAsync() => ExecuteAsync(cancellation.Token);
        public int BaseFuzzDelaySeconds() => base.GetFuzzDelaySeconds();
        protected override int GetFuzzDelaySeconds() => fuzzSeconds;

        protected override Task Delay(TimeSpan delay, CancellationToken cancellationToken)
        {
            Delays.Add(delay);
            if (Delays.Count <= completedDelays) return Task.CompletedTask;
            cancellation.Cancel();
            return Task.FromCanceled(cancellationToken);
        }

        protected override Task RemoveExpiredTokensAsync(CancellationToken cancellationToken)
        {
            Runs++;
            clock.Advance(runDuration);
            if (CancelDuringRun)
            {
                cancellation.Cancel();
                return Task.FromCanceled(cancellationToken);
            }
            if (FailFirstRun && Runs == 1) throw new InvalidOperationException("Cleanup failed");
            if (CancelAfterRun) cancellation.Cancel();
            return Task.CompletedTask;
        }
    }

    private sealed class ClockDrivenCleanupHost(
        IServiceScopeFactory scopeFactory,
        DynamicClientManagementTokenCleanupOptions options,
        FakeTimeProvider clock)
        : DynamicClientManagementTokenCleanupHost(scopeFactory, OptionsFactory.Create(options),
            NullLogger<DynamicClientManagementTokenCleanupHost>.Instance, clock)
    {
        public Channel<TimeSpan> Delays { get; } = Channel.CreateUnbounded<TimeSpan>();
        public TaskCompletionSource Ran { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Runs { get; private set; }

        protected override Task Delay(TimeSpan delay, CancellationToken cancellationToken)
        {
            var task = base.Delay(delay, cancellationToken);
            Delays.Writer.TryWrite(delay);
            return task;
        }

        protected override Task RemoveExpiredTokensAsync(CancellationToken cancellationToken)
        {
            Runs++;
            Ran.TrySetResult();
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingLogger : ILogger<DynamicClientManagementTokenCleanupHost>
    {
        public List<LogLevel> Levels { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Levels.Add(logLevel);
    }
}
