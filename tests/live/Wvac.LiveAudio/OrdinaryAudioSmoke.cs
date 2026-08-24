using System.Runtime.InteropServices;
using System.Text.Json;
using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

internal enum OrdinaryAudioSmokeFailure
{
    None,
    ExplicitSelectorAndApprovalRequired,
    TargetEndpointsPresent,
    DefaultRenderMissing,
    DefaultCaptureMissing,
    RenderClientInitializationFailed,
    CaptureClientInitializationFailed,
    DefaultsChanged,
    RuntimeFailure
}

internal static class OrdinaryAudioSmokeFailureExtensions
{
    public static string ToPublicValue(this OrdinaryAudioSmokeFailure failure) => failure switch
    {
        OrdinaryAudioSmokeFailure.None => "none",
        OrdinaryAudioSmokeFailure.ExplicitSelectorAndApprovalRequired =>
            "explicit_selector_and_approval_required",
        OrdinaryAudioSmokeFailure.TargetEndpointsPresent => "target_endpoints_present",
        OrdinaryAudioSmokeFailure.DefaultRenderMissing => "default_render_missing",
        OrdinaryAudioSmokeFailure.DefaultCaptureMissing => "default_capture_missing",
        OrdinaryAudioSmokeFailure.RenderClientInitializationFailed =>
            "render_client_initialization_failed",
        OrdinaryAudioSmokeFailure.CaptureClientInitializationFailed =>
            "capture_client_initialization_failed",
        OrdinaryAudioSmokeFailure.DefaultsChanged => "defaults_changed",
        OrdinaryAudioSmokeFailure.RuntimeFailure => "runtime_failure",
        _ => throw new ArgumentOutOfRangeException(nameof(failure))
    };
}

internal sealed record OrdinaryAudioSmokeReport(
    OrdinaryAudioSmokeFailure Failure,
    int? TargetEndpointCount,
    bool DefaultRenderPresent,
    bool DefaultCapturePresent,
    bool RenderClientInitialized,
    bool CaptureClientInitialized,
    bool DefaultsUnchanged)
{
    public const string Schema = "WVAC_ORDINARY_AUDIO_SMOKE_V1";

    public bool Passed => Failure == OrdinaryAudioSmokeFailure.None;

    public int ExitCode => Failure switch
    {
        OrdinaryAudioSmokeFailure.None => Wvac.LiveAudio.ExitCode.Success,
        OrdinaryAudioSmokeFailure.DefaultsChanged =>
            Wvac.LiveAudio.ExitCode.DefaultEndpointChanged,
        OrdinaryAudioSmokeFailure.RuntimeFailure => Wvac.LiveAudio.ExitCode.RuntimeFailure,
        _ => Wvac.LiveAudio.ExitCode.PrerequisiteFailure
    };

    public object PublicDetails => new
    {
        schema = Schema,
        status = Passed ? "ordinary_audio_smoke_pass" : "ordinary_audio_smoke_failure",
        failure = Failure.ToPublicValue(),
        target_endpoint_count = TargetEndpointCount,
        default_render_present = DefaultRenderPresent,
        default_capture_present = DefaultCapturePresent,
        render_client_initialized = RenderClientInitialized,
        capture_client_initialized = CaptureClientInitialized,
        render_started = false,
        capture_started = false,
        rendered_frames = 0,
        captured_frames = 0,
        defaults_unchanged = DefaultsUnchanged
    };

    public static OrdinaryAudioSmokeReport RuntimeFailure() => new(
        OrdinaryAudioSmokeFailure.RuntimeFailure,
        null,
        false,
        false,
        false,
        false,
        false);

    public static OrdinaryAudioSmokeReport AuthorizationRequired() => new(
        OrdinaryAudioSmokeFailure.ExplicitSelectorAndApprovalRequired,
        null,
        false,
        false,
        false,
        false,
        true);
}

// Deliberately exposes initialization only: the runner cannot start a stream or access a buffer.
internal interface IOrdinaryAudioClientLease : IDisposable
{
    void Initialize();
}

internal interface IOrdinaryAudioSmokeBackend : IDisposable
{
    int CountTargetEndpoints();
    IOrdinaryAudioClientLease? OpenDefaultClient(DataFlow flow);
    bool DefaultsUnchanged();
}

internal static class OrdinaryAudioSmokeRunner
{
    public static OrdinaryAudioSmokeReport RunProduction()
    {
        // The standard software path has neither a stable endpoint selector nor
        // externally authenticated device-access approval. Return before the
        // Windows backend can enumerate/open a default microphone or speaker.
        return OrdinaryAudioSmokeReport.AuthorizationRequired();
    }

    internal static OrdinaryAudioSmokeReport Run(IOrdinaryAudioSmokeBackend backend)
    {
        ArgumentNullException.ThrowIfNull(backend);

        int? targetEndpointCount = null;
        var defaultRenderPresent = false;
        var defaultCapturePresent = false;
        var renderClientInitialized = false;
        var captureClientInitialized = false;
        var runtimeFailure = false;
        var renderInitializationFailed = false;
        var captureInitializationFailed = false;
        var defaultsReadSucceeded = false;
        IOrdinaryAudioClientLease? render = null;
        IOrdinaryAudioClientLease? capture = null;

        try
        {
            try
            {
                targetEndpointCount = backend.CountTargetEndpoints();
                if (targetEndpointCount < 0)
                {
                    runtimeFailure = true;
                    targetEndpointCount = null;
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                runtimeFailure = true;
            }

            if (targetEndpointCount is not null)
            {
                try
                {
                    render = backend.OpenDefaultClient(DataFlow.Render);
                    defaultRenderPresent = render is not null;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    runtimeFailure = true;
                }

                try
                {
                    capture = backend.OpenDefaultClient(DataFlow.Capture);
                    defaultCapturePresent = capture is not null;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    runtimeFailure = true;
                }
            }

            // A visible target endpoint makes this an invalid ordinary-device smoke. Opening the
            // defaults is read-only, but no AudioClient is initialized until the target count is 0.
            if (targetEndpointCount == 0)
            {
                if (render is not null)
                {
                    try
                    {
                        render.Initialize();
                        renderClientInitialized = true;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        renderInitializationFailed = true;
                    }
                }

                if (capture is not null)
                {
                    try
                    {
                        capture.Initialize();
                        captureClientInitialized = true;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        captureInitializationFailed = true;
                    }
                }
            }
        }
        finally
        {
            runtimeFailure |= !TryDispose(capture);
            runtimeFailure |= !TryDispose(render);
        }

        var defaultsUnchanged = false;
        try
        {
            defaultsUnchanged = backend.DefaultsUnchanged();
            defaultsReadSucceeded = true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            runtimeFailure = true;
        }

        var failure = SelectFailure(
            defaultsReadSucceeded,
            defaultsUnchanged,
            runtimeFailure,
            targetEndpointCount,
            defaultRenderPresent,
            defaultCapturePresent,
            renderInitializationFailed,
            captureInitializationFailed);

        return new OrdinaryAudioSmokeReport(
            failure,
            targetEndpointCount,
            defaultRenderPresent,
            defaultCapturePresent,
            renderClientInitialized,
            captureClientInitialized,
            defaultsUnchanged);
    }

    private static OrdinaryAudioSmokeFailure SelectFailure(
        bool defaultsReadSucceeded,
        bool defaultsUnchanged,
        bool runtimeFailure,
        int? targetEndpointCount,
        bool defaultRenderPresent,
        bool defaultCapturePresent,
        bool renderInitializationFailed,
        bool captureInitializationFailed)
    {
        if (!defaultsReadSucceeded)
        {
            return OrdinaryAudioSmokeFailure.RuntimeFailure;
        }
        if (!defaultsUnchanged)
        {
            return OrdinaryAudioSmokeFailure.DefaultsChanged;
        }
        if (runtimeFailure || targetEndpointCount is null)
        {
            return OrdinaryAudioSmokeFailure.RuntimeFailure;
        }
        if (targetEndpointCount != 0)
        {
            return OrdinaryAudioSmokeFailure.TargetEndpointsPresent;
        }
        if (!defaultRenderPresent)
        {
            return OrdinaryAudioSmokeFailure.DefaultRenderMissing;
        }
        if (!defaultCapturePresent)
        {
            return OrdinaryAudioSmokeFailure.DefaultCaptureMissing;
        }
        if (renderInitializationFailed)
        {
            return OrdinaryAudioSmokeFailure.RenderClientInitializationFailed;
        }
        if (captureInitializationFailed)
        {
            return OrdinaryAudioSmokeFailure.CaptureClientInitializationFailed;
        }
        return OrdinaryAudioSmokeFailure.None;
    }

    private static bool TryDispose(IDisposable? disposable)
    {
        if (disposable is null)
        {
            return true;
        }
        try
        {
            disposable.Dispose();
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }
}

internal sealed class WindowsOrdinaryAudioSmokeBackend : IOrdinaryAudioSmokeBackend
{
    private const int EndpointNotFoundHResult = unchecked((int)0x80070490);
    private readonly DefaultEndpointSnapshot _defaults;
    private readonly MMDeviceEnumerator _enumerator;
    private bool _disposed;

    public WindowsOrdinaryAudioSmokeBackend()
    {
        _defaults = DefaultEndpointSnapshot.TakeStrict();
        try
        {
            _enumerator = new MMDeviceEnumerator();
        }
        catch
        {
            _defaults.Dispose();
            throw;
        }
    }

    public int CountTargetEndpoints() => EndpointSet.InspectVisibility().CandidateCount;

    public IOrdinaryAudioClientLease? OpenDefaultClient(DataFlow flow)
    {
        if (flow is not (DataFlow.Render or DataFlow.Capture))
        {
            throw new ArgumentOutOfRangeException(nameof(flow));
        }
        try
        {
            var endpoint = _enumerator.GetDefaultAudioEndpoint(flow, Role.Multimedia);
            return new WindowsOrdinaryAudioClientLease(endpoint);
        }
        catch (COMException ex) when (ex.HResult == EndpointNotFoundHResult)
        {
            return null;
        }
    }

    public bool DefaultsUnchanged() => _defaults.IsUnchangedStrict();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        try
        {
            _enumerator.Dispose();
        }
        finally
        {
            _defaults.Dispose();
        }
    }
}

internal sealed class WindowsOrdinaryAudioClientLease : IOrdinaryAudioClientLease
{
    private readonly MMDevice _endpoint;
    private readonly AudioClient _client;
    private bool _initialized;
    private bool _disposed;

    public WindowsOrdinaryAudioClientLease(MMDevice endpoint)
    {
        _endpoint = endpoint;
        try
        {
            _client = endpoint.AudioClient;
        }
        catch
        {
            endpoint.Dispose();
            throw;
        }
    }

    public void Initialize()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_initialized)
        {
            throw new InvalidOperationException("AudioClient initialization is single-use.");
        }

        var mixFormat = _client.MixFormat;
        _client.Initialize(
            AudioClientShareMode.Shared,
            AudioClientStreamFlags.NoPersist,
            0,
            0,
            mixFormat,
            Guid.Empty);
        _initialized = true;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        try
        {
            _client.Dispose();
        }
        finally
        {
            _endpoint.Dispose();
        }
    }
}

internal sealed record OrdinaryAudioSmokeSelfTestResult(bool Passed, object PublicDetails);

internal static class OrdinaryAudioSmokeSelfTests
{
    public static OrdinaryAudioSmokeSelfTestResult Run()
    {
        var successBackend = FakeBackend.Create();
        var success = OrdinaryAudioSmokeRunner.Run(successBackend);
        using var successJson = JsonDocument.Parse(JsonSerializer.Serialize(success.PublicDetails));
        var successRoot = successJson.RootElement;
        var publicContractPass =
            successRoot.GetProperty("schema").GetString() == OrdinaryAudioSmokeReport.Schema &&
            successRoot.GetProperty("status").GetString() == "ordinary_audio_smoke_pass" &&
            successRoot.GetProperty("failure").GetString() == "none" &&
            successRoot.GetProperty("target_endpoint_count").GetInt32() == 0 &&
            successRoot.GetProperty("default_render_present").GetBoolean() &&
            successRoot.GetProperty("default_capture_present").GetBoolean() &&
            successRoot.GetProperty("render_client_initialized").GetBoolean() &&
            successRoot.GetProperty("capture_client_initialized").GetBoolean() &&
            !successRoot.GetProperty("render_started").GetBoolean() &&
            !successRoot.GetProperty("capture_started").GetBoolean() &&
            successRoot.GetProperty("rendered_frames").GetInt32() == 0 &&
            successRoot.GetProperty("captured_frames").GetInt32() == 0 &&
            successRoot.GetProperty("defaults_unchanged").GetBoolean();
        var successPass = success.Passed && success.ExitCode == ExitCode.Success &&
            success.TargetEndpointCount == 0 && success.DefaultRenderPresent &&
            success.DefaultCapturePresent && success.RenderClientInitialized &&
            success.CaptureClientInitialized && success.DefaultsUnchanged &&
            successBackend.Render.InitializeCalls == 1 &&
            successBackend.Capture.InitializeCalls == 1 && publicContractPass;

        var productionDenied = OrdinaryAudioSmokeRunner.RunProduction();
        var productionAuthorizationGuard = productionDenied.Failure ==
                OrdinaryAudioSmokeFailure.ExplicitSelectorAndApprovalRequired &&
            productionDenied.ExitCode == ExitCode.PrerequisiteFailure &&
            productionDenied.TargetEndpointCount is null &&
            !productionDenied.DefaultRenderPresent && !productionDenied.DefaultCapturePresent &&
            !productionDenied.RenderClientInitialized &&
            !productionDenied.CaptureClientInitialized;

        var targetBackend = FakeBackend.Create(targetEndpointCount: 4);
        var target = OrdinaryAudioSmokeRunner.Run(targetBackend);
        var targetGuardPass = target.Failure ==
                OrdinaryAudioSmokeFailure.TargetEndpointsPresent &&
            target.DefaultRenderPresent && target.DefaultCapturePresent &&
            !target.RenderClientInitialized && !target.CaptureClientInitialized &&
            targetBackend.Render.InitializeCalls == 0 &&
            targetBackend.Capture.InitializeCalls == 0;

        var missingRenderBackend = FakeBackend.Create(renderPresent: false);
        var missingRender = OrdinaryAudioSmokeRunner.Run(missingRenderBackend);
        var missingRenderPass = missingRender.Failure ==
                OrdinaryAudioSmokeFailure.DefaultRenderMissing &&
            !missingRender.DefaultRenderPresent && missingRender.DefaultCapturePresent &&
            missingRenderBackend.Capture.InitializeCalls == 1;

        var missingCaptureBackend = FakeBackend.Create(capturePresent: false);
        var missingCapture = OrdinaryAudioSmokeRunner.Run(missingCaptureBackend);
        var missingCapturePass = missingCapture.Failure ==
                OrdinaryAudioSmokeFailure.DefaultCaptureMissing &&
            missingCapture.DefaultRenderPresent && !missingCapture.DefaultCapturePresent &&
            missingCaptureBackend.Render.InitializeCalls == 1;

        var renderFailureBackend = FakeBackend.Create(renderInitializationThrows: true);
        var renderFailure = OrdinaryAudioSmokeRunner.Run(renderFailureBackend);
        var renderFailurePass = renderFailure.Failure ==
                OrdinaryAudioSmokeFailure.RenderClientInitializationFailed &&
            !renderFailure.RenderClientInitialized &&
            renderFailure.CaptureClientInitialized;

        var captureFailureBackend = FakeBackend.Create(captureInitializationThrows: true);
        var captureFailure = OrdinaryAudioSmokeRunner.Run(captureFailureBackend);
        var captureFailurePass = captureFailure.Failure ==
                OrdinaryAudioSmokeFailure.CaptureClientInitializationFailed &&
            captureFailure.RenderClientInitialized &&
            !captureFailure.CaptureClientInitialized;

        var changedBackend = FakeBackend.Create(defaultsUnchanged: false);
        var changed = OrdinaryAudioSmokeRunner.Run(changedBackend);
        var defaultsChangedPass = changed.Failure == OrdinaryAudioSmokeFailure.DefaultsChanged &&
            changed.ExitCode == ExitCode.DefaultEndpointChanged && !changed.DefaultsUnchanged;

        var runtimeBackend = FakeBackend.Create(openRenderThrows: true);
        var runtime = OrdinaryAudioSmokeRunner.Run(runtimeBackend);
        var runtimeJson = JsonSerializer.Serialize(runtime.PublicDetails);
        var runtimeRedactionPass = runtime.Failure == OrdinaryAudioSmokeFailure.RuntimeFailure &&
            runtime.ExitCode == ExitCode.RuntimeFailure &&
            !runtimeJson.Contains(FakeBackend.PrivateMarker, StringComparison.Ordinal);

        var clientApiNames = typeof(IOrdinaryAudioClientLease).GetMethods()
            .Select(method => method.Name)
            .ToHashSet(StringComparer.Ordinal);
        var initializationOnlyApi = clientApiNames.Contains(nameof(IOrdinaryAudioClientLease.Initialize)) &&
            !clientApiNames.Contains("Start") && !clientApiNames.Contains("Read") &&
            !clientApiNames.Contains("Write") && !clientApiNames.Contains("GetBuffer") &&
            !clientApiNames.Contains("ReleaseBuffer");
        var fixedFailureEnum = Enum.GetValues<OrdinaryAudioSmokeFailure>()
            .Select(failure => failure.ToPublicValue())
            .Order(StringComparer.Ordinal)
            .SequenceEqual(new[]
            {
                "capture_client_initialization_failed",
                "default_capture_missing",
                "default_render_missing",
                "defaults_changed",
                "explicit_selector_and_approval_required",
                "none",
                "render_client_initialization_failed",
                "runtime_failure",
                "target_endpoints_present"
            }, StringComparer.Ordinal);

        var passed = successPass && targetGuardPass && missingRenderPass && missingCapturePass &&
            renderFailurePass && captureFailurePass && defaultsChangedPass &&
            runtimeRedactionPass && initializationOnlyApi && fixedFailureEnum &&
            productionAuthorizationGuard;
        return new OrdinaryAudioSmokeSelfTestResult(passed, new
        {
            pass_path = successPass,
            production_requires_explicit_selector_and_approval =
                productionAuthorizationGuard,
            target_endpoint_guard = targetGuardPass,
            missing_defaults_fail_closed = missingRenderPass && missingCapturePass,
            initialization_failure_classification = renderFailurePass && captureFailurePass,
            defaults_drift_fails_closed = defaultsChangedPass,
            runtime_identity_redacted = runtimeRedactionPass,
            initialization_only_api = initializationOnlyApi,
            fixed_public_contract = publicContractPass && fixedFailureEnum,
            virtual_evidence_not_real_audio_proof = true
        });
    }

    private sealed class FakeBackend : IOrdinaryAudioSmokeBackend
    {
        public const string PrivateMarker = "raw-private-endpoint-marker";

        private readonly int _targetEndpointCount;
        private readonly bool _renderPresent;
        private readonly bool _capturePresent;
        private readonly bool _defaultsUnchanged;
        private readonly bool _openRenderThrows;

        private FakeBackend(
            int targetEndpointCount,
            bool renderPresent,
            bool capturePresent,
            bool defaultsUnchanged,
            bool openRenderThrows,
            bool renderInitializationThrows,
            bool captureInitializationThrows)
        {
            _targetEndpointCount = targetEndpointCount;
            _renderPresent = renderPresent;
            _capturePresent = capturePresent;
            _defaultsUnchanged = defaultsUnchanged;
            _openRenderThrows = openRenderThrows;
            Render = new FakeClient(renderInitializationThrows);
            Capture = new FakeClient(captureInitializationThrows);
        }

        public FakeClient Render { get; }
        public FakeClient Capture { get; }

        public static FakeBackend Create(
            int targetEndpointCount = 0,
            bool renderPresent = true,
            bool capturePresent = true,
            bool defaultsUnchanged = true,
            bool openRenderThrows = false,
            bool renderInitializationThrows = false,
            bool captureInitializationThrows = false) => new(
                targetEndpointCount,
                renderPresent,
                capturePresent,
                defaultsUnchanged,
                openRenderThrows,
                renderInitializationThrows,
                captureInitializationThrows);

        public int CountTargetEndpoints() => _targetEndpointCount;

        public IOrdinaryAudioClientLease? OpenDefaultClient(DataFlow flow)
        {
            if (flow == DataFlow.Render)
            {
                if (_openRenderThrows)
                {
                    throw new InvalidOperationException(PrivateMarker);
                }
                return _renderPresent ? Render : null;
            }
            if (flow == DataFlow.Capture)
            {
                return _capturePresent ? Capture : null;
            }
            throw new ArgumentOutOfRangeException(nameof(flow));
        }

        public bool DefaultsUnchanged() => _defaultsUnchanged;
        public void Dispose() { }
    }

    internal sealed class FakeClient(bool initializationThrows) : IOrdinaryAudioClientLease
    {
        public int InitializeCalls { get; private set; }

        public void Initialize()
        {
            InitializeCalls++;
            if (initializationThrows)
            {
                throw new InvalidOperationException(FakeBackend.PrivateMarker);
            }
        }

        public void Dispose() { }
    }
}
