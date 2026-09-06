using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Wvac.FirstSoundSignerProbe;

internal static class ChildProcess
{
    private static readonly JsonSerializerOptions Wire = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
        MaxDepth = 4,
    };

    internal static string Executable()
    {
        string? path = Environment.ProcessPath;
        if (path is null || Path.GetFileName(path) != "Wvac.FirstSoundSignerProbe.exe")
            throw new ProbeFailure("use_built_apphost_executable");
        return path;
    }

    internal static SignResult Run(SignStage stage, string digest)
    {
        ProcessStartInfo start = new(Executable())
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        };
        start.ArgumentList.Add("--sign-child");
        start.ArgumentList.Add(Probe.StageName(stage));
        start.ArgumentList.Add(digest); // Public-key digest only, never private material.
        using Process child = Process.Start(start) ?? throw new ProbeFailure("child_not_started");
        try
        {
            Task<string> output = ReadBounded(child.StandardOutput);
            Task<string> error = ReadBounded(child.StandardError);
            int timeout = stage is SignStage.SilentBefore or SignStage.SilentAfter ? 15000 : 120000;
            bool completed = child.WaitForExit(timeout);
            if (!completed)
            {
                child.Kill(entireProcessTree: true);
                if (!child.WaitForExit(10000)) throw new ProbeFailure("child_exit_unknown");
            }
            if (!Task.WaitAll([output, error], 10000)) throw new ProbeFailure("child_drain_unknown");
            if (!completed) throw new ProbeFailure("child_timeout_no_retry");
            if (child.ExitCode != 0 || error.Result.Length != 0)
                throw new ProbeFailure("child_failed_no_retry");
            return Parse(output.Result);
        }
        finally
        {
            bool exited = false;
            try
            {
                if (!child.HasExited) child.Kill(entireProcessTree: true);
                exited = child.WaitForExit(10000);
            }
            catch (Exception error) when (error is not OutOfMemoryException) { }
            if (!exited) throw new ProbeFailure("child_exit_unknown");
        }
    }

    internal static SignResult Parse(string text)
    {
        if (text.Length > 4096) throw new ProbeFailure("child_output_limit");
        using JsonDocument document = JsonDocument.Parse(text);
        string[] fields = ["Stage", "Status", "SignatureLength", "Verified", "KeyMatched", "Api"];
        if (document.RootElement.ValueKind != JsonValueKind.Object) throw new ProbeFailure("child_wire");
        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (JsonProperty property in document.RootElement.EnumerateObject())
            if (!fields.Contains(property.Name) || !seen.Add(property.Name))
                throw new ProbeFailure("child_wire");
        if (seen.Count != fields.Length) throw new ProbeFailure("child_wire");
        return JsonSerializer.Deserialize<SignResult>(text, Wire) ?? throw new ProbeFailure("child_wire");
    }

    private static async Task<string> ReadBounded(StreamReader reader)
    {
        char[] buffer = new char[4097];
        int total = 0;
        while (total < buffer.Length)
        {
            int count = await reader.ReadAsync(buffer.AsMemory(total));
            if (count == 0) return new string(buffer, 0, total);
            total += count;
        }
        throw new ProbeFailure("child_output_limit");
    }
}
