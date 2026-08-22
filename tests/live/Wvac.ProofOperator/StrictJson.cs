using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Wvac.ProofOperator;

internal static class StrictJson
{
    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    internal static byte[] ReadBounded(Stream input, int maximumBytes)
    {
        using MemoryStream buffer = new(capacity: Math.Min(maximumBytes + 1, 64 * 1024));
        byte[] rented = ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            int total = 0;
            while (true)
            {
                int remaining = maximumBytes + 1 - total;
                int read = input.Read(rented, 0, Math.Min(rented.Length, remaining));
                if (read == 0)
                {
                    break;
                }

                buffer.Write(rented, 0, read);
                total += read;
                if (total > maximumBytes)
                {
                    throw new OperatorException(OperatorReason.InvalidRequest);
                }
            }

            byte[] bytes = buffer.ToArray();
            ValidateUtf8(bytes);
            return bytes;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rented);
            ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }

    internal static JsonDocument Parse(byte[] bytes)
    {
        if (bytes.Length == 0 || bytes.AsSpan().IndexOf((byte)0) >= 0)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        try
        {
            JsonDocument document = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 24,
            });
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                document.Dispose();
                throw new OperatorException(OperatorReason.InvalidRequest);
            }

            return document;
        }
        catch (JsonException)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }

    internal static Dictionary<string, JsonElement> RequireObject(
        JsonElement element,
        params string[] exactNames)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        HashSet<string> expected = new(exactNames, StringComparer.Ordinal);
        Dictionary<string, JsonElement> values = new(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (!expected.Contains(property.Name) || !values.TryAdd(property.Name, property.Value))
            {
                throw new OperatorException(OperatorReason.InvalidRequest);
            }
        }

        if (values.Count != expected.Count)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return values;
    }

    internal static string RequireString(JsonElement element, int maximumLength = 128)
    {
        if (element.ValueKind != JsonValueKind.String)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        string value = element.GetString()!;
        if (value.Length == 0 || value.Length > maximumLength || value.IndexOf('\0') >= 0)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return value;
    }

    internal static string RequireLiteral(JsonElement element, string expected)
    {
        string value = RequireString(element, expected.Length);
        if (!string.Equals(value, expected, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return value;
    }

    internal static string RequireOneOf(JsonElement element, params string[] allowed)
    {
        string value = RequireString(element);
        if (!allowed.Contains(value, StringComparer.Ordinal))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return value;
    }

    internal static string RequireRunId(JsonElement element)
    {
        string value = RequireString(element, 36);
        if (!ContractPatterns.IsRunId(value))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return value;
    }

    internal static string RequireSha256(JsonElement element)
    {
        string value = RequireString(element, 64);
        if (!ContractPatterns.IsSha256(value))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return value;
    }

    internal static string RequireGitObject(JsonElement element)
    {
        string value = RequireString(element, 40);
        if (!ContractPatterns.IsGitObject(value))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return value;
    }

    internal static bool RequireBoolean(JsonElement element)
    {
        return element.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => throw new OperatorException(OperatorReason.InvalidRequest),
        };
    }

    internal static int RequireInteger(JsonElement element, int minimum, int maximum)
    {
        if (!element.TryGetInt32(out int value) || value < minimum || value > maximum)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        return value;
    }

    internal static JsonElement ToElement<T>(T value) => JsonSerializer.SerializeToElement(value);

    internal static byte[] Canonicalize(JsonElement element)
    {
        ArrayBufferWriter<byte> buffer = new();
        using (Utf8JsonWriter writer = new(buffer, new JsonWriterOptions
        {
            Indented = false,
            SkipValidation = false,
        }))
        {
            WriteCanonical(writer, element);
        }

        return buffer.WrittenSpan.ToArray();
    }

    internal static string Sha256Hex(ReadOnlySpan<byte> value) =>
        Convert.ToHexString(SHA256.HashData(value)).ToLowerInvariant();

    private static void ValidateUtf8(byte[] bytes)
    {
        if (bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        try
        {
            _ = StrictUtf8.GetCharCount(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }

    private static void WriteCanonical(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                {
                    List<JsonProperty> properties = [];
                    HashSet<string> names = new(StringComparer.Ordinal);
                    foreach (JsonProperty property in element.EnumerateObject())
                    {
                        if (!names.Add(property.Name))
                        {
                            throw new OperatorException(OperatorReason.InvalidRequest);
                        }

                        properties.Add(property);
                    }

                    properties.Sort(static (left, right) => StringComparer.Ordinal.Compare(left.Name, right.Name));
                    writer.WriteStartObject();
                    foreach (JsonProperty property in properties)
                    {
                        writer.WritePropertyName(property.Name);
                        WriteCanonical(writer, property.Value);
                    }

                    writer.WriteEndObject();
                    break;
                }

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (JsonElement child in element.EnumerateArray())
                {
                    WriteCanonical(writer, child);
                }

                writer.WriteEndArray();
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(element.GetString());
                break;
            case JsonValueKind.True:
                writer.WriteBooleanValue(true);
                break;
            case JsonValueKind.False:
                writer.WriteBooleanValue(false);
                break;
            case JsonValueKind.Null:
                writer.WriteNullValue();
                break;
            case JsonValueKind.Number:
                if (element.TryGetInt64(out long integer))
                {
                    writer.WriteNumberValue(integer);
                }
                else if (element.TryGetDecimal(out decimal exactDecimal))
                {
                    writer.WriteNumberValue(exactDecimal);
                }
                else if (element.TryGetDouble(out double finiteDouble) && double.IsFinite(finiteDouble))
                {
                    writer.WriteNumberValue(finiteDouble);
                }
                else
                {
                    throw new OperatorException(OperatorReason.InvalidRequest);
                }

                break;
            default:
                throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}
