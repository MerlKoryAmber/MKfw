using System.Text.Json;

namespace MkFw.Server.Agents.Monitoring;

/// <summary>Чтение JSON-тела с жёстким лимитом байт (без Content-Length — тоже 413 при превышении).</summary>
public static class LimitedRequestBody
{
    public static async Task<(T? Body, bool TooLarge, bool BadJson)> ReadJsonAsync<T>(
        HttpRequest request,
        int maxBytes,
        JsonSerializerOptions options,
        CancellationToken cancellationToken)
        where T : class
    {
        if (request.ContentLength is long len && len > maxBytes)
        {
            return (null, true, false);
        }

        await using var limited = new SizeLimitedStream(request.Body, maxBytes);
        try
        {
            var body = await JsonSerializer.DeserializeAsync<T>(limited, options, cancellationToken)
                .ConfigureAwait(false);
            return (body, false, false);
        }
        catch (PayloadTooLargeException)
        {
            // дочитать/сбросить остаток не обязательно — соединение оборвётся на уровне Kestrel при необходимости
            return (null, true, false);
        }
        catch (JsonException)
        {
            return (null, false, true);
        }
    }

    private sealed class SizeLimitedStream(Stream inner, long maxBytes) : Stream
    {
        private long _read;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            EnsureRoom(count);
            var n = inner.Read(buffer, offset, count);
            _read += n;
            if (_read > maxBytes) throw new PayloadTooLargeException();
            return n;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            EnsureRoom(buffer.Length);
            var n = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            _read += n;
            if (_read > maxBytes) throw new PayloadTooLargeException();
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private void EnsureRoom(int upcoming)
        {
            if (_read + upcoming > maxBytes + 1)
            {
                // разрешаем один лишний байт, чтобы отличить ровно max от overflow при чтении
            }
        }
    }

    private sealed class PayloadTooLargeException : Exception;
}
