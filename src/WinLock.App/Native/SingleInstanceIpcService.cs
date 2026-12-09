using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WinLock.App.Native;

/// <summary>
/// Signals an already-running WinLock tray instance to focus and open the Dashboard
/// when the user launches WinLock.exe again.
/// </summary>
public sealed class SingleInstanceIpcService : IDisposable
{
    private const string PipeName = "WinLock_ActivatePipe_9E7B4F2A";
    private const string ActivateCommand = "ACTIVATE";

    private readonly CancellationTokenSource _cts = new();
    private Task? _listenTask;
    private bool _disposed;

    public static bool TrySignalExistingInstance(int timeoutMs = 800)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
            client.Connect(timeoutMs);
            byte[] payload = Encoding.UTF8.GetBytes(ActivateCommand + "\n");
            client.Write(payload, 0, payload.Length);
            client.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void StartListening(Action onActivate)
    {
        ArgumentNullException.ThrowIfNull(onActivate);
        if (_disposed || _listenTask is not null)
        {
            return;
        }

        _listenTask = Task.Run(() => ListenLoopAsync(onActivate, _cts.Token));
    }

    private static async Task ListenLoopAsync(Action onActivate, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var server = new NamedPipeServerStream(
                    PipeName,
                    PipeDirection.In,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                using var reader = new StreamReader(server, Encoding.UTF8);
                string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (string.Equals(line?.Trim(), ActivateCommand, StringComparison.Ordinal))
                {
                    onActivate();
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(150, ct).ConfigureAwait(false);
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try { _cts.Cancel(); } catch { /* ignore */ }
        _cts.Dispose();
    }
}
