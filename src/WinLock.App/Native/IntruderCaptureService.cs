using System;
using System.Threading;
using System.Threading.Tasks;
using Windows.Media.Capture;
using Windows.Media.MediaProperties;
using Windows.Storage.Streams;
using WinLock.Core.Models;
using WinLock.Core.Services;

namespace WinLock.App.Native;

/// <summary>
/// Handles optional webcam snapshot capture via Windows MediaCapture when repeated authentication
/// failures cross the configured intruder alert threshold. Fails gracefully if no camera is present.
/// </summary>
public static class IntruderCaptureHelper
{
    private static readonly SemaphoreSlim CaptureGate = new(1, 1);

    public static async Task TryRecordFailureAsync(
        LockCoordinator coordinator,
        string target,
        string method,
        int consecutiveFailures)
    {
        if (!coordinator.ShouldTriggerIntruderAlert(consecutiveFailures))
        {
            return;
        }

        AppSettings settings = coordinator.GetSettings();
        byte[]? photoBytes = null;

        if (settings.CaptureIntruderPhoto)
        {
            photoBytes = await TryCaptureJpegPhotoAsync().ConfigureAwait(false);
        }

        coordinator.RecordIntruderAlert(target, method, consecutiveFailures, photoBytes);
    }

    private static async Task<byte[]?> TryCaptureJpegPhotoAsync()
    {
        if (!await CaptureGate.WaitAsync(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false))
        {
            return null;
        }

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            using var capture = new MediaCapture();

            var initSettings = new MediaCaptureInitializationSettings
            {
                StreamingCaptureMode = StreamingCaptureMode.Video,
                MemoryPreference = MediaCaptureMemoryPreference.Cpu
            };

            Task initTask = capture.InitializeAsync(initSettings).AsTask();
            Task completed = await Task.WhenAny(initTask, Task.Delay(Timeout.Infinite, cts.Token)).ConfigureAwait(false);
            if (completed != initTask)
            {
                return null;
            }

            await initTask.ConfigureAwait(false);

            using var memStream = new InMemoryRandomAccessStream();
            await capture.CapturePhotoToStreamAsync(ImageEncodingProperties.CreateJpeg(), memStream)
                .AsTask(cts.Token)
                .ConfigureAwait(false);

            if (memStream.Size == 0 || memStream.Size > 15_000_000)
            {
                return null;
            }

            uint length = (uint)memStream.Size;
            using var reader = new DataReader(memStream.GetInputStreamAt(0));
            await reader.LoadAsync(length).AsTask(cts.Token).ConfigureAwait(false);

            byte[] bytes = new byte[length];
            reader.ReadBytes(bytes);
            return bytes;
        }
        catch
        {
            // Camera absent, busy, or blocked by Windows privacy settings -> log alert without photo.
            return null;
        }
        finally
        {
            CaptureGate.Release();
        }
    }
}
