using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WinLock.Core.Services;

namespace WinLock.Core.Security;

public sealed record VaultItemRecord
{
    public string Id { get; init; } = string.Empty;
    public string OriginalName { get; init; } = string.Empty;
    public string OriginalPath { get; init; } = string.Empty;
    public bool IsFolder { get; init; }
    public long OriginalSizeBytes { get; init; }
    public DateTimeOffset LockedUtc { get; init; }
    public string VaultFileName { get; init; } = string.Empty;
}

public sealed record VaultOperationResult(
    bool Succeeded,
    VaultItemRecord? Item = null,
    string? RestoredPath = null,
    string? ErrorMessage = null,
    bool OriginalStillExists = false,
    string? WarningMessage = null);

public sealed record VaultKeyBackupResult(
    bool Succeeded,
    string? BackupPayload = null,
    string? ErrorMessage = null);

public sealed record VaultPreviewSession(
    bool Succeeded,
    string SessionId = "",
    string ItemId = "",
    string OriginalName = "",
    string? TempFilePath = null,
    byte[]? InMemoryBytes = null,
    bool IsInlineImage = false,
    bool IsInlineText = false,
    string? ErrorMessage = null);

/// <summary>
/// Encrypts sensitive files and folders into WinLock's DPAPI-keyed AES-256-CBC + HMAC-SHA256 vault.
/// </summary>
public sealed class FileVaultService
{
    private const int EnvelopeVersion = 1;
    private const int BackupKdfIterations = 600_000;
    private const long MaxInlinePreviewBytes = 15L * 1024 * 1024;
    private static readonly byte[] MagicHeader = "WLV1"u8.ToArray();
    private static readonly byte[] BackupMagicHeader = "WLVK1"u8.ToArray();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly string _dataDirectory;
    private readonly string _vaultDir;
    private readonly string _previewRootDir;
    private readonly string _indexPath;
    private readonly string _keyPath;
    private readonly IDataProtector _protector;
    private readonly IClock _clock;
    private readonly object _sync = new();
    private readonly Dictionary<string, string> _activePreviewFiles = new(StringComparer.OrdinalIgnoreCase);

    public FileVaultService(string dataDirectory, IDataProtector protector, IClock clock)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        _dataDirectory = Path.GetFullPath(dataDirectory);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));

        Directory.CreateDirectory(_dataDirectory);
        _vaultDir = Path.Combine(_dataDirectory, "Vault");
        Directory.CreateDirectory(_vaultDir);
        _previewRootDir = Path.Combine(_vaultDir, ".preview");
        _indexPath = Path.Combine(_dataDirectory, "vault_index.dat");
        _keyPath = Path.Combine(_dataDirectory, "vault_key.dat");
    }

    public IReadOnlyList<VaultItemRecord> ListItems()
    {
        lock (_sync)
        {
            return LoadIndexUnsafe();
        }
    }

    public VaultOperationResult LockPath(string sourcePath, bool removeOriginal = true)
    {
        if (string.IsNullOrWhiteSpace(sourcePath))
        {
            return new VaultOperationResult(false, ErrorMessage: "Source path cannot be empty.");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(sourcePath.Trim());
        }
        catch (Exception ex)
        {
            return new VaultOperationResult(false, ErrorMessage: $"Invalid path: {ex.Message}");
        }

        bool isFile = File.Exists(fullPath);
        bool isDir = Directory.Exists(fullPath);
        if (!isFile && !isDir)
        {
            return new VaultOperationResult(false, ErrorMessage: "Selected file or folder does not exist.");
        }

        if (IsProtectedRootOrSelf(fullPath))
        {
            return new VaultOperationResult(false, ErrorMessage: "System root directories and WinLock data directory cannot be vaulted.");
        }

        lock (_sync)
        {
            byte[] masterKey = LoadOrCreateMasterKeyUnsafe();
            byte[] aesKey = masterKey[..32];
            byte[] macKey = masterKey[32..64];

            string id = Guid.NewGuid().ToString("N");
            string vaultFileName = $"{id}.wlv";
            string vaultFilePath = Path.Combine(_vaultDir, vaultFileName);
            string? tempZip = null;

            try
            {
                string payloadSourcePath = fullPath;
                long originalSize;

                if (isDir)
                {
                    tempZip = Path.Combine(_vaultDir, $".stage.{id}.zip");
                    ZipFile.CreateFromDirectory(fullPath, tempZip, CompressionLevel.Fastest, includeBaseDirectory: false);
                    payloadSourcePath = tempZip;
                    originalSize = ComputeDirectorySize(fullPath);
                }
                else
                {
                    originalSize = new FileInfo(fullPath).Length;
                }

                EncryptFileWithHmac(payloadSourcePath, vaultFilePath, aesKey, macKey);

                var item = new VaultItemRecord
                {
                    Id = id,
                    OriginalName = Path.GetFileName(fullPath.TrimEnd('\\', '/')),
                    OriginalPath = fullPath,
                    IsFolder = isDir,
                    OriginalSizeBytes = originalSize,
                    LockedUtc = _clock.UtcNow,
                    VaultFileName = vaultFileName
                };

                List<VaultItemRecord> index = LoadIndexUnsafe();
                index.Insert(0, item);
                SaveIndexUnsafe(index);

                bool originalStillExists = false;
                string? warning = null;

                if (removeOriginal)
                {
                    try
                    {
                        if (isDir)
                        {
                            Directory.Delete(fullPath, recursive: true);
                        }
                        else
                        {
                            File.Delete(fullPath);
                        }
                    }
                    catch (Exception delEx)
                    {
                        originalStillExists = File.Exists(fullPath) || Directory.Exists(fullPath);
                        if (originalStillExists)
                        {
                            warning = $"Encrypted copy stored in vault, but the original could not be deleted ({delEx.Message}). Close open handles and delete the unencrypted copy.";
                        }
                    }
                }

                return new VaultOperationResult(true, Item: item, OriginalStillExists: originalStillExists, WarningMessage: warning);
            }
            catch (Exception ex)
            {
                if (File.Exists(vaultFilePath))
                {
                    try { File.Delete(vaultFilePath); } catch { /* ignore */ }
                }

                return new VaultOperationResult(false, ErrorMessage: $"Failed to lock item into vault: {ex.Message}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
                if (tempZip is not null && File.Exists(tempZip))
                {
                    try { File.Delete(tempZip); } catch { /* ignore */ }
                }
            }
        }
    }

    public VaultOperationResult RestoreItem(string itemId, string? targetDirectoryOverride = null, bool removeFromVault = true)
    {
        if (string.IsNullOrWhiteSpace(itemId))
        {
            return new VaultOperationResult(false, ErrorMessage: "Vault item ID is required.");
        }

        lock (_sync)
        {
            List<VaultItemRecord> index = LoadIndexUnsafe();
            int idx = index.FindIndex(i => string.Equals(i.Id, itemId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return new VaultOperationResult(false, ErrorMessage: "Vault item not found.");
            }

            VaultItemRecord item = index[idx];
            string vaultFilePath = Path.Combine(_vaultDir, item.VaultFileName);
            if (!File.Exists(vaultFilePath))
            {
                return new VaultOperationResult(false, ErrorMessage: "Encrypted vault payload is missing.");
            }

            byte[] masterKey = LoadOrCreateMasterKeyUnsafe();
            byte[] aesKey = masterKey[..32];
            byte[] macKey = masterKey[32..64];
            string? tempDecrypted = null;

            try
            {
                string destinationBase = string.IsNullOrWhiteSpace(targetDirectoryOverride)
                    ? item.OriginalPath
                    : Path.Combine(Path.GetFullPath(targetDirectoryOverride), item.OriginalName);

                string finalDest = BuildNonCollidingPath(destinationBase, item.IsFolder);

                if (item.IsFolder)
                {
                    tempDecrypted = Path.Combine(_vaultDir, $".restore.{item.Id}.zip");
                    DecryptFileWithHmac(vaultFilePath, tempDecrypted, aesKey, macKey);
                    Directory.CreateDirectory(finalDest);
                    ZipFile.ExtractToDirectory(tempDecrypted, finalDest, overwriteFiles: false);
                }
                else
                {
                    string? parentDir = Path.GetDirectoryName(finalDest);
                    if (!string.IsNullOrWhiteSpace(parentDir))
                    {
                        Directory.CreateDirectory(parentDir);
                    }

                    DecryptFileWithHmac(vaultFilePath, finalDest, aesKey, macKey);
                }

                if (removeFromVault)
                {
                    index.RemoveAt(idx);
                    SaveIndexUnsafe(index);
                    try { File.Delete(vaultFilePath); } catch { /* ignore */ }
                }

                return new VaultOperationResult(true, Item: item, RestoredPath: finalDest);
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
            {
                return new VaultOperationResult(false, ErrorMessage: "Vault payload failed integrity verification or decryption.");
            }
            catch (Exception ex)
            {
                return new VaultOperationResult(false, ErrorMessage: $"Failed to restore vault item: {ex.Message}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
                if (tempDecrypted is not null && File.Exists(tempDecrypted))
                {
                    try { File.Delete(tempDecrypted); } catch { /* ignore */ }
                }
            }
        }
    }

    public bool DeleteItem(string itemId)
    {
        if (string.IsNullOrWhiteSpace(itemId))
        {
            return false;
        }

        lock (_sync)
        {
            List<VaultItemRecord> index = LoadIndexUnsafe();
            int idx = index.FindIndex(i => string.Equals(i.Id, itemId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return false;
            }

            VaultItemRecord item = index[idx];
            index.RemoveAt(idx);
            SaveIndexUnsafe(index);

            string vaultFilePath = Path.Combine(_vaultDir, item.VaultFileName);
            if (File.Exists(vaultFilePath))
            {
                try { File.Delete(vaultFilePath); } catch { /* ignore */ }
            }

            return true;
        }
    }

    /// <summary>
    /// Exports the 64-byte vault master key encrypted with a user passphrase / Recovery Key
    /// using PBKDF2-SHA256 (600k iterations) + AES-256-CBC + HMAC-SHA256 ("WLVK1" envelope).
    /// </summary>
    public VaultKeyBackupResult ExportMasterKeyBackup(ReadOnlySpan<char> passphrase)
    {
        if (passphrase.Length < 6)
        {
            return new VaultKeyBackupResult(false, ErrorMessage: "Backup passphrase or Recovery Key must be at least 6 characters.");
        }

        lock (_sync)
        {
            byte[] masterKey = LoadOrCreateMasterKeyUnsafe();
            byte[] passBytes = Encoding.UTF8.GetBytes(passphrase.ToArray());
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] wrapKeys = new byte[64];

            try
            {
                Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, wrapKeys, BackupKdfIterations, HashAlgorithmName.SHA256);
                byte[] wrapAes = wrapKeys[..32];
                byte[] wrapMac = wrapKeys[32..64];

                byte[] cipherBytes;
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = wrapAes;
                    aes.IV = iv;
                    using var enc = aes.CreateEncryptor();
                    cipherBytes = enc.TransformFinalBlock(masterKey, 0, masterKey.Length);
                }

                int headerLen = BackupMagicHeader.Length + salt.Length + iv.Length;
                byte[] envelope = new byte[headerLen + cipherBytes.Length + 32];
                Buffer.BlockCopy(BackupMagicHeader, 0, envelope, 0, BackupMagicHeader.Length);
                Buffer.BlockCopy(salt, 0, envelope, BackupMagicHeader.Length, salt.Length);
                Buffer.BlockCopy(iv, 0, envelope, BackupMagicHeader.Length + salt.Length, iv.Length);
                Buffer.BlockCopy(cipherBytes, 0, envelope, headerLen, cipherBytes.Length);

                byte[] tag = HMACSHA256.HashData(wrapMac, envelope.AsSpan(0, headerLen + cipherBytes.Length));
                Buffer.BlockCopy(tag, 0, envelope, headerLen + cipherBytes.Length, 32);

                return new VaultKeyBackupResult(true, Convert.ToBase64String(envelope));
            }
            catch (Exception ex)
            {
                return new VaultKeyBackupResult(false, ErrorMessage: $"Failed to export vault backup key: {ex.Message}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
                CryptographicOperations.ZeroMemory(passBytes);
                CryptographicOperations.ZeroMemory(wrapKeys);
            }
        }
    }

    /// <summary>
    /// Restores the vault master key from a portable "WLVK1" backup string protected under CurrentUser DPAPI.
    /// </summary>
    public VaultKeyBackupResult ImportMasterKeyBackup(string backupPayload, ReadOnlySpan<char> passphrase)
    {
        if (string.IsNullOrWhiteSpace(backupPayload))
        {
            return new VaultKeyBackupResult(false, ErrorMessage: "Vault key backup string cannot be empty.");
        }

        if (passphrase.Length < 6)
        {
            return new VaultKeyBackupResult(false, ErrorMessage: "Passphrase or Recovery Key must be at least 6 characters.");
        }

        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(backupPayload.Trim());
        }
        catch (FormatException)
        {
            return new VaultKeyBackupResult(false, ErrorMessage: "Vault key backup string is not valid Base64.");
        }

        int minLen = BackupMagicHeader.Length + 16 + 16 + 16 + 32;
        if (raw.Length < minLen || !raw.AsSpan(0, BackupMagicHeader.Length).SequenceEqual(BackupMagicHeader))
        {
            return new VaultKeyBackupResult(false, ErrorMessage: "Invalid vault key backup header or truncated payload.");
        }

        byte[] passBytes = Encoding.UTF8.GetBytes(passphrase.ToArray());
        byte[] wrapKeys = new byte[64];
        byte[]? decryptedMasterKey = null;
        byte[]? protectedKey = null;
        string tempPath = Path.Combine(_dataDirectory, $".vault_key_restore.{Guid.NewGuid():N}.tmp");

        try
        {
            int saltOffset = BackupMagicHeader.Length;
            int ivOffset = saltOffset + 16;
            int cipherOffset = ivOffset + 16;
            int macOffset = raw.Length - 32;
            int cipherLen = macOffset - cipherOffset;

            ReadOnlySpan<byte> salt = raw.AsSpan(saltOffset, 16);
            ReadOnlySpan<byte> iv = raw.AsSpan(ivOffset, 16);
            ReadOnlySpan<byte> storedTag = raw.AsSpan(macOffset, 32);

            Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, wrapKeys, BackupKdfIterations, HashAlgorithmName.SHA256);
            byte[] wrapAes = wrapKeys[..32];
            byte[] wrapMac = wrapKeys[32..64];

            byte[] computedTag = HMACSHA256.HashData(wrapMac, raw.AsSpan(0, macOffset));
            if (!CryptographicOperations.FixedTimeEquals(storedTag, computedTag))
            {
                return new VaultKeyBackupResult(false, ErrorMessage: "Incorrect passphrase or tampered vault key backup.");
            }

            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = wrapAes;
                aes.IV = iv.ToArray();
                using var dec = aes.CreateDecryptor();
                decryptedMasterKey = dec.TransformFinalBlock(raw, cipherOffset, cipherLen);
            }

            if (decryptedMasterKey.Length != 64)
            {
                return new VaultKeyBackupResult(false, ErrorMessage: "Decrypted vault master key has invalid length.");
            }

            lock (_sync)
            {
                protectedKey = _protector.Protect(decryptedMasterKey);
                File.WriteAllBytes(tempPath, protectedKey);
                File.Move(tempPath, _keyPath, overwrite: true);
            }

            return new VaultKeyBackupResult(true);
        }
        catch (CryptographicException)
        {
            return new VaultKeyBackupResult(false, ErrorMessage: "Incorrect passphrase or corrupted vault key backup.");
        }
        catch (Exception ex)
        {
            return new VaultKeyBackupResult(false, ErrorMessage: $"Failed to restore vault key: {ex.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passBytes);
            CryptographicOperations.ZeroMemory(wrapKeys);
            if (decryptedMasterKey is not null) CryptographicOperations.ZeroMemory(decryptedMasterKey);
            if (protectedKey is not null) CryptographicOperations.ZeroMemory(protectedKey);
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* ignore */ }
            }
        }
    }

    /// <summary>
    /// Decrypts a vaulted file safely for viewing: small images &amp; text render purely in memory,
    /// while other files extract to a tracked temporary preview path that can be zero-wiped cleanly.
    /// </summary>
    public VaultPreviewSession OpenSafePreview(string itemId, bool preferInMemoryForSmallMedia = true)
    {
        if (string.IsNullOrWhiteSpace(itemId))
        {
            return new VaultPreviewSession(false, ErrorMessage: "Vault item ID is required.");
        }

        lock (_sync)
        {
            List<VaultItemRecord> index = LoadIndexUnsafe();
            VaultItemRecord? item = index.FirstOrDefault(i => string.Equals(i.Id, itemId, StringComparison.OrdinalIgnoreCase));
            if (item is null)
            {
                return new VaultPreviewSession(false, ErrorMessage: "Vault item not found.");
            }

            if (item.IsFolder)
            {
                return new VaultPreviewSession(false, ItemId: item.Id, OriginalName: item.OriginalName,
                    ErrorMessage: "Safe Preview supports individual files. Use Restore to extract folders.");
            }

            string vaultFilePath = Path.Combine(_vaultDir, item.VaultFileName);
            if (!File.Exists(vaultFilePath))
            {
                return new VaultPreviewSession(false, ItemId: item.Id, OriginalName: item.OriginalName,
                    ErrorMessage: "Encrypted vault payload is missing.");
            }

            byte[] masterKey = LoadOrCreateMasterKeyUnsafe();
            byte[] aesKey = masterKey[..32];
            byte[] macKey = masterKey[32..64];
            string sessionId = Guid.NewGuid().ToString("N");
            string ext = Path.GetExtension(item.OriginalName).ToLowerInvariant();
            bool isImg = IsInlineImageExtension(ext);
            bool isTxt = IsInlineTextExtension(ext);

            try
            {
                if (preferInMemoryForSmallMedia && item.OriginalSizeBytes <= MaxInlinePreviewBytes && (isImg || isTxt))
                {
                    byte[] bytes = DecryptToBytesWithHmac(vaultFilePath, aesKey, macKey);
                    return new VaultPreviewSession(
                        Succeeded: true,
                        SessionId: sessionId,
                        ItemId: item.Id,
                        OriginalName: item.OriginalName,
                        InMemoryBytes: bytes,
                        IsInlineImage: isImg,
                        IsInlineText: isTxt);
                }

                string sessionDir = Path.Combine(_previewRootDir, sessionId);
                Directory.CreateDirectory(sessionDir);
                string safeName = SanitizeFileName(item.OriginalName);
                string tempFile = Path.Combine(sessionDir, safeName);
                DecryptFileWithHmac(vaultFilePath, tempFile, aesKey, macKey);
                _activePreviewFiles[sessionId] = tempFile;

                return new VaultPreviewSession(
                    Succeeded: true,
                    SessionId: sessionId,
                    ItemId: item.Id,
                    OriginalName: item.OriginalName,
                    TempFilePath: tempFile,
                    IsInlineImage: isImg,
                    IsInlineText: isTxt);
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
            {
                return new VaultPreviewSession(false, ItemId: item.Id, OriginalName: item.OriginalName,
                    ErrorMessage: "Vault payload failed integrity verification.");
            }
            catch (Exception ex)
            {
                return new VaultPreviewSession(false, ItemId: item.Id, OriginalName: item.OriginalName,
                    ErrorMessage: $"Failed to open safe preview: {ex.Message}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
            }
        }
    }

    public bool CloseSafePreview(string? sessionId = null)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            CleanupAllPreviews();
            return true;
        }

        lock (_sync)
        {
            if (!_activePreviewFiles.TryGetValue(sessionId, out string? path))
            {
                return false;
            }

            _activePreviewFiles.Remove(sessionId);
            SecureWipeAndDeleteFile(path);
            return true;
        }
    }

    public void CleanupAllPreviews()
    {
        lock (_sync)
        {
            foreach (string path in _activePreviewFiles.Values.ToArray())
            {
                SecureWipeAndDeleteFile(path);
            }

            _activePreviewFiles.Clear();

            if (Directory.Exists(_previewRootDir))
            {
                try
                {
                    foreach (string file in Directory.EnumerateFiles(_previewRootDir, "*", SearchOption.AllDirectories))
                    {
                        SecureWipeAndDeleteFile(file);
                    }

                    Directory.Delete(_previewRootDir, recursive: true);
                }
                catch
                {
                    // Best-effort cleanup if viewer process still holds handle
                }
            }
        }
    }

    private byte[] LoadOrCreateMasterKeyUnsafe()
    {
        if (File.Exists(_keyPath))
        {
            byte[] encrypted = File.ReadAllBytes(_keyPath);
            byte[] key = _protector.Unprotect(encrypted);
            if (key.Length != 64)
            {
                CryptographicOperations.ZeroMemory(key);
                throw new InvalidDataException("Vault master key length is invalid.");
            }

            return key;
        }

        byte[] newKey = RandomNumberGenerator.GetBytes(64);
        byte[] protectedKey = _protector.Protect(newKey);
        string tempPath = Path.Combine(_dataDirectory, $".vault_key.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllBytes(tempPath, protectedKey);
            File.Move(tempPath, _keyPath, overwrite: true);
            return newKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedKey);
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* ignore */ }
            }
        }
    }

    private List<VaultItemRecord> LoadIndexUnsafe()
    {
        if (!File.Exists(_indexPath))
        {
            return new List<VaultItemRecord>();
        }

        byte[] ciphertext = File.ReadAllBytes(_indexPath);
        byte[] plaintext = _protector.Unprotect(ciphertext);
        try
        {
            var envelope = JsonSerializer.Deserialize<VaultEnvelope>(plaintext, JsonOptions);
            if (envelope is null || envelope.FormatVersion != EnvelopeVersion || envelope.Items is null)
            {
                throw new InvalidDataException("Vault index envelope is malformed.");
            }

            return envelope.Items.ToList();
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Vault index could not be parsed.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void SaveIndexUnsafe(IReadOnlyList<VaultItemRecord> items)
    {
        var envelope = new VaultEnvelope(EnvelopeVersion, items);
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(envelope, JsonOptions);
        byte[]? ciphertext = null;
        string tempPath = Path.Combine(_dataDirectory, $".vault_idx.{Guid.NewGuid():N}.tmp");

        try
        {
            ciphertext = _protector.Protect(plaintext);
            File.WriteAllBytes(tempPath, ciphertext);
            File.Move(tempPath, _indexPath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (ciphertext is not null)
            {
                CryptographicOperations.ZeroMemory(ciphertext);
            }

            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* ignore */ }
            }
        }
    }

    private static void EncryptFileWithHmac(string sourcePath, string destPath, byte[] aesKey, byte[] macKey)
    {
        string tempPath = destPath + ".tmp";
        byte[] iv = RandomNumberGenerator.GetBytes(16);

        try
        {
            using (var outFs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey))
            {
                outFs.Write(MagicHeader);
                hmac.AppendData(MagicHeader);

                outFs.Write(iv);
                hmac.AppendData(iv);

                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = aesKey;
                    aes.IV = iv;

                    using var encryptor = aes.CreateEncryptor();
                    using var cryptoStream = new CryptoStream(outFs, encryptor, CryptoStreamMode.Write, leaveOpen: true);
                    using (var inFs = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
                    {
                        inFs.CopyTo(cryptoStream, 65536);
                    }

                    cryptoStream.FlushFinalBlock();
                }

                // Append MAC over header + IV + ciphertext
                outFs.Flush();
            }

            // Compute HMAC over [MagicHeader + IV + Ciphertext]
            byte[] tag;
            using (var readFs = new FileStream(tempPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey))
            {
                byte[] buf = new byte[65536];
                int read;
                while ((read = readFs.Read(buf, 0, buf.Length)) > 0)
                {
                    hmac.AppendData(buf.AsSpan(0, read));
                }

                tag = hmac.GetHashAndReset();
            }

            using (var appendFs = new FileStream(tempPath, FileMode.Append, FileAccess.Write, FileShare.None))
            {
                appendFs.Write(tag);
            }

            File.Move(tempPath, destPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* ignore */ }
            }
        }
    }

    private static void DecryptFileWithHmac(string vaultFilePath, string destPath, byte[] aesKey, byte[] macKey)
    {
        var fi = new FileInfo(vaultFilePath);
        long minLength = MagicHeader.Length + 16 + 16 + 32; // header + IV + >=1 AES block + HMAC
        if (fi.Length < minLength)
        {
            throw new InvalidDataException("Vault file is truncated.");
        }

        long payloadEnd = fi.Length - 32;
        byte[] storedTag = new byte[32];
        byte[] iv = new byte[16];
        byte[] computedTag;

        using (var inFs = new FileStream(vaultFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
        {
            byte[] header = new byte[4];
            inFs.ReadExactly(header);
            if (!header.AsSpan().SequenceEqual(MagicHeader))
            {
                throw new InvalidDataException("Invalid vault file header.");
            }

            inFs.ReadExactly(iv);

            inFs.Position = 0;
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
            byte[] buf = new byte[65536];
            long remaining = payloadEnd;
            while (remaining > 0)
            {
                int toRead = (int)Math.Min(buf.Length, remaining);
                int read = inFs.Read(buf, 0, toRead);
                if (read <= 0)
                {
                    throw new EndOfStreamException();
                }

                hmac.AppendData(buf.AsSpan(0, read));
                remaining -= read;
            }

            inFs.ReadExactly(storedTag);
            computedTag = hmac.GetHashAndReset();
        }

        if (!CryptographicOperations.FixedTimeEquals(storedTag, computedTag))
        {
            throw new CryptographicException("Vault payload HMAC verification failed.");
        }

        string tempOut = destPath + ".dec.tmp";
        try
        {
            using (var inFs = new FileStream(vaultFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            {
                inFs.Position = MagicHeader.Length + 16;
                long cipherBytesRemaining = payloadEnd - (MagicHeader.Length + 16);

                using var aes = Aes.Create();
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aesKey;
                aes.IV = iv;

                using var outFs = new FileStream(tempOut, FileMode.Create, FileAccess.Write, FileShare.None, 65536);
                using var decryptor = aes.CreateDecryptor();
                using var limited = new BoundedReadStream(inFs, cipherBytesRemaining);
                using var cryptoStream = new CryptoStream(limited, decryptor, CryptoStreamMode.Read);
                cryptoStream.CopyTo(outFs, 65536);
            }

            File.Move(tempOut, destPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempOut))
            {
                try { File.Delete(tempOut); } catch { /* ignore */ }
            }
        }
    }

    private static byte[] DecryptToBytesWithHmac(string vaultFilePath, byte[] aesKey, byte[] macKey)
    {
        var fi = new FileInfo(vaultFilePath);
        long minLength = MagicHeader.Length + 16 + 16 + 32;
        if (fi.Length < minLength)
        {
            throw new InvalidDataException("Vault file is truncated.");
        }

        long payloadEnd = fi.Length - 32;
        byte[] storedTag = new byte[32];
        byte[] iv = new byte[16];
        byte[] computedTag;

        using (var inFs = new FileStream(vaultFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
        {
            byte[] header = new byte[4];
            inFs.ReadExactly(header);
            if (!header.AsSpan().SequenceEqual(MagicHeader))
            {
                throw new InvalidDataException("Invalid vault file header.");
            }

            inFs.ReadExactly(iv);
            inFs.Position = 0;

            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
            byte[] buf = new byte[65536];
            long remaining = payloadEnd;
            while (remaining > 0)
            {
                int toRead = (int)Math.Min(buf.Length, remaining);
                int read = inFs.Read(buf, 0, toRead);
                if (read <= 0) throw new EndOfStreamException();
                hmac.AppendData(buf.AsSpan(0, read));
                remaining -= read;
            }

            inFs.ReadExactly(storedTag);
            computedTag = hmac.GetHashAndReset();
        }

        if (!CryptographicOperations.FixedTimeEquals(storedTag, computedTag))
        {
            throw new CryptographicException("Vault payload HMAC verification failed.");
        }

        using var cipherFs = new FileStream(vaultFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
        cipherFs.Position = MagicHeader.Length + 16;
        long cipherBytesRemaining = payloadEnd - (MagicHeader.Length + 16);

        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = aesKey;
        aes.IV = iv;

        using var decryptor = aes.CreateDecryptor();
        using var limited = new BoundedReadStream(cipherFs, cipherBytesRemaining);
        using var cryptoStream = new CryptoStream(limited, decryptor, CryptoStreamMode.Read);
        using var outMs = new MemoryStream();
        cryptoStream.CopyTo(outMs, 65536);
        return outMs.ToArray();
    }

    private static void SecureWipeAndDeleteFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return;
        }

        try
        {
            long len = new FileInfo(filePath).Length;
            if (len > 0)
            {
                byte[] zeros = new byte[(int)Math.Min(len, 65536)];
                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Write, FileShare.None);
                long remaining = len;
                while (remaining > 0)
                {
                    int chunk = (int)Math.Min(zeros.Length, remaining);
                    fs.Write(zeros, 0, chunk);
                    remaining -= chunk;
                }
                fs.Flush(flushToDisk: true);
            }

            File.Delete(filePath);
            string? parent = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrWhiteSpace(parent) &&
                Directory.Exists(parent) &&
                !Directory.EnumerateFileSystemEntries(parent).Any())
            {
                Directory.Delete(parent, recursive: false);
            }
        }
        catch
        {
            // Ignore wipe errors if locked by external process
        }
    }

    private static bool IsInlineImageExtension(string ext) => ext is ".png" or ".jpg" or ".jpeg" or ".bmp" or ".gif" or ".webp" or ".ico";

    private static bool IsInlineTextExtension(string ext) => ext is ".txt" or ".md" or ".json" or ".xml" or ".csv" or ".log" or ".ini" or ".yaml" or ".yml" or ".cs" or ".py" or ".html" or ".css" or ".js" or ".ts";

    private static string SanitizeFileName(string name)
    {
        string leaf = Path.GetFileName(string.IsNullOrWhiteSpace(name) ? "preview.bin" : name.Trim());
        foreach (char invalid in Path.GetInvalidFileNameChars())
        {
            leaf = leaf.Replace(invalid, '_');
        }
        return string.IsNullOrWhiteSpace(leaf) ? "preview.bin" : leaf;
    }

    private bool IsProtectedRootOrSelf(string fullPath)
    {
        string norm = fullPath.TrimEnd('\\', '/').ToLowerInvariant();
        if (norm.Length <= 3 || norm.StartsWith(_dataDirectory.TrimEnd('\\', '/').ToLowerInvariant(), StringComparison.Ordinal))
        {
            return true;
        }

        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\').ToLowerInvariant();
        string progDir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\').ToLowerInvariant();
        string prog86Dir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\').ToLowerInvariant();

        return string.Equals(norm, winDir, StringComparison.Ordinal) ||
               string.Equals(norm, progDir, StringComparison.Ordinal) ||
               string.Equals(norm, prog86Dir, StringComparison.Ordinal);
    }

    private static long ComputeDirectorySize(string dirPath)
    {
        long total = 0;
        foreach (string file in Directory.EnumerateFiles(dirPath, "*", SearchOption.AllDirectories))
        {
            try { total += new FileInfo(file).Length; } catch { /* ignore */ }
        }

        return total;
    }

    private static string BuildNonCollidingPath(string desiredPath, bool isFolder)
    {
        if (!File.Exists(desiredPath) && !Directory.Exists(desiredPath))
        {
            return desiredPath;
        }

        string dir = Path.GetDirectoryName(desiredPath) ?? Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
        string stem = isFolder ? Path.GetFileName(desiredPath) : Path.GetFileNameWithoutExtension(desiredPath);
        string ext = isFolder ? string.Empty : Path.GetExtension(desiredPath);

        for (int i = 1; i <= 999; i++)
        {
            string candidate = Path.Combine(dir, $"{stem} (Restored {i}){ext}");
            if (!File.Exists(candidate) && !Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        return Path.Combine(dir, $"{stem} ({Guid.NewGuid():N}){ext}");
    }

    private sealed class BoundedReadStream : Stream
    {
        private readonly Stream _inner;
        private long _remaining;

        public BoundedReadStream(Stream inner, long maxBytes)
        {
            _inner = inner;
            _remaining = maxBytes;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _remaining;
        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_remaining <= 0)
            {
                return 0;
            }

            int toRead = (int)Math.Min(count, _remaining);
            int read = _inner.Read(buffer, offset, toRead);
            _remaining -= read;
            return read;
        }

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed record VaultEnvelope(int FormatVersion, IReadOnlyList<VaultItemRecord> Items);
}
