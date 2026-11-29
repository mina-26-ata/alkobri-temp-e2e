using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace AlKobri.Host
{
    public sealed class PairedAssistantEntry
    {
        public string PeerId { get; set; }
        public string Label { get; set; }
        public string PubSpkiB64 { get; set; }
        public string PairedAtIso { get; set; }
    }

    public sealed class PersistedHostState
    {
        public string RoomId { get; set; }
        public string RelayBaseUrl { get; set; }
        // Relay credential. The whole state blob is DPAPI-protected (CurrentUser); never logged or shown.
        public string RelayToken { get; set; }
        public string IdentityCngPrivateBlobB64 { get; set; }
        public List<PairedAssistantEntry> PairedAssistants { get; set; }

        public PersistedHostState()
        {
            PairedAssistants = new List<PairedAssistantEntry>();
        }
    }

    /// <summary>
    /// Stores the Host ECDSA P-256 identity key and paired assistant public keys
    /// encrypted at rest with Windows DPAPI (`DataProtectionScope.CurrentUser`).
    /// Never writes to Windows Registry, Startup folders, or Services.
    /// </summary>
    public sealed class DpapiHostStore
    {
        private static readonly byte[] PurposeEntropy = Encoding.ASCII.GetBytes("AlKobri-HostStore-DPAPI-v1");
        private readonly string _filePath;
        private readonly JavaScriptSerializer _json;

        public DpapiHostStore(string customPath)
        {
            if (!string.IsNullOrEmpty(customPath))
            {
                _filePath = customPath;
            }
            else
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                _filePath = Path.Combine(localAppData, "AlKobri", "host-state.dpapi");
            }
            _json = new JavaScriptSerializer();
        }

        public string FilePath
        {
            get { return _filePath; }
        }

        public PersistedHostState LoadOrCreate(Func<byte[]> createIdentityBlob, Func<string> createRoomId)
        {
            if (File.Exists(_filePath))
            {
                try
                {
                    byte[] encrypted = File.ReadAllBytes(_filePath);
                    byte[] plain = ProtectedData.Unprotect(encrypted, PurposeEntropy, DataProtectionScope.CurrentUser);
                    string text = Encoding.UTF8.GetString(plain);
                    Array.Clear(plain, 0, plain.Length);
                    PersistedHostState loaded = _json.Deserialize<PersistedHostState>(text);
                    if (loaded != null && !string.IsNullOrEmpty(loaded.IdentityCngPrivateBlobB64))
                    {
                        if (loaded.PairedAssistants == null)
                            loaded.PairedAssistants = new List<PairedAssistantEntry>();
                        return loaded;
                    }
                }
                catch (Exception)
                {
                    // Unreadable/corrupt state must never stop the program from opening.
                    // Keep the bad file for inspection and start fresh (assistants must pair again).
                }
                try { File.Move(_filePath, _filePath + ".corrupt-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss")); }
                catch { try { File.Delete(_filePath); } catch { } }
            }

            PersistedHostState fresh = new PersistedHostState
            {
                RoomId = createRoomId(),
                RelayBaseUrl = string.Empty,
                IdentityCngPrivateBlobB64 = Convert.ToBase64String(createIdentityBlob()),
                PairedAssistants = new List<PairedAssistantEntry>()
            };
            Save(fresh);
            return fresh;
        }

        public void Save(PersistedHostState state)
        {
            string dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            byte[] plain = Encoding.UTF8.GetBytes(_json.Serialize(state));
            byte[] encrypted = ProtectedData.Protect(plain, PurposeEntropy, DataProtectionScope.CurrentUser);
            Array.Clear(plain, 0, plain.Length);
            string tmp = _filePath + ".tmp";
            File.WriteAllBytes(tmp, encrypted);
            if (File.Exists(_filePath)) File.Replace(tmp, _filePath, null);
            else File.Move(tmp, _filePath);
        }

        public void DeleteAllLocalData()
        {
            if (File.Exists(_filePath))
            {
                File.Delete(_filePath);
            }
            string dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) && Directory.GetFileSystemEntries(dir).Length == 0)
            {
                Directory.Delete(dir);
            }
        }
    }
}
