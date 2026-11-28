// Persistent Browser Identity & Pinned Host Store via W3C IndexedDB
// Stores non-extractable ECDSA P-256 CryptoKey handles so initial pairing persists across browser reloads.
// Includes an automatic in-memory fallback when imported in headless Node unit tests without IndexedDB.

import {
  computePeerId,
  exportPublicKeySpki,
  generateIdentityKeyPair,
} from "../proto/crypto-e2ee.mjs";

const DB_NAME = "alkobri_trusted_viewer_v1";
const DB_VERSION = 1;
const STORE_IDENTITY = "identity";
const STORE_PAIRED = "paired_rooms";

export class AssistantKeyStore {
  constructor(idbFactory = globalThis.indexedDB) {
    this.idb = idbFactory || null;
    this._memIdentity = null;
    this._memPaired = new Map();
  }

  async getOrCreateIdentity() {
    if (!this.idb) {
      if (!this._memIdentity) {
        this._memIdentity = await this._generateFreshRecord();
      }
      return this._memIdentity;
    }

    try {
      const db = await this._openDb();
      const existing = await this._txGet(db, STORE_IDENTITY, "default");
      if (existing && existing.keyPair && existing.viewerPubSpkiBytes) {
        db.close();
        return existing;
      }
      const fresh = await this._generateFreshRecord();
      await this._txPut(db, STORE_IDENTITY, fresh);
      db.close();
      return fresh;
    } catch {
      this.idb = null;
      if (!this._memIdentity) {
        this._memIdentity = await this._generateFreshRecord();
      }
      return this._memIdentity;
    }
  }

  async resetIdentity() {
    const fresh = await this._generateFreshRecord();
    if (!this.idb) {
      this._memIdentity = fresh;
      this._memPaired.clear();
      return fresh;
    }
    const db = await this._openDb();
    await this._txPut(db, STORE_IDENTITY, fresh);
    await this._txClear(db, STORE_PAIRED);
    db.close();
    return fresh;
  }

  async savePairedRoom({ roomId, hostPeerId, hostPubSpkiBytes, relayBaseUrl = "" }) {
    const record = {
      roomId,
      hostPeerId,
      hostPubSpkiBytes: new Uint8Array(hostPubSpkiBytes),
      relayBaseUrl,
      pairedAtMs: Date.now(),
    };
    if (!this.idb) {
      this._memPaired.set(roomId, record);
      return record;
    }
    try {
      const db = await this._openDb();
      await this._txPut(db, STORE_PAIRED, record);
      db.close();
      return record;
    } catch {
      this._memPaired.set(roomId, record);
      return record;
    }
  }

  async listPairedRooms() {
    if (!this.idb) {
      return [...this._memPaired.values()];
    }
    try {
      const db = await this._openDb();
      const all = await this._txGetAll(db, STORE_PAIRED);
      db.close();
      return all;
    } catch {
      return [...this._memPaired.values()];
    }
  }

  async removePairedRoom(roomId) {
    if (!this.idb) {
      return this._memPaired.delete(roomId);
    }
    const db = await this._openDb();
    await this._txDelete(db, STORE_PAIRED, roomId);
    db.close();
    return true;
  }

  async _generateFreshRecord() {
    const keyPair = await generateIdentityKeyPair({ extractable: false });
    const viewerPubSpkiBytes = await exportPublicKeySpki(keyPair.publicKey);
    const viewerPeerId = await computePeerId(viewerPubSpkiBytes);
    return {
      id: "default",
      keyPair,
      viewerPubSpkiBytes,
      viewerPeerId,
      createdAtMs: Date.now(),
    };
  }

  _openDb() {
    return new Promise((resolve, reject) => {
      const req = this.idb.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_IDENTITY)) {
          db.createObjectStore(STORE_IDENTITY, { keyPath: "id" });
        }
        if (!db.objectStoreNames.contains(STORE_PAIRED)) {
          db.createObjectStore(STORE_PAIRED, { keyPath: "roomId" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  _txGet(db, storeName, key) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readonly");
      const req = tx.objectStore(storeName).get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }

  _txGetAll(db, storeName) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readonly");
      const req = tx.objectStore(storeName).getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  }

  _txPut(db, storeName, value) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readwrite");
      const req = tx.objectStore(storeName).put(value);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }

  _txDelete(db, storeName, key) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readwrite");
      const req = tx.objectStore(storeName).delete(key);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }

  _txClear(db, storeName) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readwrite");
      const req = tx.objectStore(storeName).clear();
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }
}
