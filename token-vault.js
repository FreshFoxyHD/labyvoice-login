'use strict';
/**
 * Login-Speicher von LabyVoice
 *
 * Wer sich bei LabyVoice mit Microsoft anmeldet, bekommt von Microsoft Tokens (Microsoft, Xbox Live, Minecraft).
 * Diese Datei legt fest, wie der Server sie speichert:
 *
 * 1. Der Schlüssel entsteht im Browser: 24 Byte Zufall (192 Bit) aus crypto.getRandomValues, gespeichert im
 *    localStorage des Browsers. Der Server schreibt ihn nie auf die Festplatte.
 * 2. Verschlüsselt wird mit AES-256-GCM. Den AES-Schlüssel leitet scrypt aus dem Browser-Schlüssel ab, mit einem
 *    neuen zufälligen Salt bei jedem Speichern. GCM erkennt außerdem jede Veränderung an der Datei.
 * 3. Der Dateiname ist der SHA-256-Hash des Browser-Schlüssels. Aus dem Namen lässt sich der Schlüssel nicht
 *    zurückrechnen. Ohne den Browser kann also niemand die Dateien lesen, auch der Betreiber nicht und auch niemand,
 *    der die Festplatte oder ein Backup stiehlt.
 * 4. Grenze: Solange jemand angemeldet und verbunden ist, schickt sein Browser den Schlüssel mit. Dann liegen Schlüssel
 *    und entschlüsselte Tokens im Arbeitsspeicher des Servers, denn ohne Token keine Anmeldung bei Mojang und LabyMod.
 *    Danach hält der Server nichts davon fest.
 *
 * Abhängigkeiten: nur Node.js (crypto, fs, path). Die eigentliche Microsoft-Anmeldung (Gerätecode auf
 * microsoft.com/link) übernimmt die Bibliothek prismarine-auth, die hier von außen hereingereicht wird.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Nur Buchstaben, Ziffern und Bindestrich, höchstens 64 Zeichen. Alles andere wird verworfen.
function normalizeKey(browserKey) {
  return String(browserKey || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
}

// Dateiname zu einem Browser-Schlüssel: die ersten 32 Hex-Zeichen seines SHA-256-Hashes
function fileIdFor(browserKey) {
  const key = normalizeKey(browserKey);
  if (!key) return null;
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 32);
}

// Eine verschlüsselte Datei. Schnittstelle (getCached, setCached, setCachedPartial, reset) wie von prismarine-auth erwartet.
class EncryptedFileCache {
  constructor(file, secret) { this.file = file; this.secret = secret; this.cache = undefined; }

  _key(salt) { return crypto.scryptSync(this.secret, salt, 32); }

  // Lesen: nur verschlüsselte Dateien. Falscher Schlüssel oder veränderte Datei ergibt "kein Login" (neu anmelden).
  _load() {
    try {
      const obj = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (!obj || obj.__enc !== 1) return {};
      const dec = crypto.createDecipheriv('aes-256-gcm', this._key(Buffer.from(obj.salt, 'base64')), Buffer.from(obj.iv, 'base64'));
      dec.setAuthTag(Buffer.from(obj.tag, 'base64'));
      const plain = Buffer.concat([dec.update(Buffer.from(obj.data, 'base64')), dec.final()]);
      return JSON.parse(plain.toString('utf8'));
    } catch { return {}; }
  }

  // Schreiben: neues Salt und neuer IV bei jedem Speichern, erst in eine Hilfsdatei, dann umbenennen (nie halb geschrieben)
  _save(value) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const ciph = crypto.createCipheriv('aes-256-gcm', this._key(salt), iv);
    const data = Buffer.concat([ciph.update(JSON.stringify(value), 'utf8'), ciph.final()]);
    const out = JSON.stringify({
      __enc: 1,
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      tag: ciph.getAuthTag().toString('base64'),
      data: data.toString('base64'),
    });
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, out, { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  async getCached() { if (this.cache === undefined) this.cache = this._load(); return this.cache; }
  async setCached(v) { this.cache = v; this._save(v); }
  async setCachedPartial(v) { await this.setCached({ ...(this.cache || {}), ...v }); }
  async reset() { this.cache = {}; this._save({}); return {}; }
}

/**
 * Login-Speicher für einen Ordner.
 * Authflow und Titles kommen aus prismarine-auth. isBlocked(uuid) sperrt einzelne Konten (optional).
 */
function createTokenVault({ dir, Authflow, Titles, isBlocked = () => false, log = console }) {
  const filesOf = (fileId) => {
    try { return fs.readdirSync(dir).filter((f) => f.startsWith(fileId + '_')); } catch { return []; }
  };

  // Anmelden bzw. gespeicherten Login benutzen. onCode bekommt den Gerätecode, falls eine neue Anmeldung nötig ist.
  async function login(browserKey, onCode) {
    const key = normalizeKey(browserKey);
    if (!key) throw new Error('Ungültiger Browser-Schlüssel');
    const fileId = fileIdFor(key);
    const cacheFactory = ({ cacheName, username }) => new EncryptedFileCache(path.join(dir, `${username}_${cacheName}.json`), key);
    const flow = new Authflow(
      fileId, cacheFactory,
      { flow: 'live', authTitle: Titles.MinecraftNintendoSwitch, deviceType: 'Nintendo' },
      (code) => {
        log.log(`[MSA] Neue Anmeldung für Browser ${fileId.slice(0, 8)}… gestartet`);   // der Code selbst wird nicht protokolliert
        if (onCode) onCode({ userCode: code.user_code, url: code.verification_uri || 'https://www.microsoft.com/link' });
      },
    );
    const { token, profile } = await flow.getMinecraftJavaToken({ fetchProfile: true });
    if (!profile || !profile.id) throw new Error('Dieser Microsoft-Account besitzt kein Minecraft-Profil');
    if (isBlocked(profile.id)) { const e = new Error('Dieser Minecraft-Account wurde von LabyVoice ausgeschlossen.'); e.code = 'blocked'; throw e; }
    return { mcToken: token, uuid: profile.id, username: profile.name };
  }

  // Gibt es zu diesem Browser gespeicherte Login-Dateien? (ohne zu entschlüsseln und ohne Microsoft zu fragen)
  function hasStoredLogin(browserKey) {
    const fileId = fileIdFor(browserKey);
    return !!fileId && filesOf(fileId).length > 0;
  }

  // Löscht alle Login-Dateien dieses Browsers sofort. Gibt die Anzahl gelöschter Dateien zurück.
  function deleteAll(browserKey) {
    const fileId = fileIdFor(browserKey);
    if (!fileId) return 0;
    let deleted = 0;
    for (const f of filesOf(fileId)) { try { fs.unlinkSync(path.join(dir, f)); deleted++; } catch {} }
    return deleted;
  }

  // Löscht Login-Dateien, die so lange nicht mehr benutzt wurden (aktive Logins werden mindestens täglich neu geschrieben)
  function pruneUnused(days = 90) {
    const limit = Date.now() - days * 86400000;
    let deleted = 0;
    let names = [];
    try { names = fs.readdirSync(dir); } catch { return 0; }
    for (const f of names) {
      if (!/^[0-9a-f]{32}_[a-z]+\.json(\.tmp)?$/.test(f)) continue;   // nur Login-Dateien, nichts anderes im Ordner
      try { if (fs.statSync(path.join(dir, f)).mtimeMs < limit) { fs.unlinkSync(path.join(dir, f)); deleted++; } } catch {}
    }
    return deleted;
  }

  return { login, hasStoredLogin, deleteAll, pruneUnused, fileId: fileIdFor };
}

module.exports = { createTokenVault, EncryptedFileCache, fileIdFor, normalizeKey };
