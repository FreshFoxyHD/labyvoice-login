// Prüft den Login-Speicher (lib/token-vault.js): verschlüsselt, ohne Schlüssel nicht lesbar, Änderungen fallen auf,
// Dateiname verrät den Schlüssel nicht, Löschen trifft nur den eigenen Browser, alte Logins verschwinden nach 90 Tagen.
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createTokenVault, EncryptedFileCache, fileIdFor } = require('../token-vault');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-test-'));
const key = () => crypto.randomBytes(24).toString('hex');   // wie im Browser: 24 Byte Zufall als Hex
const SECRET = { token: 'GEHEIMES-TOKEN-0815', refresh: 'VERLAENGERUNG-4711' };

// Nachbau von prismarine-auth: fragt den Speicher, fordert ohne gespeicherten Login einen Gerätecode an
class FakeAuthflow {
  constructor(username, cacheFactory, options, onCode) { Object.assign(this, { username, cacheFactory, options, onCode }); }
  async getMinecraftJavaToken() {
    const live = this.cacheFactory({ cacheName: 'live', username: this.username });
    const cur = await live.getCached();
    if (!cur.token) { this.onCode({ user_code: 'ABCD1234', verification_uri: 'https://www.microsoft.com/link' }); await live.setCached(SECRET); }
    await this.cacheFactory({ cacheName: 'mca', username: this.username }).setCached({ mc: 'mc-token' });
    return { token: 'mc-token', profile: { id: this.username === 'gesperrt' ? 'x' : '0000000000004000800000000000abcd', name: 'Steve' } };
  }
}
const quiet = { log() {} };

(async () => {
  try {
    // 1) Verschlüsselt: im Klartext der Datei steht nichts vom Token
    const k1 = key(), f1 = path.join(dir, 'probe_live.json');
    await new EncryptedFileCache(f1, k1).setCached(SECRET);
    const raw = fs.readFileSync(f1, 'utf8');
    assert(!raw.includes('GEHEIM') && !raw.includes('VERLAENGERUNG') && !raw.includes(k1), 'Klartext in der Datei');
    assert.strictEqual(JSON.parse(raw).__enc, 1);
    assert.strictEqual(fs.statSync(f1).mode & 0o777, 0o600, 'Datei muss nur für den Server-Benutzer lesbar sein');
    console.log('ok  Datei enthält weder Token noch Schlüssel, nur verschlüsselte Daten (Rechte 600)');

    // 2) Mit dem richtigen Schlüssel lesbar, mit jedem anderen nicht
    assert.deepStrictEqual(await new EncryptedFileCache(f1, k1).getCached(), SECRET);
    assert.deepStrictEqual(await new EncryptedFileCache(f1, key()).getCached(), {});
    console.log('ok  richtiger Schlüssel liest, falscher Schlüssel bekommt nichts');

    // 3) Veränderte Datei fällt auf (GCM-Prüfsumme)
    const obj = JSON.parse(raw), d = Buffer.from(obj.data, 'base64'); d[0] ^= 1;
    fs.writeFileSync(f1, JSON.stringify({ ...obj, data: d.toString('base64') }));
    assert.deepStrictEqual(await new EncryptedFileCache(f1, k1).getCached(), {});
    console.log('ok  ein geändertes Bit macht die Datei unlesbar statt falsche Daten zu liefern');

    // 4) Unverschlüsselte Dateien werden nicht angenommen
    fs.writeFileSync(f1, JSON.stringify(SECRET));
    assert.deepStrictEqual(await new EncryptedFileCache(f1, k1).getCached(), {});
    console.log('ok  Klartext-Dateien werden ignoriert');

    // 5) Jedes Speichern mit neuem Salt und IV
    const c = new EncryptedFileCache(f1, k1);
    await c.setCached(SECRET); const a = JSON.parse(fs.readFileSync(f1, 'utf8'));
    await c.setCached(SECRET); const b = JSON.parse(fs.readFileSync(f1, 'utf8'));
    assert(a.salt !== b.salt && a.iv !== b.iv && a.data !== b.data);
    fs.unlinkSync(f1);
    console.log('ok  gleicher Inhalt ergibt jedes Mal andere Daten (neues Salt und neuer IV)');

    // 6) Dateiname: fester Hash, verrät den Schlüssel nicht
    const k2 = key(), id2 = fileIdFor(k2);
    assert(/^[0-9a-f]{32}$/.test(id2) && id2 === fileIdFor(k2) && id2 !== fileIdFor(key()) && !k2.includes(id2));
    assert.strictEqual(id2, crypto.createHash('sha256').update(k2).digest('hex').slice(0, 32));
    console.log('ok  Dateiname = SHA-256 des Schlüssels, je Browser verschieden');

    // 7) Anmelden, gespeicherten Login benutzen, nur eigene Dateien löschen
    const vault = createTokenVault({ dir, Authflow: FakeAuthflow, Titles: { MinecraftNintendoSwitch: 'switch' }, log: quiet });
    let codes = 0;
    const kA = key(), kB = key();
    const accA = await vault.login(kA, () => codes++);
    await vault.login(kB, () => codes++);
    assert.strictEqual(codes, 2, 'beim ersten Mal je ein Gerätecode');
    await vault.login(kA, () => codes++);
    assert.strictEqual(codes, 2, 'beim zweiten Mal kein neuer Code, Login kommt aus dem Speicher');
    assert.strictEqual(accA.username, 'Steve');
    assert(vault.hasStoredLogin(kA) && vault.hasStoredLogin(kB) && !vault.hasStoredLogin(key()));
    for (const f of fs.readdirSync(dir)) assert(!fs.readFileSync(path.join(dir, f), 'utf8').includes('GEHEIM'), f + ' enthält Klartext');
    assert.strictEqual(vault.deleteAll(kA), 2);
    assert(!vault.hasStoredLogin(kA) && vault.hasStoredLogin(kB), 'nur die Dateien von Browser A gelöscht');
    assert.strictEqual(vault.deleteAll(key()), 0, 'ein fremder Schlüssel löscht nichts');
    console.log('ok  Anmelden, Wiederverwenden ohne neuen Code, Löschen trifft nur den eigenen Browser');

    // 8) Gesperrte Konten
    const v2 = createTokenVault({ dir, Authflow: FakeAuthflow, Titles: {}, isBlocked: (id) => id === '0000000000004000800000000000abcd', log: quiet });
    await assert.rejects(v2.login(key(), () => {}), (e) => e.code === 'blocked');
    console.log('ok  gesperrte Konten werden abgewiesen');

    // 9) Nach 90 Tagen ohne Nutzung gelöscht, andere Dateien im Ordner bleiben
    fs.writeFileSync(path.join(dir, 'codes.json'), '{}');
    const old = Date.now() / 1000 - 91 * 86400;
    for (const f of fs.readdirSync(dir)) if (f.startsWith(fileIdFor(kB))) fs.utimesSync(path.join(dir, f), old, old);
    fs.utimesSync(path.join(dir, 'codes.json'), old, old);
    const removed = vault.pruneUnused(90);
    assert.strictEqual(removed, 2);
    assert(!vault.hasStoredLogin(kB) && fs.existsSync(path.join(dir, 'codes.json')));
    console.log('ok  ungenutzte Logins nach 90 Tagen gelöscht, sonst nichts angefasst');

    console.log('ALLE TESTS BESTANDEN');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((e) => { console.error(e); process.exit(1); });
