# LabyVoice Login-Speicher

So speichert [labyvoice.de](https://labyvoice.de) deinen Minecraft-Login. Die Datei [`token-vault.js`](token-vault.js) läuft genau so auf dem Server von LabyVoice. Sie braucht nur Node.js, keine weiteren Pakete.

LabyVoice ist ein inoffizielles Community-Projekt und gehört nicht zu LabyMod, der LabyMedia GmbH, Mojang oder Microsoft.

## Kurz gesagt

- Dein Passwort gibst du nur bei Microsoft ein, auf [microsoft.com/link](https://www.microsoft.com/link). LabyVoice sieht es nie.
- Die Tokens, die Microsoft danach ausstellt, liegen auf dem Server nur verschlüsselt.
- Den Schlüssel dazu hat nur dein Browser. Ohne ihn kann niemand die Dateien lesen, auch der Betreiber nicht.
- Solange du verbunden bist, braucht der Server Schlüssel und Token im Arbeitsspeicher. Ohne Token gibt es keine Anmeldung bei Mojang und LabyMod. Danach hält der Server nichts davon fest.

## Wie es funktioniert

**1. Der Schlüssel entsteht in deinem Browser.** Beim ersten Besuch erzeugt die Seite 24 Byte Zufall (192 Bit) und legt sie im `localStorage` unter `lv-key` ab. Das ist der Code auf labyvoice.de, du kannst ihn in den Entwicklerwerkzeugen deines Browsers nachlesen:

```js
const rnd = new Uint8Array(24); window.crypto.getRandomValues(rnd);
k = Array.from(rnd, (b) => b.toString(16).padStart(2, '0')).join('');   // 192 Bit Zufall
localStorage.setItem('lv-key', k);
```

**2. Der Dateiname ist nur ein Hash.** Auf dem Server heißen die Dateien nach dem SHA-256-Hash deines Schlüssels ([`fileIdFor`](token-vault.js#L31-L36)). Aus dem Namen lässt sich der Schlüssel nicht zurückrechnen.

**3. Verschlüsselt wird mit AES-256-GCM.** Den eigentlichen Schlüssel leitet scrypt aus deinem Browser-Schlüssel ab, mit einem neuen zufälligen Salt bei jedem Speichern ([`_key`](token-vault.js#L42) und [`_save`](token-vault.js#L56-L72)). Auf die Festplatte kommt nur der verschlüsselte Inhalt, dein Schlüssel nie.

**4. Lesen geht nur mit dem richtigen Schlüssel.** Mit einem falschen Schlüssel oder einer veränderten Datei kommt nichts heraus, dann musst du dich neu anmelden ([`_load`](token-vault.js#L44-L54)). Unverschlüsselte Dateien werden gar nicht angenommen.

**5. Löschen.** „Abmelden“ und „Alle meine Daten löschen“ auf labyvoice.de entfernen deine Login-Dateien sofort ([`deleteAll`](token-vault.js#L115-L122)). Logins, die 90 Tage nicht benutzt wurden, löscht der Server von selbst ([`pruneUnused`](token-vault.js#L124-L135)).

Die eigentliche Anmeldung bei Microsoft (Gerätecode) übernimmt die Bibliothek [prismarine-auth](https://github.com/PrismarineJS/prismarine-auth). Sie bekommt von dieser Datei nur den verschlüsselten Speicher gestellt ([`login`](token-vault.js#L89-L107)).

## Was das Token kann und was nicht

Mit den Tokens kann man Minecraft spielen und Dinge am Minecraft-Profil ändern, zum Beispiel Skin oder Namen. LabyVoice nutzt sie nur, um dich beim Voice-Chat von LabyMod und, wenn du es einschaltest, auf einem Minecraft-Server anzumelden.

An deine E-Mails, deine Dateien, dein Passwort oder die Einstellungen deines Microsoft-Kontos kommt man damit nicht.

## Was diese Seite nicht beweisen kann

Von außen kannst du nicht prüfen, ob auf dem Server wirklich genau diese Datei läuft. Das kann bei keinem Webdienst jemand von außen. Diese Seite zeigt, wie es gebaut ist, und du kannst es selbst nachvollziehen.

Wenn du LabyVoice nicht mehr nutzen willst:

1. Auf labyvoice.de unter „Sicherheit & Daten“ auf „Alle meine Daten löschen“ drücken. Das wirkt sofort.
2. Zusätzlich bei Microsoft unter [account.microsoft.com/security](https://account.microsoft.com/security) „Überall abmelden“ wählen. Laut Microsoft dauert das bis zu 24 Stunden.

## Selbst testen

```sh
node test/token-vault.test.js
```

Der Test prüft unter anderem, dass die Dateien weder Token noch Schlüssel im Klartext enthalten, dass ein falscher Schlüssel nichts liest, dass ein geändertes Bit auffällt und dass Löschen nur den eigenen Browser trifft. Er läuft auch bei jeder Änderung hier auf GitHub.

## Fehler gefunden?

Bitte nicht als öffentliches Issue, sondern privat über den Reiter „Security“ und dann „Report a vulnerability“. So kann ich es beheben, bevor es jemand ausnutzt.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
