'use strict';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const feedback = document.getElementById('status');
const details = document.getElementById('details');
const actions = document.getElementById('actions');
const code = document.getElementById('code');

function base64url(value) {
  return btoa(Array.from(new Uint8Array(value), byte => String.fromCharCode(byte)).join(''))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function bytes(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('Ungültige Base64url-Daten.');
  }
  const data = Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), ch => ch.charCodeAt(0));
  if (base64url(data) !== value) throw new Error('Nicht kanonische Base64url-Daten.');
  return data;
}

function hex(value) {
  return Array.from(new Uint8Array(value), byte => byte.toString(16).padStart(2, '0')).join('');
}

function sha256(...parts) {
  const data = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    data.set(part, offset);
    offset += part.length;
  }
  return crypto.subtle.digest('SHA-256', data);
}

async function challenge(decision, digest, id, nonce) {
  const prefix = encoder.encode(decision === 'ablehnen' ? 'ablehnen\0' : '');
  const hashBytes = Uint8Array.from(digest.match(/../g), pair => parseInt(pair, 16));
  return sha256(prefix, hashBytes, encoder.encode(id), nonce);
}

const CHALLENGE_VECTOR = {
  id: '0123456789abcdef0123456789abcdef',
  digest: 'abababababababababababababababababababababababababababababababab',
  nonce: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  erteilen: '08433c27312cadb1495b1fb60d418e8504373f5b26e3fb0435f733178c506d75',
  ablehnen: '32774d2c3e7ebd4f55c47c813dc650c3bd1080df4a7157ca710b1c8958b2f569'
};

async function challengeSelbsttest() {
  const vector = CHALLENGE_VECTOR;
  const nonce = Uint8Array.from(vector.nonce.match(/../g), pair => parseInt(pair, 16));
  for (const decision of ['erteilen', 'ablehnen']) {
    if (hex(await challenge(decision, vector.digest, vector.id, nonce)) !== vector[decision]) {
      throw new Error('Fehler bei der Challenge-Ableitung.');
    }
  }
}

function anzeigen(tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  details.append(element);
}

function button(label, run) {
  const element = document.createElement('button');
  element.type = 'button';
  element.textContent = label;
  element.addEventListener('click', async () => {
    const buttons = actions.querySelectorAll('button');
    buttons.forEach(item => { item.disabled = true; });
    feedback.textContent = '';
    try {
      await run();
      actions.replaceChildren();
    } catch (error) {
      feedback.textContent = error.name === 'NotAllowedError' ? 'Passkey-Vorgang abgebrochen.' : error.message;
      buttons.forEach(item => { item.disabled = false; });
    }
  });
  actions.append(element);
}

function ausgeben(prefix, payload) {
  code.value = prefix + base64url(encoder.encode(JSON.stringify(payload)));
  document.getElementById('result').hidden = false;
}

function credentials(ids) {
  return ids.map(id => ({ type: 'public-key', id: bytes(id) }));
}

function formatiert(text) {
  // JSON-Zahlen und Escape-Sequenzen beim Einrücken unverändert übernehmen.
  let depth = 0;
  return text.replace(/"(?:[^"\\]|\\.)*"|[{}\[\],:]|\s+/g, token => {
    if (token === '{' || token === '[') return token + '\n' + '  '.repeat(++depth);
    if (token === '}' || token === ']') return '\n' + '  '.repeat(--depth) + token;
    if (token === ',') return ',\n' + '  '.repeat(depth);
    if (token === ':') return ': ';
    return token.startsWith('"') ? token : '';
  });
}

async function antrag(data) {
  const content = data.inhalt;
  const digest = data.inhalt_sha256;
  const id = data.freigabe_id;
  const expiry = Date.parse(data.gueltig_bis_utc);
  if (typeof content !== 'string' || !/^[0-9a-f]{64}$/.test(digest) || !/^[0-9a-f]{32}$/.test(id) ||
      !Number.isFinite(expiry) || typeof data.titel !== 'string' || typeof data.art !== 'string' ||
      (data.betrag_usd !== null && !Number.isFinite(data.betrag_usd))) {
    throw new Error('Ungültige Antragsdaten.');
  }
  if (hex(await sha256(encoder.encode(content))) !== digest || data.kontrollwert !== digest.slice(0, 8)) {
    throw new Error('Inhalt stimmt nicht mit dem Kontrollwert überein.');
  }
  if (expiry <= Date.now()) throw new Error('Der Link ist abgelaufen.');
  JSON.parse(content);
  const allowed = credentials(data.credential_ids);
  const amount = new DataView(new ArrayBuffer(8));
  amount.setFloat64(0, data.betrag_usd);
  const metadata = JSON.stringify([data.art, data.titel,
    data.betrag_usd === null ? null : hex(amount.buffer), data.gueltig_bis_utc]);
  const binding = hex(await sha256(encoder.encode(metadata))).slice(0, 32);
  const options = [];
  for (const [decision, label] of [['erteilen', 'Erteilen'], ['ablehnen', 'Ablehnen']]) {
    const request = data.challenges[decision];
    const nonce = bytes(request.nonce);
    if (!/^[0-9a-f]{32}$/.test(request.id) || nonce.length !== 32 || hex(nonce.slice(16)) !== binding) {
      throw new Error('Die angezeigten Freigabedaten stimmen nicht mit der Challenge überein.');
    }
    options.push([label, request.id, await challenge(decision, digest, id, nonce)]);
  }
  anzeigen('h2', data.titel);
  anzeigen('p', 'Art ' + data.art);
  anzeigen('p', 'Betrag ' + (data.betrag_usd === null ? '–' : data.betrag_usd + ' USD'));
  anzeigen('p', 'Ablauf ' + new Date(expiry).toLocaleString('de-CH'));
  anzeigen('p', 'Kontrollwert ' + digest.slice(0, 8));
  anzeigen('pre', formatiert(content));
  for (const [label, challengeId, value] of options) {
    button(label, async () => {
      if (expiry <= Date.now()) throw new Error('Der Link ist abgelaufen.');
      const result = await navigator.credentials.get({ publicKey: {
        challenge: value, rpId: data.rp_id, allowCredentials: allowed, userVerification: 'required'
      } });
      ausgeben('EIRION-ANTWORT.v1.', {
        challenge_id: challengeId, credential_id: base64url(result.rawId),
        authenticatorData: base64url(result.response.authenticatorData),
        clientDataJSON: base64url(result.response.clientDataJSON),
        signature: base64url(result.response.signature)
      });
    });
  }
}

// Liest bzw. überspringt definite CBOR-Elemente und behält ihre Byteposition.
function cborReader(data, start = 0) {
  let offset = start;
  function take(size) {
    if (offset + size > data.length) throw new Error('Ungültige Authentifikatordaten.');
    const value = data.subarray(offset, offset + size);
    offset += size;
    return value;
  }
  function read(depth = 0) {
    const tag = take(1)[0];
    const type = tag >> 5;
    let size = tag & 31;
    if (depth > 8 || type > 5 || size > 27) throw new Error('Unzulässige CBOR-Daten.');
    if (size >= 24) {
      size = take(2 ** (size - 24)).reduce((value, byte) => value * 256 + byte, 0);
    }
    if (type < 2) return type === 0 ? size : -1 - size;
    if (type < 4) {
      const value = take(size);
      return type === 2 ? value : decoder.decode(value);
    }
    if (size > 128) throw new Error('Zu viele CBOR-Elemente.');
    if (type === 4) return Array.from({ length: size }, () => read(depth + 1));
    return new Map(Array.from({ length: size }, () => [read(depth + 1), read(depth + 1)]));
  }
  return { read, position: () => offset };
}

async function fingerabdruck(response) {
  if (typeof response.getPublicKey !== 'function') return 'Fingerabdruck in Eirion prüfen';
  // getPublicKey liefert SPKI. Eirion hasht die COSE-Bytes aus authData.
  const data = cborReader(new Uint8Array(response.attestationObject)).read().get('authData');
  const start = 55 + (data[53] * 256 + data[54]);
  const cbor = cborReader(data, start);
  cbor.read();
  return 'Fingerabdruck ' + hex(await sha256(data.slice(start, cbor.position()))).slice(0, 16);
}

function registrieren(data) {
  const publicKey = {
    challenge: bytes(data.challenge), rp: { id: data.rp_id, name: 'Eirion' },
    user: { ...data.user, id: bytes(data.user.id) },
    pubKeyCredParams: [-7, -257].map(alg => ({ type: 'public-key', alg })),
    excludeCredentials: credentials(data.credential_ids || []),
    attestation: 'none', authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
    timeout: 600000
  };
  anzeigen('p', 'Wählen Sie im Browser „Handy verwenden“, um den Passkey auf dem Handy einzurichten.');
  button('Fern-Passkey registrieren', async () => {
    const result = await navigator.credentials.create({ publicKey });
    document.getElementById('fingerprint').textContent = await fingerabdruck(result.response);
    ausgeben('EIRION-REG.v1.', {
      challenge_id: data.challenge_id, credential_id: base64url(result.rawId),
      attestationObject: base64url(result.response.attestationObject),
      clientDataJSON: base64url(result.response.clientDataJSON)
    });
  });
}

document.getElementById('copy').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(code.value);
    feedback.textContent = 'Antwortcode kopiert.';
  } catch {
    code.focus();
    code.select();
    feedback.textContent = 'Antwortcode ist markiert und kann kopiert werden.';
  }
});

async function start() {
  try {
    if (window.top !== window || location.protocol !== 'https:' || location.port) {
      throw new Error('Diese Seite benötigt ihre eigene HTTPS-Adresse.');
    }
    const match = /^#(a1|r1)\.([A-Za-z0-9_-]+)$/.exec(location.hash);
    if (!match) throw new Error('Gültigen Eirion-Link öffnen.');
    const data = JSON.parse(decoder.decode(bytes(match[2])));
    if (data.rp_id !== location.hostname) throw new Error('Die Domain stimmt nicht mit dem Link überein.');
    await challengeSelbsttest();
    if (match[1] === 'a1') await antrag(data);
    else registrieren(data);
  } catch (error) {
    details.replaceChildren();
    actions.replaceChildren();
    feedback.textContent = error.message;
  }
}

start();
