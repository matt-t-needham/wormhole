// Pastes are encrypted between this page and the HTPC's own process, because the
// proxy in between can read TLS. pastes.py is the other half and explains the
// scheme: change them together.
const VERSION = 1;
const CURVE = { name: "ECDH", namedCurve: "P-256" };
const utf8 = new TextEncoder();

export const available = Boolean(globalThis.crypto?.subtle);

const toBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

function toB64(buffer) {
  const bytes = new Uint8Array(buffer);
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(text);
}

export const newId = () =>
  [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");

const newPair = () => crypto.subtle.generateKey(CURVE, false, ["deriveBits"]);
const rawPublic = async (pair) => new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));

async function context(direction, id, sender, receiver) {
  const head = utf8.encode(`bix-wormhole\0v${VERSION}\0${direction}\0${id}`);
  return new Uint8Array(await new Blob([head, sender, receiver]).arrayBuffer());
}

async function cipherKey(pair, peerRaw, info, use) {
  const peer = await crypto.subtle.importKey("raw", peerRaw, CURVE, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: peer }, pair.privateKey, 256);
  const secret = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
    secret, { name: "AES-GCM", length: 256 }, false, [use]);
}

/** Seal text for the HTPC, with a key pair used only for this paste. */
export async function seal(text, serverKey) {
  const id = newId();
  const pair = await newPair();
  const sender = await rawPublic(pair);
  const receiver = toBytes(serverKey);
  const info = await context("page-to-htpc", id, sender, receiver);
  const key = await cipherKey(pair, receiver, info, "encrypt");
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: info }, key, utf8.encode(text));
  return { v: VERSION, id, key: toB64(sender), nonce: toB64(nonce), sealed: toB64(sealed) };
}

// This page's own key pair: made at load, never stored, private half not exportable.
const mine = available ? newPair() : null;

export const readRequest = async () => ({ v: VERSION, key: toB64(await rawPublic(await mine)) });

/** Open a paste the HTPC sealed for this page. Throws if anything was altered. */
export async function open(id, message) {
  const pair = await mine;
  const sender = toBytes(message.key);
  const info = await context("htpc-to-page", id, sender, await rawPublic(pair));
  const key = await cipherKey(pair, sender, info, "decrypt");
  const text = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toBytes(message.nonce), additionalData: info }, key, toBytes(message.sealed));
  return new TextDecoder("utf-8", { ignoreBOM: true }).decode(text);
}
