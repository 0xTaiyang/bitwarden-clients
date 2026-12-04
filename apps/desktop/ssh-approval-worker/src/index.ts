import { DurableObject } from "cloudflare:workers";

declare global {
  interface Env {
    ENROLLMENT_LIMITER: RateLimit;
  }
}

const MAX_BODY_BYTES = 32 * 1024;
const MAX_REQUEST_TTL_MS = 2 * 60 * 1000;
const DEVICE_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const HASH_PATTERN = /^[a-f0-9]{64}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const SECURITY_HEADERS = {
  "Cache-Control": "no-store",
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
  "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

type RequestMode = "approve" | "pair";
type RequestState = "pending" | "answered" | "denied" | "cancelled";

type RequestInput = {
  requestId: string;
  tokenHash: string;
  expiresAt: number;
  challenge: string;
  mode: RequestMode;
  credentialId?: string;
  pairAssertionChallenge?: string;
};

type Assertion = {
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
  userHandle?: string;
};

type Registration = {
  credentialId: string;
  publicKey: string;
  publicKeyAlgorithm: number;
  clientDataJSON: string;
  authenticatorData: string;
};

type Answer =
  | { decision: "deny" }
  | { assertion: Assertion }
  | { registration: Registration; assertion: Assertion };

type RequestRecord = RequestInput & {
  deviceId: string;
  rpId: string;
};

type StoredRequest = {
  request_id: string;
  token_hash: string;
  device_id: string;
  expires_at: number;
  challenge: string;
  pair_assertion_challenge: string | null;
  mode: RequestMode;
  credential_id: string | null;
  rp_id: string;
  state: RequestState;
  answer_json: string | null;
};

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function emptyResponse(status: number): Response {
  return new Response(null, { status });
}

function secure(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(name, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function hexBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return bytesToHex(new Uint8Array(digest));
}

function equalHash(left: string, right: string): boolean {
  if (!HASH_PATTERN.test(left) || !HASH_PATTERN.test(right)) {
    return false;
  }
  const leftBytes = hexBytes(left);
  const rightBytes = hexBytes(right);
  let difference = 0;
  for (let index = 0; index < leftBytes.length; index += 1) {
    difference |= leftBytes[index] ^ rightBytes[index];
  }
  return difference === 0;
}

function decodeBase64Url(value: string): Uint8Array {
  if (!BASE64URL_PATTERN.test(value)) {
    throw new HttpError(400, "Invalid request");
  }
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  try {
    const binary = atob(padded);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    throw new HttpError(400, "Invalid request");
  }
}

function isBase64Url(value: unknown, minimumBytes: number, maximumBytes: number): value is string {
  if (typeof value !== "string" || value.length === 0) {
    return false;
  }
  try {
    const decoded = decodeBase64Url(value);
    return decoded.length >= minimumBytes && decoded.length <= maximumBytes;
  } catch {
    return false;
  }
}

function isDeviceId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    DEVICE_ID_PATTERN.test(value) &&
    decodeBase64Url(value).length === 32
  );
}

function firstRow<Row extends Record<string, SqlStorageValue>>(
  cursor: SqlStorageCursor<Row>,
): Row | null {
  return cursor.toArray()[0] ?? null;
}

async function readJson(request: Request): Promise<unknown> {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength !== null) {
    const parsedLength = Number(contentLength);
    if (!Number.isSafeInteger(parsedLength) || parsedLength < 0) {
      throw new HttpError(400, "Invalid request");
    }
    if (parsedLength > MAX_BODY_BYTES) {
      throw new HttpError(413, "Request too large");
    }
  }

  if (!request.body) {
    throw new HttpError(400, "Invalid request");
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new HttpError(413, "Request too large");
    }
    chunks.push(value);
  }

  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch {
    throw new HttpError(400, "Invalid request");
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).every((key) => keys.includes(key));
}

function parseDeviceEnrollment(value: unknown): { deviceId: string; deviceSecret: string } {
  if (!isRecord(value) || !hasOnlyKeys(value, ["deviceId", "deviceSecret"])) {
    throw new HttpError(400, "Invalid request");
  }
  const { deviceId, deviceSecret } = value;
  if (!isDeviceId(deviceId) || !isBase64Url(deviceSecret, 32, 32)) {
    throw new HttpError(400, "Invalid request");
  }
  return { deviceId, deviceSecret };
}

function parseRequestInput(value: unknown): RequestInput {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "requestId",
      "tokenHash",
      "expiresAt",
      "challenge",
      "mode",
      "credentialId",
      "pairAssertionChallenge",
    ])
  ) {
    throw new HttpError(400, "Invalid request");
  }

  const { requestId, tokenHash, expiresAt, challenge, mode, credentialId, pairAssertionChallenge } =
    value;
  const now = Date.now();
  if (
    typeof requestId !== "string" ||
    !DEVICE_ID_PATTERN.test(requestId) ||
    decodeBase64Url(requestId).length !== 32 ||
    typeof tokenHash !== "string" ||
    !HASH_PATTERN.test(tokenHash) ||
    typeof expiresAt !== "number" ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= now ||
    expiresAt > now + MAX_REQUEST_TTL_MS ||
    !isBase64Url(challenge, 16, 64) ||
    (mode !== "approve" && mode !== "pair")
  ) {
    throw new HttpError(400, "Invalid request");
  }

  if (credentialId !== undefined && !isBase64Url(credentialId, 1, 1024)) {
    throw new HttpError(400, "Invalid request");
  }
  if (mode === "approve" && pairAssertionChallenge !== undefined) {
    throw new HttpError(400, "Invalid request");
  }
  if (
    mode === "pair" &&
    (!isBase64Url(pairAssertionChallenge, 16, 64) || pairAssertionChallenge === challenge)
  ) {
    throw new HttpError(400, "Invalid request");
  }

  return {
    requestId,
    tokenHash,
    expiresAt,
    challenge,
    mode,
    ...(typeof credentialId === "string" ? { credentialId } : {}),
    ...(typeof pairAssertionChallenge === "string" ? { pairAssertionChallenge } : {}),
  };
}

function parseAssertion(value: unknown): Assertion {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "credentialId",
      "authenticatorData",
      "clientDataJSON",
      "signature",
      "userHandle",
    ])
  ) {
    throw new HttpError(400, "Invalid request");
  }
  const { credentialId, authenticatorData, clientDataJSON, signature, userHandle } = value;
  if (
    !isBase64Url(credentialId, 1, 1024) ||
    !isBase64Url(authenticatorData, 37, 8192) ||
    !isBase64Url(clientDataJSON, 2, 8192) ||
    !isBase64Url(signature, 1, 8192) ||
    (userHandle !== undefined && !isBase64Url(userHandle, 1, 64))
  ) {
    throw new HttpError(400, "Invalid request");
  }
  return {
    credentialId,
    authenticatorData,
    clientDataJSON,
    signature,
    ...(typeof userHandle === "string" ? { userHandle } : {}),
  };
}

function parseRegistration(value: unknown): Registration {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "credentialId",
      "publicKey",
      "publicKeyAlgorithm",
      "clientDataJSON",
      "authenticatorData",
    ])
  ) {
    throw new HttpError(400, "Invalid request");
  }
  const { credentialId, publicKey, publicKeyAlgorithm, clientDataJSON, authenticatorData } = value;
  if (
    !isBase64Url(credentialId, 1, 1024) ||
    !isBase64Url(publicKey, 1, 2048) ||
    typeof publicKeyAlgorithm !== "number" ||
    !Number.isSafeInteger(publicKeyAlgorithm) ||
    !isBase64Url(clientDataJSON, 2, 8192) ||
    !isBase64Url(authenticatorData, 37, 8192)
  ) {
    throw new HttpError(400, "Invalid request");
  }
  return { credentialId, publicKey, publicKeyAlgorithm, clientDataJSON, authenticatorData };
}

function parsePublicAnswer(value: unknown, mode: RequestMode): Answer {
  if (!isRecord(value)) {
    throw new HttpError(400, "Invalid request");
  }
  if (value.decision === "deny" && Object.keys(value).length === 1) {
    return { decision: "deny" };
  }
  if (mode === "approve" && Object.keys(value).length === 1 && "assertion" in value) {
    return { assertion: parseAssertion(value.assertion) };
  }
  if (
    mode === "pair" &&
    Object.keys(value).length === 2 &&
    "registration" in value &&
    "assertion" in value
  ) {
    return {
      registration: parseRegistration(value.registration),
      assertion: parseAssertion(value.assertion),
    };
  }
  throw new HttpError(400, "Invalid request");
}

function bearer(request: Request): string | null {
  const header = request.headers.get("Authorization");
  if (!header?.startsWith("Bearer ")) {
    return null;
  }
  return header.slice("Bearer ".length);
}

function macDeviceId(request: Request): string | null {
  const value = request.headers.get("X-Device-Id");
  return isDeviceId(value) ? value : null;
}

async function authenticateDevice(
  request: Request,
  env: Env,
): Promise<{ deviceId: string; secretHash: string } | null> {
  const deviceId = macDeviceId(request);
  const secret = bearer(request);
  if (!deviceId || !secret || !isBase64Url(secret, 32, 32)) {
    return null;
  }
  const secretHash = await sha256Hex(secret);
  const device = env.DEVICES.getByName(deviceId);
  return (await device.hasSecretHash(secretHash)) ? { deviceId, secretHash } : null;
}

async function handleApi(request: Request, env: Env, url: URL): Promise<Response> {
  if (url.pathname === "/api/device" && request.method === "POST") {
    const clientIp = request.headers.get("CF-Connecting-IP") ?? "unknown";
    const rateLimit = await env.ENROLLMENT_LIMITER.limit({ key: clientIp });
    if (!rateLimit.success) {
      return emptyResponse(429);
    }
    const input = parseDeviceEnrollment(await readJson(request));
    const hash = await sha256Hex(input.deviceSecret);
    const device = env.DEVICES.getByName(input.deviceId);
    return (await device.register(hash))
      ? jsonResponse({ status: "registered" }, 201)
      : emptyResponse(409);
  }

  if (url.pathname === "/api/requests" && request.method === "POST") {
    const authenticated = await authenticateDevice(request, env);
    if (!authenticated) {
      return emptyResponse(401);
    }
    const input = parseRequestInput(await readJson(request));
    const requestObject = env.REQUESTS.getByName(input.requestId);
    const created = await requestObject.createRequest({
      ...input,
      deviceId: authenticated.deviceId,
      rpId: env.RP_ID,
    });
    return created ? jsonResponse({ status: "accepted" }, 202) : emptyResponse(409);
  }

  const requestIdMatch = /^\/api\/requests\/([A-Za-z0-9_-]{43})(?:\/(result|cancel))?$/.exec(
    url.pathname,
  );
  if (!requestIdMatch || decodeBase64Url(requestIdMatch[1]).length !== 32) {
    return emptyResponse(404);
  }
  const [, requestId, action] = requestIdMatch;

  if (action === undefined && request.method === "GET") {
    const token = bearer(request);
    if (!token || !isBase64Url(token, 32, 32)) {
      return emptyResponse(410);
    }
    const tokenHash = await sha256Hex(token);
    const requestObject = env.REQUESTS.getByName(requestId);
    const metadata = await requestObject.getPublicMetadata(tokenHash, Date.now());
    return metadata ? jsonResponse(metadata) : emptyResponse(410);
  }

  if (action === undefined && request.method === "POST") {
    const token = bearer(request);
    if (!token || !isBase64Url(token, 32, 32)) {
      return emptyResponse(410);
    }
    const requestObject = env.REQUESTS.getByName(requestId);
    const tokenHash = await sha256Hex(token);
    const mode = await requestObject.getPublicAnswerMode(tokenHash, Date.now());
    if (!mode) {
      return emptyResponse(410);
    }
    const answer = parsePublicAnswer(await readJson(request), mode);
    const result = await requestObject.submitAnswer(tokenHash, answer, Date.now());
    if (result === "gone") {
      return emptyResponse(410);
    }
    if (result === "conflict") {
      return emptyResponse(409);
    }
    return jsonResponse({ status: "accepted" });
  }

  if (action === "result" && request.method === "GET") {
    const authenticated = await authenticateDevice(request, env);
    if (!authenticated) {
      return emptyResponse(401);
    }
    const requestObject = env.REQUESTS.getByName(requestId);
    const result = await requestObject.getResult(authenticated.deviceId, Date.now());
    return result === null ? emptyResponse(404) : jsonResponse(result);
  }

  if (action === "cancel" && request.method === "POST") {
    const authenticated = await authenticateDevice(request, env);
    if (!authenticated) {
      return emptyResponse(401);
    }
    const requestObject = env.REQUESTS.getByName(requestId);
    const cancelled = await requestObject.cancel(authenticated.deviceId);
    return cancelled ? jsonResponse({ status: "cancelled" }) : emptyResponse(404);
  }

  return emptyResponse(405);
}

export class DeviceDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS device (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          secret_hash TEXT NOT NULL
        )
      `);
    });
  }

  register(secretHash: string): boolean {
    if (!HASH_PATTERN.test(secretHash)) {
      return false;
    }
    const existing = firstRow(
      this.ctx.storage.sql.exec<{ id: number }>("SELECT id FROM device WHERE id = 1"),
    );
    if (existing) {
      return false;
    }
    this.ctx.storage.sql.exec("INSERT INTO device (id, secret_hash) VALUES (1, ?)", secretHash);
    return true;
  }

  hasSecretHash(secretHash: string): boolean {
    if (!HASH_PATTERN.test(secretHash)) {
      return false;
    }
    const row = firstRow(
      this.ctx.storage.sql.exec<{ secret_hash: string }>(
        "SELECT secret_hash FROM device WHERE id = 1",
      ),
    );
    return (
      row !== null && typeof row.secret_hash === "string" && equalHash(row.secret_hash, secretHash)
    );
  }
}

export class RequestDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS ssh_request (
          request_id TEXT PRIMARY KEY,
          token_hash TEXT NOT NULL,
          device_id TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          challenge TEXT NOT NULL,
          pair_assertion_challenge TEXT,
          mode TEXT NOT NULL CHECK (mode IN ('approve', 'pair')),
          credential_id TEXT,
          rp_id TEXT NOT NULL,
          state TEXT NOT NULL CHECK (state IN ('pending', 'answered', 'denied', 'cancelled')),
          answer_json TEXT
        )
      `);
    });
  }

  async createRequest(record: RequestRecord): Promise<boolean> {
    if (this.readRecord()) {
      return false;
    }
    this.ctx.storage.sql.exec(
      `INSERT INTO ssh_request (
        request_id, token_hash, device_id, expires_at, challenge, pair_assertion_challenge,
        mode, credential_id, rp_id, state, answer_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL)`,
      record.requestId,
      record.tokenHash,
      record.deviceId,
      record.expiresAt,
      record.challenge,
      record.pairAssertionChallenge ?? null,
      record.mode,
      record.credentialId ?? null,
      record.rpId,
    );
    await this.ctx.storage.setAlarm(record.expiresAt);
    return true;
  }

  getPublicMetadata(
    tokenHash: string,
    now: number,
  ): {
    mode: RequestMode;
    challenge: string;
    pairAssertionChallenge?: string;
    rpId: string;
    credentialId?: string;
    expiresAt: number;
  } | null {
    const row = this.readRecord();
    if (
      !row ||
      !equalHash(row.token_hash, tokenHash) ||
      row.state !== "pending" ||
      now >= row.expires_at
    ) {
      return null;
    }
    return {
      mode: row.mode,
      challenge: row.challenge,
      ...(row.pair_assertion_challenge
        ? { pairAssertionChallenge: row.pair_assertion_challenge }
        : {}),
      rpId: row.rp_id,
      ...(row.credential_id ? { credentialId: row.credential_id } : {}),
      expiresAt: row.expires_at,
    };
  }

  getPublicAnswerMode(tokenHash: string, now: number): RequestMode | null {
    const row = this.readRecord();
    if (!row || !equalHash(row.token_hash, tokenHash) || now >= row.expires_at) {
      return null;
    }
    return row.mode;
  }

  submitAnswer(tokenHash: string, answer: Answer, now: number): "accepted" | "gone" | "conflict" {
    const row = this.readRecord();
    if (!row || !equalHash(row.token_hash, tokenHash) || now >= row.expires_at) {
      return "gone";
    }
    if (row.state !== "pending") {
      return "conflict";
    }
    if (
      (row.mode === "approve" && "registration" in answer) ||
      (row.mode === "pair" && "assertion" in answer && !("registration" in answer))
    ) {
      return "conflict";
    }
    const nextState = "decision" in answer ? "denied" : "answered";
    this.ctx.storage.sql.exec(
      "UPDATE ssh_request SET state = ?, answer_json = ? WHERE request_id = ? AND state = 'pending'",
      nextState,
      JSON.stringify(answer),
      row.request_id,
    );
    return "accepted";
  }

  getResult(
    deviceId: string,
    now: number,
  ): {
    status: "pending" | "answered" | "denied" | "expired" | "cancelled";
    assertion?: Assertion;
    registration?: Registration;
  } | null {
    const row = this.readRecord();
    if (!row) {
      return { status: "expired" };
    }
    if (row.device_id !== deviceId) {
      return null;
    }
    if (now >= row.expires_at) {
      return { status: "expired" };
    }
    if (row.state === "answered" && row.answer_json) {
      const answer = JSON.parse(row.answer_json) as Answer;
      return {
        status: "answered",
        ...("assertion" in answer ? { assertion: answer.assertion } : {}),
        ...("registration" in answer ? { registration: answer.registration } : {}),
      };
    }
    return { status: row.state };
  }

  cancel(deviceId: string): boolean {
    const row = this.readRecord();
    if (!row) {
      return true;
    }
    if (row.device_id !== deviceId) {
      return false;
    }
    if (row.state === "pending") {
      this.ctx.storage.sql.exec(
        "UPDATE ssh_request SET state = 'cancelled' WHERE request_id = ? AND state = 'pending'",
        row.request_id,
      );
    }
    return true;
  }

  async alarm(): Promise<void> {
    this.ctx.storage.sql.exec("DELETE FROM ssh_request");
  }

  private readRecord(): StoredRequest | null {
    return firstRow(this.ctx.storage.sql.exec<StoredRequest>("SELECT * FROM ssh_request LIMIT 1"));
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/api/")) {
        return secure(await handleApi(request, env, url));
      }

      if (request.method !== "GET" && request.method !== "HEAD") {
        return secure(emptyResponse(405));
      }
      if (/^\/r\/[A-Za-z0-9_-]{43}$/.test(url.pathname)) {
        const pageUrl = new URL("/index.html", url);
        return secure(await env.ASSETS.fetch(new Request(pageUrl, request)));
      }
      if (url.pathname.startsWith("/assets/")) {
        return secure(await env.ASSETS.fetch(request));
      }
      return secure(emptyResponse(404));
    } catch (error) {
      if (error instanceof HttpError) {
        return secure(jsonResponse({ error: error.message }, error.status));
      }
      return secure(jsonResponse({ error: "Request failed" }, 500));
    }
  },
} satisfies ExportedHandler<Env>;
