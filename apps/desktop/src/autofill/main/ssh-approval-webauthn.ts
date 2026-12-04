import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";

export const SSH_APPROVAL_RP_ID = "approve.taiyang.eu.org";
export const SSH_APPROVAL_ORIGIN = `https://${SSH_APPROVAL_RP_ID}`;

export interface SshApprovalAssertion {
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
  userHandle?: string;
}

export interface SshApprovalRegistration {
  credentialId: string;
  publicKey: string;
  publicKeyAlgorithm: number;
  authenticatorData: string;
  clientDataJSON: string;
}

export interface SshApprovalCredential {
  credentialId: string;
  publicKey: string;
  publicKeyAlgorithm: -7;
  signCount: number;
}

interface ClientData {
  type?: unknown;
  challenge?: unknown;
  origin?: unknown;
  crossOrigin?: unknown;
}

export function decodeBase64Url(value: unknown): Buffer {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    throw new Error("Invalid WebAuthn response");
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) {
    throw new Error("Invalid WebAuthn response");
  }
  return decoded;
}

export function verifySshApprovalAssertion(
  assertion: SshApprovalAssertion,
  credential: SshApprovalCredential,
  challenge: string,
): number {
  const clientDataBytes = decodeBase64Url(assertion?.clientDataJSON);
  const clientData = parseClientData(clientDataBytes);
  validateClientData(clientData, "webauthn.get", challenge);

  const authenticatorData = decodeBase64Url(assertion.authenticatorData);
  const signCount = validateAuthenticatorData(authenticatorData, false);
  const actualCredentialId = decodeBase64Url(assertion.credentialId);
  const expectedCredentialId = decodeBase64Url(credential.credentialId);
  if (!constantTimeEqual(actualCredentialId, expectedCredentialId)) {
    throw new Error("Invalid WebAuthn response");
  }
  if (credential.publicKeyAlgorithm !== -7 || !validSignCount(signCount, credential.signCount)) {
    throw new Error("Invalid WebAuthn response");
  }

  const key = parseEs256PublicKey(credential.publicKey);
  const signature = decodeBase64Url(assertion.signature);
  const signedData = Buffer.concat([
    authenticatorData,
    createHash("sha256").update(clientDataBytes).digest(),
  ]);
  if (!verify("sha256", signedData, key, signature)) {
    throw new Error("Invalid WebAuthn response");
  }
  return signCount === 0 ? credential.signCount : signCount;
}

export function verifySshApprovalPair(
  registration: SshApprovalRegistration,
  assertion: SshApprovalAssertion,
  registrationChallenge: string,
  assertionChallenge: string,
): SshApprovalCredential {
  if (registration?.publicKeyAlgorithm !== -7) {
    throw new Error("Invalid WebAuthn registration");
  }
  const registrationClientData = decodeBase64Url(registration.clientDataJSON);
  validateClientData(
    parseClientData(registrationClientData),
    "webauthn.create",
    registrationChallenge,
  );

  const registrationAuthenticatorData = decodeBase64Url(registration.authenticatorData);
  const registrationSignCount = validateAuthenticatorData(registrationAuthenticatorData, true);
  const registeredCredentialId = decodeBase64Url(registration.credentialId);
  const attestedCredentialId = readAttestedCredentialId(registrationAuthenticatorData);
  if (!constantTimeEqual(registeredCredentialId, attestedCredentialId)) {
    throw new Error("Invalid WebAuthn registration");
  }

  const publicKey = decodeBase64Url(registration.publicKey);
  parseEs256PublicKey(registration.publicKey);
  const credential: SshApprovalCredential = {
    credentialId: registration.credentialId,
    publicKey: publicKey.toString("base64url"),
    publicKeyAlgorithm: -7,
    signCount: registrationSignCount,
  };
  const assertionSignCount = verifySshApprovalAssertion(assertion, credential, assertionChallenge);
  return {
    ...credential,
    signCount: Math.max(registrationSignCount, assertionSignCount),
  };
}

function parseClientData(bytes: Buffer): ClientData {
  if (bytes.length === 0 || bytes.length > 8_192) {
    throw new Error("Invalid WebAuthn response");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error("Invalid WebAuthn response");
  }
  if (parsed == null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid WebAuthn response");
  }
  return parsed as ClientData;
}

function validateClientData(data: ClientData, expectedType: string, challenge: string): void {
  if (
    data.type !== expectedType ||
    data.origin !== SSH_APPROVAL_ORIGIN ||
    data.crossOrigin === true ||
    typeof data.challenge !== "string" ||
    !constantTimeEqual(Buffer.from(data.challenge), Buffer.from(challenge))
  ) {
    throw new Error("Invalid WebAuthn response");
  }
}

function validateAuthenticatorData(data: Buffer, registration: boolean): number {
  if (data.length < 37) {
    throw new Error("Invalid WebAuthn response");
  }
  const expectedRpIdHash = createHash("sha256").update(SSH_APPROVAL_RP_ID).digest();
  if (!constantTimeEqual(data.subarray(0, 32), expectedRpIdHash)) {
    throw new Error("Invalid WebAuthn response");
  }
  const flags = data[32];
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  const attestedCredentialData = (flags & 0x40) !== 0;
  if (!userPresent || !userVerified || (registration && !attestedCredentialData)) {
    throw new Error("Invalid WebAuthn response");
  }
  return data.readUInt32BE(33);
}

function readAttestedCredentialId(authenticatorData: Buffer): Buffer {
  const aaguidAndLengthEnd = 37 + 16 + 2;
  if (authenticatorData.length < aaguidAndLengthEnd) {
    throw new Error("Invalid WebAuthn registration");
  }
  const credentialIdLength = authenticatorData.readUInt16BE(53);
  const credentialIdStart = 55;
  const credentialIdEnd = credentialIdStart + credentialIdLength;
  if (credentialIdLength === 0 || credentialIdEnd > authenticatorData.length) {
    throw new Error("Invalid WebAuthn registration");
  }
  return authenticatorData.subarray(credentialIdStart, credentialIdEnd);
}

function parseEs256PublicKey(publicKey: string) {
  let key;
  try {
    key = createPublicKey({
      key: decodeBase64Url(publicKey),
      format: "der",
      type: "spki",
    });
  } catch {
    throw new Error("Invalid WebAuthn public key");
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new Error("Invalid WebAuthn public key");
  }
  return key;
}

function validSignCount(received: number, stored: number): boolean {
  return !(received !== 0 && stored !== 0 && received < stored);
}

function constantTimeEqual(left: Buffer, right: Buffer): boolean {
  return left.length === right.length && timingSafeEqual(left, right);
}
