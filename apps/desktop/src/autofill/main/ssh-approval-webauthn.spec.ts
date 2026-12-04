import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

import {
  SSH_APPROVAL_ORIGIN,
  SSH_APPROVAL_RP_ID,
  SshApprovalAssertion,
  SshApprovalCredential,
  SshApprovalRegistration,
  verifySshApprovalAssertion,
  verifySshApprovalPair,
} from "./ssh-approval-webauthn";

describe("SSH approval WebAuthn verification", () => {
  const challenge = randomBytes(32).toString("base64url");
  const credentialId = randomBytes(24);
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const publicKeyDer = publicKey.export({ type: "spki", format: "der" });
  const credential: SshApprovalCredential = {
    credentialId: credentialId.toString("base64url"),
    publicKey: publicKeyDer.toString("base64url"),
    publicKeyAlgorithm: -7,
    signCount: 1,
  };

  function authData(flags = 0x05, count = 2, rpId = SSH_APPROVAL_RP_ID): Buffer {
    return Buffer.concat([
      createHash("sha256").update(rpId).digest(),
      Buffer.from([flags]),
      Buffer.from([0, 0, 0, count]),
    ]);
  }

  function clientData(
    currentChallenge = challenge,
    origin = SSH_APPROVAL_ORIGIN,
    type = "webauthn.get",
  ): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge: currentChallenge, origin }));
  }

  function assertion(
    overrides: {
      currentChallenge?: string;
      origin?: string;
      type?: string;
      authenticatorData?: Buffer;
      signature?: Buffer;
      responseCredentialId?: Buffer;
      clientDataBytes?: Buffer;
    } = {},
  ): SshApprovalAssertion {
    const clientDataJSON =
      overrides.clientDataBytes ??
      clientData(overrides.currentChallenge, overrides.origin, overrides.type);
    const authenticatorData = overrides.authenticatorData ?? authData();
    const signature =
      overrides.signature ??
      sign(
        "sha256",
        Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJSON).digest()]),
        privateKey,
      );
    return {
      credentialId: (overrides.responseCredentialId ?? credentialId).toString("base64url"),
      authenticatorData: authenticatorData.toString("base64url"),
      clientDataJSON: clientDataJSON.toString("base64url"),
      signature: signature.toString("base64url"),
    };
  }

  it("accepts an ES256 signature bound to the expected challenge and origin", () => {
    expect(verifySshApprovalAssertion(assertion(), credential, challenge)).toBe(2);
  });

  it("rejects malformed client data JSON", () => {
    const malformed = Buffer.from("{");
    expect(() =>
      verifySshApprovalAssertion(assertion({ clientDataBytes: malformed }), credential, challenge),
    ).toThrow("Invalid WebAuthn response");
  });

  it("rejects a wrong origin", () => {
    expect(() =>
      verifySshApprovalAssertion(
        assertion({ origin: "https://attacker.example" }),
        credential,
        challenge,
      ),
    ).toThrow("Invalid WebAuthn response");
  });

  it("rejects a wrong client data type", () => {
    expect(() =>
      verifySshApprovalAssertion(assertion({ type: "webauthn.create" }), credential, challenge),
    ).toThrow("Invalid WebAuthn response");
  });

  it("rejects a replayed challenge", () => {
    const oldChallenge = randomBytes(32).toString("base64url");
    expect(() =>
      verifySshApprovalAssertion(
        assertion({ currentChallenge: oldChallenge }),
        credential,
        challenge,
      ),
    ).toThrow("Invalid WebAuthn response");
  });

  it("rejects a wrong RP ID hash", () => {
    expect(() =>
      verifySshApprovalAssertion(
        assertion({ authenticatorData: authData(0x05, 2, "attacker.example") }),
        credential,
        challenge,
      ),
    ).toThrow("Invalid WebAuthn response");
  });

  it("requires user verification", () => {
    expect(() =>
      verifySshApprovalAssertion(
        assertion({ authenticatorData: authData(0x01) }),
        credential,
        challenge,
      ),
    ).toThrow("Invalid WebAuthn response");
  });

  it("rejects a bad signature", () => {
    expect(() =>
      verifySshApprovalAssertion(assertion({ signature: randomBytes(64) }), credential, challenge),
    ).toThrow("Invalid WebAuthn response");
  });

  it("rejects a mismatched credential ID", () => {
    expect(() =>
      verifySshApprovalAssertion(
        assertion({ responseCredentialId: randomBytes(24) }),
        credential,
        challenge,
      ),
    ).toThrow("Invalid WebAuthn response");
  });

  it("accepts a registration only with an attested credential and signed proof assertion", () => {
    const pairAssertionChallenge = randomBytes(32).toString("base64url");
    const registrationAuthenticatorData = Buffer.concat([
      authData(0xc5),
      Buffer.alloc(16),
      Buffer.from([credentialId.length >> 8, credentialId.length & 0xff]),
      credentialId,
      Buffer.from([0xa1]),
    ]);
    const registration: SshApprovalRegistration = {
      credentialId: credential.credentialId,
      publicKey: credential.publicKey,
      publicKeyAlgorithm: -7,
      authenticatorData: registrationAuthenticatorData.toString("base64url"),
      clientDataJSON: Buffer.from(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin: SSH_APPROVAL_ORIGIN,
        }),
      ).toString("base64url"),
    };
    const proof = assertion({ currentChallenge: pairAssertionChallenge });
    const result = verifySshApprovalPair(registration, proof, challenge, pairAssertionChallenge);
    expect(result.credentialId).toBe(credential.credentialId);
    expect(result.publicKey).toBe(credential.publicKey);
  });
});
