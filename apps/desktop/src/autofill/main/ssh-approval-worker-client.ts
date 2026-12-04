import { randomBytes, createHash } from "node:crypto";

import { net } from "electron";

import { passwords } from "@bitwarden/desktop-napi";

import {
  SshApprovalAssertion,
  SshApprovalCredential,
  SshApprovalRegistration,
} from "./ssh-approval-webauthn";

export const SSH_APPROVAL_WORKER_ORIGIN = "https://approve.taiyang.eu.org";

const keychainService = "Bitwarden SSH Remote Approval";
const deviceKeychainAccount = "device";
const credentialKeychainAccount = "credential";
const responseLimit = 64 * 1024;
const requestTimeout = 8_000;

interface WorkerHttpResponse {
  status: number;
  body: string;
}

export interface SshApprovalDevice {
  deviceId: string;
  deviceSecret: string;
}

export interface SshApprovalWorkerRequest {
  requestId: string;
  token: string;
  challenge: string;
  pairAssertionChallenge?: string;
}

export interface SshApprovalWorkerResult {
  status: "pending" | "answered" | "denied" | "expired" | "cancelled";
  assertion?: SshApprovalAssertion;
  registration?: SshApprovalRegistration;
}

export class SshApprovalWorkerClient {
  private deviceEnrollment?: Promise<SshApprovalDevice>;

  async getCredential(): Promise<SshApprovalCredential | undefined> {
    try {
      const saved = await passwords.getPassword(keychainService, credentialKeychainAccount);
      const parsed = JSON.parse(saved) as SshApprovalCredential;
      if (
        typeof parsed.credentialId !== "string" ||
        typeof parsed.publicKey !== "string" ||
        parsed.publicKeyAlgorithm !== -7 ||
        !Number.isSafeInteger(parsed.signCount) ||
        parsed.signCount < 0
      ) {
        throw new Error("Invalid saved SSH approval credential");
      }
      return parsed;
    } catch (error) {
      if (isPasswordNotFound(error)) {
        return undefined;
      }
      throw new Error("SSH approval credential is unavailable");
    }
  }

  async saveCredential(credential: SshApprovalCredential): Promise<void> {
    await passwords.setPassword(
      keychainService,
      credentialKeychainAccount,
      JSON.stringify(credential),
    );
  }

  async getDevice(): Promise<SshApprovalDevice> {
    return this.ensureDevice();
  }

  async createRequest(
    device: SshApprovalDevice,
    mode: "approve" | "pair",
    credentialId?: string,
    expiresAt?: number,
  ): Promise<SshApprovalWorkerRequest> {
    const requestId = randomBytes(32).toString("base64url");
    const token = randomBytes(32).toString("base64url");
    const challenge = randomBytes(32).toString("base64url");
    const pairAssertionChallenge =
      mode === "pair" ? randomBytes(32).toString("base64url") : undefined;
    const body = {
      requestId,
      tokenHash: createHash("sha256").update(token).digest("hex"),
      expiresAt,
      challenge,
      ...(pairAssertionChallenge == null ? {} : { pairAssertionChallenge }),
      mode,
      ...(credentialId == null ? {} : { credentialId }),
    };
    const response = await this.deviceRequest(device, `/api/requests`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (response.status < 200 || response.status >= 300) {
      throw new Error("SSH approval request could not be created");
    }
    return { requestId, token, challenge, pairAssertionChallenge };
  }

  async getResult(
    device: SshApprovalDevice,
    requestId: string,
    signal: AbortSignal,
  ): Promise<SshApprovalWorkerResult> {
    const response = await this.deviceRequest(
      device,
      `/api/requests/${encodeURIComponent(requestId)}/result`,
      { method: "GET", signal },
    );
    if (response.status < 200 || response.status >= 300) {
      throw new Error("SSH approval result could not be retrieved");
    }
    const result = parseJsonObject(response.body);
    const statuses = ["pending", "answered", "denied", "expired", "cancelled"];
    if (typeof result.status !== "string" || !statuses.includes(result.status)) {
      throw new Error("Invalid SSH approval result");
    }
    if (result.assertion != null && !isAssertion(result.assertion)) {
      throw new Error("Invalid SSH approval result");
    }
    if (result.registration != null && !isRegistration(result.registration)) {
      throw new Error("Invalid SSH approval result");
    }
    return result as unknown as SshApprovalWorkerResult;
  }

  async cancelRequest(device: SshApprovalDevice, requestId: string): Promise<void> {
    const response = await this.deviceRequest(
      device,
      `/api/requests/${encodeURIComponent(requestId)}/cancel`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      },
    );
    if (response.status < 200 || response.status >= 300) {
      throw new Error("SSH approval request could not be cancelled");
    }
  }

  private async ensureDevice(): Promise<SshApprovalDevice> {
    if (this.deviceEnrollment != null) {
      return this.deviceEnrollment;
    }
    this.deviceEnrollment = this.loadOrEnrollDevice().finally(() => {
      this.deviceEnrollment = undefined;
    });
    return this.deviceEnrollment;
  }

  private async loadOrEnrollDevice(): Promise<SshApprovalDevice> {
    try {
      const saved = await passwords.getPassword(keychainService, deviceKeychainAccount);
      const parsed = JSON.parse(saved) as SshApprovalDevice;
      if (
        typeof parsed.deviceId !== "string" ||
        typeof parsed.deviceSecret !== "string" ||
        !/^[A-Za-z0-9_-]{43}$/.test(parsed.deviceId) ||
        !/^[A-Za-z0-9_-]{43}$/.test(parsed.deviceSecret)
      ) {
        throw new Error("Invalid saved SSH approval device");
      }
      return parsed;
    } catch (error) {
      if (!isPasswordNotFound(error)) {
        throw new Error("SSH approval device is unavailable");
      }
    }

    const device: SshApprovalDevice = {
      deviceId: randomBytes(32).toString("base64url"),
      deviceSecret: randomBytes(32).toString("base64url"),
    };
    const response = await this.request("/api/device", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(device),
    });
    if (response.status < 200 || response.status >= 300) {
      // In particular, do not retry a duplicate device ID without local credentials.
      throw new Error("SSH approval device enrollment failed");
    }
    await passwords.setPassword(keychainService, deviceKeychainAccount, JSON.stringify(device));
    return device;
  }

  private async deviceRequest(
    device: SshApprovalDevice,
    path: string,
    init: RequestInit,
  ): Promise<WorkerHttpResponse> {
    return this.request(path, {
      ...init,
      headers: {
        ...init.headers,
        Authorization: `Bearer ${device.deviceSecret}`,
        "X-Device-Id": device.deviceId,
      },
    });
  }

  private async request(path: string, init: RequestInit): Promise<WorkerHttpResponse> {
    const controller = new AbortController();
    const timeout = global.setTimeout(() => controller.abort(), requestTimeout);
    const signal = init.signal;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, { once: true });
    try {
      const response = await net.fetch(`${SSH_APPROVAL_WORKER_ORIGIN}${path}`, {
        ...init,
        redirect: "error",
        signal: controller.signal,
      });
      const body = await readLimitedBody(response);
      return { status: response.status, body };
    } catch {
      throw new Error("SSH approval Worker request failed");
    } finally {
      global.clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
    }
  }
}

export async function readLimitedBody(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (reader == null) {
    const text = await response.text();
    if (Buffer.byteLength(text) > responseLimit) {
      throw new Error("SSH approval response too large");
    }
    return text;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      size += value.byteLength;
      if (size > responseLimit) {
        await reader.cancel();
        throw new Error("SSH approval response too large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parseJsonObject(text: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Invalid SSH approval response");
  }
  if (parsed == null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid SSH approval response");
  }
  return parsed as Record<string, unknown>;
}

function isAssertion(value: unknown): value is SshApprovalAssertion {
  if (value == null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const assertion = value as Record<string, unknown>;
  return (
    typeof assertion.credentialId === "string" &&
    typeof assertion.authenticatorData === "string" &&
    typeof assertion.clientDataJSON === "string" &&
    typeof assertion.signature === "string" &&
    (assertion.userHandle == null || typeof assertion.userHandle === "string")
  );
}

function isRegistration(value: unknown): value is SshApprovalRegistration {
  if (value == null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const registration = value as Record<string, unknown>;
  return (
    typeof registration.credentialId === "string" &&
    typeof registration.publicKey === "string" &&
    typeof registration.publicKeyAlgorithm === "number" &&
    typeof registration.authenticatorData === "string" &&
    typeof registration.clientDataJSON === "string"
  );
}

function isPasswordNotFound(error: unknown): boolean {
  return error instanceof Error && error.message === passwords.PASSWORD_NOT_FOUND;
}
