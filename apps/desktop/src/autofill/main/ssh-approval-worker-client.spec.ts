jest.mock("electron", () => ({ net: { fetch: jest.fn() } }));
jest.mock("@bitwarden/desktop-napi", () => ({
  passwords: {
    PASSWORD_NOT_FOUND: "PASSWORD_NOT_FOUND",
    getPassword: jest.fn(),
    setPassword: jest.fn(),
  },
}));

import { net } from "electron";

import { passwords } from "@bitwarden/desktop-napi";

import { SshApprovalWorkerClient } from "./ssh-approval-worker-client";

describe("SSH approval Worker client", () => {
  const fetch = net.fetch as jest.Mock;
  const getPassword = passwords.getPassword as jest.Mock;
  const setPassword = passwords.setPassword as jest.Mock;
  let client: SshApprovalWorkerClient;

  beforeEach(() => {
    jest.clearAllMocks();
    client = new SshApprovalWorkerClient();
    getPassword.mockRejectedValue(new Error(passwords.PASSWORD_NOT_FOUND));
    setPassword.mockResolvedValue(undefined);
    fetch.mockResolvedValue({ status: 201, ok: true, body: null, text: async () => "" });
  });

  it("enrolls one device and sends no display details or encryption fields", async () => {
    const device = await client.getDevice();
    await client.createRequest(device, "approve", "credential-id", Date.now() + 30_000);

    const enrollment = JSON.parse(fetch.mock.calls[0][1].body);
    expect(enrollment.deviceId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(enrollment.deviceSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(setPassword).toHaveBeenCalledTimes(1);
    const request = JSON.parse(fetch.mock.calls[1][1].body);
    expect(request).toMatchObject({
      mode: "approve",
      credentialId: "credential-id",
      tokenHash: expect.stringMatching(/^[a-f0-9]{64}$/),
    });
    expect(request.requestId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(request).not.toHaveProperty("encryptedDisplay");
    expect(request).not.toHaveProperty("encryptionAlg");
    expect(Object.keys(request).sort()).toEqual(
      ["requestId", "tokenHash", "expiresAt", "challenge", "mode", "credentialId"].sort(),
    );
    expect(fetch.mock.calls[1][1].headers).toMatchObject({
      Authorization: `Bearer ${device.deviceSecret}`,
      "X-Device-Id": device.deviceId,
    });
  });

  it("stores device and credential under a main-process-only Keychain service", async () => {
    const service = "Bitwarden SSH Remote Approval";
    const rendererAppName = "Bitwarden";
    const rendererKeySuffix = "SSH Remote Approval";
    const rendererService = `${rendererAppName}_${rendererKeySuffix}`;
    expect(rendererService).not.toBe(service);

    await client.getDevice();
    expect(getPassword).toHaveBeenCalledWith(service, "device");
    expect(setPassword).toHaveBeenCalledWith(
      service,
      "device",
      expect.stringContaining('"deviceSecret"'),
    );

    getPassword.mockRejectedValueOnce(new Error(passwords.PASSWORD_NOT_FOUND));
    await client.saveCredential({
      credentialId: "credential-id",
      publicKey: "public-key",
      publicKeyAlgorithm: -7,
      signCount: 0,
    });
    expect(setPassword).toHaveBeenCalledWith(
      service,
      "credential",
      expect.stringContaining('"credentialId"'),
    );
  });

  it("does not save enrollment credentials when the Worker rejects them", async () => {
    fetch.mockResolvedValueOnce({
      status: 409,
      ok: false,
      body: null,
      text: async () => "",
    });
    await expect(client.getDevice()).rejects.toThrow("SSH approval device enrollment failed");
    expect(setPassword).not.toHaveBeenCalled();
  });

  it("reuses a device already stored in Keychain without re-enrolling", async () => {
    const device = {
      deviceId: "d".repeat(43),
      deviceSecret: "s".repeat(43),
    };
    getPassword.mockResolvedValueOnce(JSON.stringify(device));
    await expect(client.getDevice()).resolves.toEqual(device);
    expect(fetch).not.toHaveBeenCalled();
  });
});
