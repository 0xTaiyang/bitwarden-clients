import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, IncomingMessage, Server, ServerResponse } from "node:http";

import { net } from "electron";

import { SshApprovalPrompt } from "../models/ssh-approval-prompt";

import {
  SSH_APPROVAL_ORIGIN as WEBAUTHN_ORIGIN,
  SshApprovalCredential,
  verifySshApprovalAssertion,
  verifySshApprovalPair,
} from "./ssh-approval-webauthn";
import {
  SshApprovalWorkerClient,
  SshApprovalDevice,
  SshApprovalWorkerRequest,
} from "./ssh-approval-worker-client";
import { sshRemoteApprovalPage } from "./ssh-remote-approval-page";

export const SSH_APPROVAL_PORT = 52763;
export const SSH_APPROVAL_ORIGIN = `http://taiyang-air.sgponte:${SSH_APPROVAL_PORT}`;
const workerRequestLifetimeMs = 110_000;
const candidateLifetimeMs = 60_000;
const maximumPollFailures = 3;

interface PendingRemoteApproval {
  token: string;
  request: SshApprovalPrompt;
  finish: (approved: boolean) => void;
  isCurrent: () => boolean;
}

interface PairCandidate {
  credential: SshApprovalCredential;
  fingerprint: string;
  expiresAt: number;
}

/**
 * Uses the local Ponte listener until an iPhone credential is paired. Worker results are always
 * verified by this process before they can approve an SSH operation.
 */
export class SshRemoteApprovalService {
  private server?: Server;
  private starting?: Promise<void>;
  private pending?: PendingRemoteApproval;
  private cancelWorkerRequest?: () => void;
  private pairCandidate?: PairCandidate;
  private pairAbortController?: AbortController;
  private pairing = false;

  constructor(
    private readonly port = SSH_APPROVAL_PORT,
    private readonly origin = SSH_APPROVAL_ORIGIN,
    private readonly worker = new SshApprovalWorkerClient(),
  ) {}

  async notify(
    barkUrl: string,
    request: SshApprovalPrompt,
    finish: (approved: boolean) => void,
    isCurrent: () => boolean,
  ): Promise<() => void> {
    if (!isCurrent() || request.expiresAt == null || request.expiresAt <= Date.now()) {
      return () => {};
    }
    const credential = await this.worker.getCredential();
    if (credential != null) {
      return this.notifyThroughWorker(barkUrl, request, credential, finish, isCurrent);
    }

    await this.start();
    if (!isCurrent() || request.expiresAt <= Date.now()) {
      return () => {};
    }
    const token = randomBytes(32).toString("hex");
    const pending = { token, request, finish, isCurrent };
    this.pending = pending;
    const cancel = () => {
      if (this.pending === pending) {
        this.pending = undefined;
      }
    };
    try {
      await this.push(
        barkUrl,
        "SSH approval requested",
        "Tap to review and approve or deny on your Mac.",
        `${this.origin}/#${token}`,
      );
    } catch {
      cancel();
      throw new Error("Bark notification could not be delivered");
    }
    if (!isCurrent()) {
      cancel();
    }
    return cancel;
  }

  async pairIPhone(barkUrl: string): Promise<string> {
    if (this.pairing) {
      throw new Error("SSH approval pairing is already in progress");
    }
    this.pairing = true;
    this.pairCandidate = undefined;
    let device: SshApprovalDevice | undefined;
    let workerRequest: SshApprovalWorkerRequest | undefined;
    const controller = new AbortController();
    this.pairAbortController = controller;
    let requestCancelled = false;
    try {
      device = await this.worker.getDevice();
      workerRequest = await this.worker.createRequest(
        device,
        "pair",
        undefined,
        Date.now() + workerRequestLifetimeMs,
      );
      const link = `${WEBAUTHN_ORIGIN}/r/${encodeURIComponent(workerRequest.requestId)}#token=${workerRequest.token}`;
      await this.push(barkUrl, "Pair SSH approval", "Confirm this pairing on your iPhone.", link);
      const deadline = Date.now() + workerRequestLifetimeMs;
      let failures = 0;
      while (Date.now() < deadline && !controller.signal.aborted) {
        let result;
        try {
          result = await this.worker.getResult(device, workerRequest.requestId, controller.signal);
          failures = 0;
        } catch {
          failures += 1;
          if (failures >= maximumPollFailures) {
            throw new Error("SSH pairing result unavailable");
          }
          if (!(await delayUntilNextPoll(controller.signal))) {
            break;
          }
          continue;
        }
        if (result.status === "answered") {
          if (result.registration == null || result.assertion == null) {
            throw new Error("Invalid SSH pairing response");
          }
          const credential = verifySshApprovalPair(
            result.registration,
            result.assertion,
            workerRequest.challenge,
            workerRequest.pairAssertionChallenge!,
          );
          const publicKey = Buffer.from(credential.publicKey, "base64url");
          const fingerprint = `SHA-256:${createHash("sha256").update(publicKey).digest("hex")}`;
          this.pairCandidate = {
            credential,
            fingerprint,
            expiresAt: Date.now() + candidateLifetimeMs,
          };
          requestCancelled = true;
          return fingerprint;
        }
        if (
          result.status === "denied" ||
          result.status === "expired" ||
          result.status === "cancelled"
        ) {
          throw new Error("SSH iPhone pairing was not completed");
        }
        if (!(await delayUntilNextPoll(controller.signal))) {
          break;
        }
      }
      throw new Error("SSH iPhone pairing timed out");
    } catch {
      throw new Error("Could not pair iPhone for SSH approval");
    } finally {
      controller.abort();
      if (this.pairAbortController === controller) {
        this.pairAbortController = undefined;
      }
      if (!requestCancelled && device != null && workerRequest != null) {
        void this.worker.cancelRequest(device, workerRequest.requestId).catch(() => {});
      }
      this.pairing = false;
    }
  }

  async confirmPairing(fingerprint: string): Promise<boolean> {
    const candidate = this.pairCandidate;
    this.pairCandidate = undefined;
    if (
      typeof fingerprint !== "string" ||
      candidate == null ||
      candidate.expiresAt <= Date.now() ||
      candidate.fingerprint !== fingerprint
    ) {
      return false;
    }
    try {
      await this.worker.saveCredential(candidate.credential);
      return true;
    } catch {
      return false;
    }
  }

  async test(barkUrl: string): Promise<void> {
    await this.start();
    await this.push(
      barkUrl,
      "SSH approval connection test",
      "Tap to check that your iPhone can reach this Mac through Surge Ponte.",
      `${this.origin}/`,
    );
  }

  cancel(): void {
    this.pending = undefined;
    this.cancelWorkerRequest?.();
    this.cancelWorkerRequest = undefined;
    this.pairAbortController?.abort();
    this.pairAbortController = undefined;
    this.pairCandidate = undefined;
  }

  async close(): Promise<void> {
    this.cancel();
    await this.starting?.catch(() => {});
    const server = this.server;
    this.server = undefined;
    if (server) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }

  private async notifyThroughWorker(
    barkUrl: string,
    request: SshApprovalPrompt,
    credential: SshApprovalCredential,
    finish: (approved: boolean) => void,
    isCurrent: () => boolean,
  ): Promise<() => void> {
    const device = await this.worker.getDevice();
    if (!isCurrent() || request.expiresAt == null || request.expiresAt <= Date.now()) {
      return () => {};
    }
    const workerRequest = await this.worker.createRequest(
      device,
      "approve",
      credential.credentialId,
      request.expiresAt,
    );
    if (!isCurrent() || request.expiresAt <= Date.now()) {
      void this.worker.cancelRequest(device, workerRequest.requestId).catch(() => {});
      return () => {};
    }
    const controller = new AbortController();
    let stopped = false;
    const cancel = () => {
      if (stopped) {
        return;
      }
      stopped = true;
      controller.abort();
      if (this.cancelWorkerRequest === cancel) {
        this.cancelWorkerRequest = undefined;
      }
      void this.worker.cancelRequest(device, workerRequest.requestId).catch(() => {});
    };
    this.cancelWorkerRequest?.();
    this.cancelWorkerRequest = cancel;
    const link = `${WEBAUTHN_ORIGIN}/r/${encodeURIComponent(workerRequest.requestId)}#token=${workerRequest.token}`;
    try {
      await this.push(
        barkUrl,
        "SSH approval requested",
        "Only approve if you just initiated SSH on your Mac. This request does not show the app or key.",
        link,
      );
    } catch {
      cancel();
      throw new Error("Bark notification could not be delivered");
    }
    if (!isCurrent() || request.expiresAt <= Date.now()) {
      cancel();
      return cancel;
    }
    void this.pollApproval(
      device,
      workerRequest,
      credential,
      request.expiresAt,
      controller,
      () => !stopped && isCurrent(),
      finish,
      cancel,
    );
    return cancel;
  }

  private async pollApproval(
    device: SshApprovalDevice,
    request: SshApprovalWorkerRequest,
    credential: SshApprovalCredential,
    expiresAt: number,
    controller: AbortController,
    isCurrent: () => boolean,
    finish: (approved: boolean) => void,
    cancel: () => void,
  ): Promise<void> {
    let failures = 0;
    try {
      while (Date.now() < expiresAt && isCurrent()) {
        let result;
        try {
          result = await this.worker.getResult(device, request.requestId, controller.signal);
          failures = 0;
        } catch {
          failures += 1;
          if (failures >= maximumPollFailures) {
            return;
          }
          if (!(await delayUntilNextPoll(controller.signal))) {
            return;
          }
          continue;
        }
        if (result.status === "pending") {
          if (!(await delayUntilNextPoll(controller.signal))) {
            return;
          }
          continue;
        }
        if (result.status === "denied") {
          finish(false);
          return;
        }
        if (result.status === "expired" || result.status === "cancelled") {
          return;
        }
        if (result.status === "answered" && result.assertion != null) {
          const signCount = verifySshApprovalAssertion(
            result.assertion,
            credential,
            request.challenge,
          );
          await this.worker.saveCredential({ ...credential, signCount });
          if (isCurrent()) {
            finish(true);
          }
          return;
        }
        return;
      }
    } catch {
      // A malformed result or a failed local verification ends remote approval only.
      // The existing local approval panel remains available to make the decision.
    } finally {
      cancel();
    }
  }

  private async push(barkUrl: string, title: string, body: string, link: string): Promise<void> {
    const url = new URL(barkUrl.trim());
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.hash ||
      url.pathname === "/"
    ) {
      throw new Error("Invalid Bark URL");
    }
    // The configured URL is the server and device-key endpoint, not a prefilled notification.
    url.search = "";
    const controller = new AbortController();
    const timeout = global.setTimeout(() => controller.abort(), 8_000);
    try {
      const response = await net.fetch(url.toString(), {
        method: "POST",
        redirect: "error",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title,
          body,
          url: link,
          group: "ssh-approval",
          icon: "https://raw.githubusercontent.com/bitwarden/clients/main/apps/desktop/resources/icons/128x128.png",
          level: "active",
          sound: "silence",
          isArchive: 0,
        }),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error("Bark push failed");
      }
      const result = (await response.json()) as { code?: number };
      if (result.code !== 200) {
        throw new Error("Bark rejected the push");
      }
    } finally {
      global.clearTimeout(timeout);
    }
  }

  private start(): Promise<void> {
    if (this.starting != null) {
      return this.starting;
    }
    if (this.server?.listening) {
      return Promise.resolve();
    }
    this.starting = new Promise<void>((resolve, reject) => {
      const server = createServer((request, response) => {
        void this.handle(request, response).catch(() => {
          if (!response.headersSent) {
            response.writeHead(400);
          }
          response.end();
        });
      });
      server.requestTimeout = 5_000;
      server.headersTimeout = 5_000;
      server.on("error", () => {
        this.cancel();
        reject(new Error("SSH approval listener could not start"));
      });
      server.listen(this.port, "127.0.0.1", () => {
        this.server = server;
        resolve();
      });
    }).finally(() => {
      this.starting = undefined;
    });
    return this.starting;
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    const expectedHost = new URL(this.origin).host;
    // Restrict the Host header to prevent DNS rebinding to this loopback listener.
    if (req.headers.host !== expectedHost) {
      res.writeHead(403).end();
      return;
    }
    if (req.url === "/" && req.method === "GET") {
      const nonce = randomBytes(16).toString("hex");
      res.setHeader(
        "Content-Security-Policy",
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`,
      );
      res
        .writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
        .end(sshRemoteApprovalPage(nonce));
      return;
    }
    if (req.url !== "/api/ssh-approval" || !["GET", "POST"].includes(req.method ?? "")) {
      res.writeHead(404).end();
      return;
    }
    const token = req.headers.authorization?.replace(/^Bearer /, "") ?? "";
    const pending = this.pending;
    if (
      !pending ||
      !/^[a-f0-9]{64}$/.test(token) ||
      !timingSafeEqual(Buffer.from(token), Buffer.from(pending.token)) ||
      !pending.isCurrent() ||
      (pending.request.expiresAt ?? 0) <= Date.now()
    ) {
      res.writeHead(410).end();
      return;
    }
    if (req.method === "GET") {
      // Return only display metadata; never include the device key or a private SSH key.
      const { title, message, warningMessage, hostFingerprint, expiresAt } = pending.request;
      res
        .writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ title, message, warningMessage, hostFingerprint, expiresAt }));
      return;
    }
    if (req.headers.origin !== this.origin || req.headers["content-type"] !== "application/json") {
      res.writeHead(403).end();
      return;
    }
    let body = "";
    for await (const chunk of req) {
      body += chunk.toString();
      if (body.length > 128) {
        res.writeHead(413).end();
        return;
      }
    }
    const decision = JSON.parse(body) as { approved?: unknown };
    if (typeof decision.approved !== "boolean") {
      res.writeHead(400).end();
      return;
    }
    // Revalidate after reading the body, before consuming the single-use capability.
    if (
      this.pending !== pending ||
      !pending.isCurrent() ||
      (pending.request.expiresAt ?? 0) <= Date.now()
    ) {
      res.writeHead(410).end();
      return;
    }
    this.pending = undefined;
    pending.finish(decision.approved);
    res.writeHead(200, { "Content-Type": "application/json" }).end('{"answered":true}');
  }
}

function delayUntilNextPoll(signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    const timeout = global.setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve(true);
    }, 1_000);
    const abort = () => {
      global.clearTimeout(timeout);
      signal.removeEventListener("abort", abort);
      resolve(false);
    };
    signal.addEventListener("abort", abort, { once: true });
  });
}
