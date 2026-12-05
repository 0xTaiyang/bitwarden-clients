const idPattern = /^[A-Za-z0-9_-]{43}$/;
const modeCopy = document.querySelector("#mode-copy");
const statusText = document.querySelector("#status");
const continueButton = document.querySelector("#approve");
const denyButton = document.querySelector("#deny");
const title = document.querySelector("#page-title");
const actions = document.querySelector("#actions");
const result = document.querySelector("#result");
const resultTitle = document.querySelector("#result-title");
const resultCopy = document.querySelector("#result-copy");

let requestId = "";
let token = "";
let details = null;
let busy = false;

function encodeBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function decodeBase64Url(value) {
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function setStatus(message, isError = false) {
  statusText.textContent = message;
  statusText.dataset.error = String(isError);
}

function showResult(decision) {
  const paired = decision === "paired";
  const approved = decision === "approved";
  document.body.dataset.result = paired ? "paired" : approved ? "approved" : "denied";
  resultTitle.textContent = paired
    ? "Passkey paired"
    : approved
      ? "Request approved"
      : "Request denied";
  resultCopy.textContent = paired
    ? "Confirm the fingerprint on your Mac."
    : approved
      ? "The SSH request is approved. You can close this page."
      : "Your response was sent to your Mac.";
  actions.hidden = true;
  modeCopy.hidden = true;
  document.querySelector(".warning").hidden = true;
  result.hidden = false;
  statusText.hidden = true;
  title.textContent = resultTitle.textContent;
  document.title = `${resultTitle.textContent} · SSH approval`;
}

function setBusy(value) {
  busy = value;
  continueButton.disabled = value || !details;
  denyButton.disabled = value || !details;
}

async function postAnswer(answer) {
  const response = await fetch(`/api/requests/${requestId}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(answer),
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (!response.ok) {
    throw new Error("The request is no longer available.");
  }
}

function assertionFromCredential(credential) {
  const response = credential.response;
  return {
    credentialId: encodeBase64Url(credential.rawId),
    authenticatorData: encodeBase64Url(response.authenticatorData),
    clientDataJSON: encodeBase64Url(response.clientDataJSON),
    signature: encodeBase64Url(response.signature),
    ...(response.userHandle ? { userHandle: encodeBase64Url(response.userHandle) } : {}),
  };
}

async function approve() {
  if (!details || busy) {
    return;
  }
  setBusy(true);
  setStatus(
    details.mode === "pair"
      ? "Follow the passkey prompts on your device."
      : "Confirm with your passkey.",
  );
  try {
    if (details.mode === "pair") {
      const createOptions = {
        challenge: decodeBase64Url(details.challenge),
        rp: { id: details.rpId, name: "Bitwarden SSH approval" },
        user: {
          id: decodeBase64Url(requestId),
          name: "SSH approval",
          displayName: "SSH approval",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        timeout: Math.max(1, details.expiresAt - Date.now()),
        attestation: "none",
      };
      const credential = await navigator.credentials.create({ publicKey: createOptions });
      if (!(credential instanceof PublicKeyCredential)) {
        throw new Error("Passkey creation was not completed.");
      }
      const response = credential.response;
      if (!(response instanceof AuthenticatorAttestationResponse)) {
        throw new Error("Passkey creation was not completed.");
      }
      const publicKey = response.getPublicKey();
      const authenticatorData = response.getAuthenticatorData();
      const publicKeyAlgorithm = response.getPublicKeyAlgorithm();
      if (!publicKey || !authenticatorData || !publicKeyAlgorithm) {
        throw new Error("This browser cannot complete passkey pairing.");
      }
      const registration = {
        credentialId: encodeBase64Url(credential.rawId),
        publicKey: encodeBase64Url(publicKey),
        publicKeyAlgorithm,
        clientDataJSON: encodeBase64Url(response.clientDataJSON),
        authenticatorData: encodeBase64Url(authenticatorData),
      };
      const assertionCredential = await navigator.credentials.get({
        publicKey: {
          challenge: decodeBase64Url(details.pairAssertionChallenge),
          rpId: details.rpId,
          allowCredentials: [{ type: "public-key", id: credential.rawId }],
          userVerification: "required",
          timeout: Math.max(1, details.expiresAt - Date.now()),
        },
      });
      if (!(assertionCredential instanceof PublicKeyCredential)) {
        throw new Error("Passkey confirmation was not completed.");
      }
      await postAnswer({ registration, assertion: assertionFromCredential(assertionCredential) });
      showResult("paired");
    } else {
      const publicKey = {
        challenge: decodeBase64Url(details.challenge),
        rpId: details.rpId,
        userVerification: "required",
        timeout: Math.max(1, details.expiresAt - Date.now()),
        ...(details.credentialId
          ? {
              allowCredentials: [{ type: "public-key", id: decodeBase64Url(details.credentialId) }],
            }
          : {}),
      };
      const credential = await navigator.credentials.get({ publicKey });
      if (!(credential instanceof PublicKeyCredential)) {
        throw new Error("Passkey approval was not completed.");
      }
      await postAnswer({ assertion: assertionFromCredential(credential) });
      showResult("approved");
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : "The request could not be completed.";
    setStatus(message, true);
    setBusy(false);
  }
}

async function deny() {
  if (!details || busy) {
    return;
  }
  setBusy(true);
  try {
    await postAnswer({ decision: "deny" });
    showResult("denied");
  } catch (error) {
    const message = error instanceof Error ? error.message : "The request could not be completed.";
    setStatus(message, true);
    setBusy(false);
  }
}

async function loadRequest() {
  requestId = window.location.pathname.slice("/r/".length);
  const fragment = new URLSearchParams(window.location.hash.slice(1));
  token = fragment.get("token") || "";
  history.replaceState(null, "", window.location.pathname);
  if (!idPattern.test(requestId) || !/^[A-Za-z0-9_-]{43}$/u.test(token)) {
    setStatus("This request link is invalid or has expired.", true);
    return;
  }

  try {
    const response = await fetch(`/api/requests/${requestId}`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (!response.ok) {
      setStatus("This request link is invalid or has expired.", true);
      return;
    }
    details = await response.json();
    if (details.mode === "pair" && !details.pairAssertionChallenge) {
      throw new Error("This request is invalid.");
    }
    modeCopy.textContent =
      details.mode === "pair"
        ? "Create and confirm a passkey for this SSH approval flow."
        : "A Mac is waiting for your passkey approval.";
    continueButton.textContent = details.mode === "pair" ? "Pair passkey" : "Approve with passkey";
    setBusy(false);
  } catch (error) {
    const message = error instanceof Error ? error.message : "The request could not be loaded.";
    setStatus(message, true);
  }
}

continueButton.addEventListener("click", () => void approve());
denyButton.addEventListener("click", () => void deny());
void loadRequest();
