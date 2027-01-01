import crypto from "node:crypto";
import { OAuth2Client } from "google-auth-library";
import { signOAuthStateToken, verifyOAuthStateToken } from "../auth.js";

export const OAUTH_STATE_COOKIE = "blinkmeet_oauth_state";
const HANDOFF_TTL_MS = 2 * 60 * 1000;

// In-memory single-use handoff codes so the 7-day JWT is never placed in URLs.
const handoffCodes = new Map();

function pruneExpiredHandoffCodes() {
  const now = Date.now();
  for (const [code, entry] of handoffCodes.entries()) {
    if (entry.expiresAt <= now) {
      handoffCodes.delete(code);
    }
  }
}

export function getGoogleOAuthConfig() {
  const clientId = String(process.env.GOOGLE_CLIENT_ID || "").trim();
  const clientSecret = String(process.env.GOOGLE_CLIENT_SECRET || "").trim();
  const callbackUrl = String(process.env.GOOGLE_CALLBACK_URL || "").trim();
  const frontendUrl = String(
    process.env.FRONTEND_URL ||
      process.env.CLIENT_URL ||
      "http://localhost:5173"
  )
    .trim()
    .replace(/\/+$/, "");

  return {
    clientId,
    clientSecret,
    callbackUrl,
    frontendUrl,
    configured: Boolean(clientId && clientSecret && callbackUrl),
  };
}

export function sanitizeRedirectPath(rawNext) {
  const value = String(rawNext || "").trim();
  if (!value.startsWith("/") || value.startsWith("//") || value.includes("\\")) {
    return "/talk-to-strangers";
  }
  return value;
}

export function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== "string") return cookies;

  for (const part of cookieHeader.split(";")) {
    const eqIndex = part.indexOf("=");
    if (eqIndex === -1) continue;
    const key = part.slice(0, eqIndex).trim();
    const val = part.slice(eqIndex + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

export function createOAuthState(rawNext) {
  const nonce = crypto.randomBytes(32).toString("hex");
  const next = sanitizeRedirectPath(rawNext);
  const state = signOAuthStateToken({
    nonce,
    next,
    purpose: "google_oauth",
  });
  return { state, nonce, next };
}

export function verifyOAuthState(stateToken, cookieNonce) {
  if (!stateToken || typeof stateToken !== "string") {
    throw new Error("Missing OAuth state parameter.");
  }
  if (!cookieNonce || typeof cookieNonce !== "string") {
    throw new Error("Missing OAuth state cookie.");
  }

  const payload = verifyOAuthStateToken(stateToken);
  if (payload?.purpose !== "google_oauth" || typeof payload?.nonce !== "string") {
    throw new Error("Invalid OAuth state payload.");
  }

  const expectedBuf = Buffer.from(payload.nonce, "utf8");
  const actualBuf = Buffer.from(cookieNonce, "utf8");
  if (
    expectedBuf.length !== actualBuf.length ||
    !crypto.timingSafeEqual(expectedBuf, actualBuf)
  ) {
    throw new Error("OAuth state mismatch.");
  }

  return {
    next: sanitizeRedirectPath(payload.next),
  };
}

export function buildGoogleAuthUrl(state) {
  const { clientId, clientSecret, callbackUrl } = getGoogleOAuthConfig();
  const client = new OAuth2Client(clientId, clientSecret, callbackUrl);

  return client.generateAuthUrl({
    access_type: "online",
    scope: ["openid", "email", "profile"],
    state,
    prompt: "select_account",
  });
}

export async function verifyGoogleAuthCode(code) {
  const { clientId, clientSecret, callbackUrl } = getGoogleOAuthConfig();
  const client = new OAuth2Client(clientId, clientSecret, callbackUrl);

  const { tokens } = await client.getToken(code);
  if (!tokens?.id_token) {
    throw new Error("Google did not return an ID token.");
  }

  const ticket = await client.verifyIdToken({
    idToken: tokens.id_token,
    audience: clientId,
  });

  const payload = ticket.getPayload();
  if (!payload) {
    throw new Error("Empty Google ID token payload.");
  }

  const googleId = String(payload.sub || "").trim();
  const email = String(payload.email || "").trim().toLowerCase();
  const emailVerified = payload.email_verified === true;
  const name =
    String(payload.name || "").trim() || email.split("@")[0] || "BlinkMeet User";
  const picture = String(payload.picture || "").trim();

  if (!googleId || !email) {
    throw new Error("Google account claims are incomplete.");
  }

  if (!emailVerified) {
    const err = new Error("Your Google account email is not verified.");
    err.code = "EMAIL_NOT_VERIFIED";
    throw err;
  }

  return {
    googleId,
    email,
    emailVerified,
    name,
    picture,
  };
}

export function issueOAuthHandoffCode(userId, nextPath = "/talk-to-strangers") {
  pruneExpiredHandoffCodes();
  const code = crypto.randomBytes(32).toString("hex");
  handoffCodes.set(code, {
    userId,
    next: sanitizeRedirectPath(nextPath),
    expiresAt: Date.now() + HANDOFF_TTL_MS,
  });
  return code;
}

export function consumeOAuthHandoffCode(code) {
  pruneExpiredHandoffCodes();
  if (!code || typeof code !== "string") return null;

  const entry = handoffCodes.get(code);
  handoffCodes.delete(code);

  if (!entry || entry.expiresAt <= Date.now()) {
    return null;
  }

  return {
    userId: entry.userId,
    next: entry.next,
  };
}
