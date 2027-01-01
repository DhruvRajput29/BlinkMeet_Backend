import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";

import {
  consumeOAuthHandoffCode,
  createOAuthState,
  getGoogleOAuthConfig,
  issueOAuthHandoffCode,
  parseCookies,
  sanitizeRedirectPath,
  verifyOAuthState,
} from "../src/config/googleOAuth.js";
import { createRouter } from "../src/routes.js";
import { requireAuth, signToken } from "../src/auth.js";

function withEnv(vars, fn) {
  const previous = {};
  for (const [key, val] of Object.entries(vars)) {
    previous[key] = process.env[key];
    if (val === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = val;
    }
  }
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      for (const [key, val] of Object.entries(previous)) {
        if (val === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = val;
        }
      }
    });
}

async function startTestApp() {
  const app = express();
  app.use(express.json());
  app.use("/api", createRouter());
  app.get("/api/protected-test", requireAuth, (req, res) => {
    res.json({ ok: true, userId: req.user.id });
  });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return { server, baseUrl };
}

test("sanitizeRedirectPath prevents open redirects", () => {
  assert.equal(sanitizeRedirectPath("/talk-to-strangers"), "/talk-to-strangers");
  assert.equal(sanitizeRedirectPath("/members"), "/members");
  assert.equal(sanitizeRedirectPath("//evil.com"), "/talk-to-strangers");
  assert.equal(sanitizeRedirectPath("https://evil.com"), "/talk-to-strangers");
  assert.equal(sanitizeRedirectPath("/\\evil.com"), "/talk-to-strangers");
  assert.equal(sanitizeRedirectPath(""), "/talk-to-strangers");
});

test("OAuth state creation and timing-safe verification", () => {
  const { state, nonce, next } = createOAuthState("/members");
  assert.equal(next, "/members");
  assert.ok(state);
  assert.ok(nonce);

  const verified = verifyOAuthState(state, nonce);
  assert.equal(verified.next, "/members");

  assert.throws(() => verifyOAuthState(state, "wrong-nonce"), /mismatch/i);
  assert.throws(() => verifyOAuthState("tampered.jwt.token", nonce));
  assert.throws(() => verifyOAuthState(state, ""), /missing/i);
});

test("Single-use OAuth handoff code can only be consumed once", () => {
  const code = issueOAuthHandoffCode("usr-123", "/talk-to-strangers");
  const first = consumeOAuthHandoffCode(code);
  assert.deepEqual(first, { userId: "usr-123", next: "/talk-to-strangers" });

  // Replay must fail
  assert.equal(consumeOAuthHandoffCode(code), null);
  assert.equal(consumeOAuthHandoffCode("nonexistent"), null);
});

test("parseCookies extracts cookie key/value pairs", () => {
  const parsed = parseCookies("a=1; blinkmeet_oauth_state=abc123; b=hello%20world");
  assert.equal(parsed.a, "1");
  assert.equal(parsed.blinkmeet_oauth_state, "abc123");
  assert.equal(parsed.b, "hello world");
});

test("Missing env vars: /api/auth/config and /api/auth/google handle gracefully", async () => {
  await withEnv(
    {
      GOOGLE_CLIENT_ID: "",
      GOOGLE_CLIENT_SECRET: "",
      GOOGLE_CALLBACK_URL: "",
      FRONTEND_URL: "https://blink-meet-frontend-kohl.vercel.app",
    },
    async () => {
      assert.equal(getGoogleOAuthConfig().configured, false);
      const { server, baseUrl } = await startTestApp();
      try {
        const cfgRes = await fetch(`${baseUrl}/api/auth/config`);
        assert.equal(cfgRes.status, 200);
        const cfg = await cfgRes.json();
        assert.equal(cfg.googleEnabled, false);

        const initRes = await fetch(`${baseUrl}/api/auth/google`, {
          redirect: "manual",
        });
        assert.equal(initRes.status, 302);
        assert.equal(
          initRes.headers.get("location"),
          "https://blink-meet-frontend-kohl.vercel.app/login?oauth_error=not_configured"
        );
      } finally {
        await new Promise((r) => server.close(r));
      }
    }
  );
});

test("Google OAuth initiation, cancellation, invalid state, and missing code", async () => {
  await withEnv(
    {
      GOOGLE_CLIENT_ID: "test-client-id.apps.googleusercontent.com",
      GOOGLE_CLIENT_SECRET: "test-client-secret",
      GOOGLE_CALLBACK_URL:
        "https://blinkmeet-backend-nno6.onrender.com/api/auth/google/callback",
      FRONTEND_URL: "https://blink-meet-frontend-kohl.vercel.app",
    },
    async () => {
      const { server, baseUrl } = await startTestApp();
      try {
        // 1. Initiation sets HttpOnly state cookie and redirects to Google
        const initRes = await fetch(
          `${baseUrl}/api/auth/google?next=/talk-to-strangers`,
          { redirect: "manual" }
        );
        assert.equal(initRes.status, 302);
        const location = initRes.headers.get("location");
        assert.ok(
          location.startsWith("https://accounts.google.com/o/oauth2/v2/auth")
        );
        const setCookie = initRes.headers.get("set-cookie") || "";
        assert.ok(setCookie.includes("blinkmeet_oauth_state="));
        assert.ok(setCookie.includes("HttpOnly"));
        assert.ok(setCookie.includes("SameSite=Lax"));

        const stateParam = new URL(location).searchParams.get("state");
        const cookiePair = setCookie.split(";")[0];

        // 2. Cancelled authorization
        const cancelRes = await fetch(
          `${baseUrl}/api/auth/google/callback?error=access_denied`,
          { redirect: "manual" }
        );
        assert.equal(cancelRes.status, 302);
        assert.equal(
          cancelRes.headers.get("location"),
          "https://blink-meet-frontend-kohl.vercel.app/login?oauth_error=cancelled"
        );

        // 3. Invalid state parameter
        const badStateRes = await fetch(
          `${baseUrl}/api/auth/google/callback?code=abc&state=tampered`,
          {
            headers: { Cookie: cookiePair },
            redirect: "manual",
          }
        );
        assert.equal(badStateRes.status, 302);
        assert.equal(
          badStateRes.headers.get("location"),
          "https://blink-meet-frontend-kohl.vercel.app/login?oauth_error=invalid_state"
        );

        // 4. Valid state but missing code
        const missingCodeRes = await fetch(
          `${baseUrl}/api/auth/google/callback?state=${encodeURIComponent(stateParam)}`,
          {
            headers: { Cookie: cookiePair },
            redirect: "manual",
          }
        );
        assert.equal(missingCodeRes.status, 302);
        assert.equal(
          missingCodeRes.headers.get("location"),
          "https://blink-meet-frontend-kohl.vercel.app/login?oauth_error=missing_code"
        );

        // 5. Invalid handoff exchange code
        const badExchange = await fetch(`${baseUrl}/api/auth/google/exchange`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code: "invalid-code" }),
        });
        assert.equal(badExchange.status, 401);

        // 6. Protected route rejects missing or invalid session token
        const noAuthRes = await fetch(`${baseUrl}/api/protected-test`);
        assert.equal(noAuthRes.status, 401);

        const badJwtRes = await fetch(`${baseUrl}/api/protected-test`, {
          headers: { Authorization: "Bearer invalid.jwt.token" },
        });
        assert.equal(badJwtRes.status, 401);

        // Sanity check signToken works
        const token = signToken({
          id: "usr-test",
          role: "user",
          email: "test@example.com",
        });
        assert.ok(typeof token === "string" && token.split(".").length === 3);
      } finally {
        await new Promise((r) => server.close(r));
      }
    }
  );
});
