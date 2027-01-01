
import dns from "node:dns/promises";
import nodemailer from "nodemailer";
import { OAuth2Client } from "google-auth-library";

let cachedTransporter = null;
let cachedConfigKey = null;

function escapeHtml(value = "") {
  return String(value).replace(/[&<>"']/g, (char) => {
    const entities = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    };

    return entities[char];
  });
}

function getTransporter() {
  const smtpHost = process.env.SMTP_HOST?.trim();
  const smtpPort = Number(process.env.SMTP_PORT || 587);
  const smtpUser =
    process.env.SMTP_USER?.trim() || process.env.EMAIL_USER?.trim();
  const smtpPass =
    process.env.SMTP_PASS || process.env.EMAIL_PASS;

  if (!smtpUser || !smtpPass) {
    throw new Error(
      "SMTP is not configured. Set SMTP_USER and SMTP_PASS in your backend environment."
    );
  }

  if (!Number.isInteger(smtpPort) || smtpPort < 1 || smtpPort > 65535) {
    throw new Error("Invalid SMTP_PORT configuration.");
  }

  const configKey = [
    smtpHost || "gmail",
    smtpPort,
    smtpUser,
    process.env.SMTP_SECURE,
    process.env.EMAIL_SERVICE,
  ].join("|");

  if (cachedTransporter && cachedConfigKey === configKey) {
    return cachedTransporter;
  }

  const transportOptions = smtpHost
    ? {
        pool: true,
        maxConnections: 3,
        host: smtpHost,
        port: smtpPort,
        secure:
          process.env.SMTP_SECURE === "true" || smtpPort === 465,
        family: 4,
        connectionTimeout: 10000,
        greetingTimeout: 10000,
        socketTimeout: 15000,
        auth: {
          user: smtpUser,
          pass: smtpPass,
        },
      }
    : {
        pool: true,
        maxConnections: 3,
        service: process.env.EMAIL_SERVICE || "gmail",
        family: 4,
        connectionTimeout: 10000,
        greetingTimeout: 10000,
        socketTimeout: 15000,
        auth: {
          user: smtpUser,
          pass: smtpPass,
        },
      };

  cachedTransporter = nodemailer.createTransport(transportOptions);
  cachedConfigKey = configKey;

  return cachedTransporter;
}

async function hasValidMailDomain(email) {
  const domain = String(email || "").split("@")[1]?.trim();
  if (!domain) return false;

  try {
    const mxRecords = await Promise.race([
      dns.resolveMx(domain),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error("DNS timeout")), 4000)
      ),
    ]);
    return Array.isArray(mxRecords) && mxRecords.length > 0;
  } catch (err) {
    // Only fail hard when DNS explicitly reports the domain/MX does not exist.
    if (
      err?.code === "ENOTFOUND" ||
      err?.code === "ENODATA" ||
      err?.code === "EREFUSED"
    ) {
      return false;
    }
    return true;
  }
}

function isUndeliverableSmtpError(error) {
  const code = error?.responseCode;
  const msg = String(error?.message || "");
  return (
    code === 550 ||
    code === 551 ||
    code === 553 ||
    error?.code === "EENVELOPE" ||
    /user unknown|no such user|does not exist|recipient address rejected|invalid recipient/i.test(
      msg
    )
  );
}

async function sendViaGmailApi({
  clientId,
  clientSecret,
  refreshToken,
  fromAddress,
  to,
  subject,
  text,
  html,
}) {
  const oauth2Client = new OAuth2Client(clientId, clientSecret);
  oauth2Client.setCredentials({ refresh_token: refreshToken });
  const { token } = await oauth2Client.getAccessToken();

  if (!token) {
    throw new Error("Failed to obtain Gmail API access token.");
  }

  const boundary = `blinkmeet_${Date.now()}_${Math.random().toString(36).slice(2)}`;
  const rawMessage = [
    `From: ${fromAddress}`,
    `To: ${to}`,
    `Subject: =?UTF-8?B?${Buffer.from(subject, "utf8").toString("base64")}?=`,
    "MIME-Version: 1.0",
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    "",
    `--${boundary}`,
    "Content-Type: text/plain; charset=UTF-8",
    "",
    text || "",
    "",
    `--${boundary}`,
    "Content-Type: text/html; charset=UTF-8",
    "",
    html || text || "",
    "",
    `--${boundary}--`,
  ].join("\r\n");

  const encodedMessage = Buffer.from(rawMessage, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

  const res = await fetch(
    "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ raw: encodedMessage }),
      signal: AbortSignal.timeout(10000),
    }
  );

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error?.message || `Gmail API error (${res.status})`);
  }

  return data.id || "gmail-api-accepted";
}

async function sendViaBrevo({ apiKey, fromEmail, to, subject, text, html }) {
  const res = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "api-key": apiKey,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      sender: { name: "BlinkMeet", email: fromEmail },
      to: [{ email: to }],
      subject,
      htmlContent: html,
      textContent: text,
    }),
    signal: AbortSignal.timeout(10000),
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.message || `Brevo API error (${res.status})`);
  }

  return data.messageId || "brevo-accepted";
}

async function sendViaResend({ apiKey, fromAddress, to, subject, text, html }) {
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: fromAddress,
      to: [to],
      subject,
      html,
      text,
    }),
    signal: AbortSignal.timeout(10000),
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.message || `Resend API error (${res.status})`);
  }

  return data.id || "resend-accepted";
}

export async function sendMail({ to, subject, text, html }) {
  if (!to || !subject || (!text && !html)) {
    return {
      delivered: false,
      mode: "smtp",
      error: "Recipient, subject, and email content are required.",
    };
  }

  const smtpUser =
    process.env.SMTP_USER?.trim() || process.env.EMAIL_USER?.trim();

  const from =
    process.env.SMTP_FROM?.trim() ||
    process.env.SMTP_USER?.trim() ||
    process.env.EMAIL_USER?.trim();

  const brevoApiKey = process.env.BREVO_API_KEY?.trim();
  const resendApiKey = process.env.RESEND_API_KEY?.trim();
  const gmailRefreshToken = process.env.GMAIL_REFRESH_TOKEN?.trim();
  const gmailClientId = (
    process.env.GMAIL_CLIENT_ID || process.env.GOOGLE_CLIENT_ID
  )?.trim();
  const gmailClientSecret = (
    process.env.GMAIL_CLIENT_SECRET || process.env.GOOGLE_CLIENT_SECRET
  )?.trim();
  const gmailApiConfigured = Boolean(
    gmailRefreshToken && gmailClientId && gmailClientSecret
  );

  if (!gmailApiConfigured && !brevoApiKey && !resendApiKey && (!from || !smtpUser)) {
    console.error("BlinkMeet email skipped: SMTP_USER or SMTP_FROM is missing.");
    return {
      delivered: false,
      mode: "smtp",
      error: "SMTP sender email is not configured.",
    };
  }

  const domainHasMx = await hasValidMailDomain(to);
  if (!domainHasMx) {
    return {
      delivered: false,
      mode: "smtp",
      reason: "EMAIL_NOT_FOUND",
      error: "Email does not exist.",
    };
  }

  const fromEmailMatch = String(from || smtpUser || "").match(/<([^>]+)>/);
  const fromEmail = (fromEmailMatch ? fromEmailMatch[1] : from || smtpUser || "").trim();
  const fromAddress = from
    ? from.includes("<")
      ? from
      : `BlinkMeet <${from}>`
    : `BlinkMeet <${fromEmail}>`;

  try {
    if (gmailApiConfigured) {
      const messageId = await sendViaGmailApi({
        clientId: gmailClientId,
        clientSecret: gmailClientSecret,
        refreshToken: gmailRefreshToken,
        fromAddress,
        to,
        subject,
        text,
        html,
      });
      console.log(`BlinkMeet email accepted by Gmail API for: ${to}`);
      return { delivered: true, mode: "gmail-api", messageId };
    }

    if (brevoApiKey) {
      const messageId = await sendViaBrevo({
        apiKey: brevoApiKey,
        fromEmail,
        to,
        subject,
        text,
        html,
      });
      console.log(`BlinkMeet email accepted by Brevo for: ${to}`);
      return { delivered: true, mode: "brevo", messageId };
    }

    if (resendApiKey) {
      const messageId = await sendViaResend({
        apiKey: resendApiKey,
        fromAddress,
        to,
        subject,
        text,
        html,
      });
      console.log(`BlinkMeet email accepted by Resend for: ${to}`);
      return { delivered: true, mode: "resend", messageId };
    }

    const transporter = getTransporter();

    const info = await transporter.sendMail({
      from: fromAddress,
      to,
      subject,
      text,
      html,
    });

    const accepted = Array.isArray(info.accepted)
      ? info.accepted.length > 0
      : Boolean(info.accepted);
    const rejected = Array.isArray(info.rejected) && info.rejected.length > 0;

    if (!accepted || rejected) {
      console.error("SMTP did not accept the email.");

      return {
        delivered: false,
        mode: "smtp",
        reason: rejected ? "EMAIL_NOT_FOUND" : undefined,
        error: rejected
          ? "Email does not exist."
          : "The email provider did not accept the message.",
      };
    }

    console.log(`BlinkMeet email accepted by SMTP for: ${to}`);

    return {
      delivered: true,
      mode: "smtp",
      messageId: info.messageId,
    };
  } catch (error) {
    console.error("BlinkMeet email sending failed:", error.message);

    return {
      delivered: false,
      mode: "smtp",
      reason: isUndeliverableSmtpError(error) ? "EMAIL_NOT_FOUND" : undefined,
      error: isUndeliverableSmtpError(error)
        ? "Email does not exist."
        : error.message,
    };
  }
}

export async function sendVerificationEmail({ to, name, code }) {
  const displayName = escapeHtml(name || "there");
  const safeCode = escapeHtml(code);

  const subject = "Your BlinkMeet Email Verification Code";

  const text = `Hi ${name || "there"},

Your BlinkMeet verification code is: ${code}

This code expires in 15 minutes. If you did not request this, you can safely ignore this email.
`;

  const html = `
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;background:#0f172a;color:#e2e8f0;border-radius:12px;">
      <h2 style="margin:0 0 12px;color:#ffffff;">
        Verify your BlinkMeet email
      </h2>

      <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#cbd5e1;">
        Hi ${displayName}, enter the verification code below to complete your BlinkMeet registration:
      </p>

      <div style="margin:20px 0;padding:16px;text-align:center;background:#1e293b;border:1px solid #334155;border-radius:10px;">
        <span style="font-size:28px;font-weight:700;letter-spacing:6px;color:#a78bfa;">
          ${safeCode}
        </span>
      </div>

      <p style="margin:0;font-size:12px;color:#94a3b8;">
        This code expires in 15 minutes. If you didn't request an account, you can ignore this email.
      </p>
    </div>
  `;

  return sendMail({ to, subject, text, html });
}

export async function sendPasswordResetEmail({ to, name, code }) {
  const displayName = escapeHtml(name || "there");
  const safeCode = escapeHtml(code);

  const subject = "BlinkMeet Password Reset Code";

  const text = `Hi ${name || "there"},

Your BlinkMeet password reset code is: ${code}

This code expires in 15 minutes.
`;

  const html = `
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;background:#0f172a;color:#e2e8f0;border-radius:12px;">
      <h2 style="margin:0 0 12px;color:#ffffff;">
        Reset your BlinkMeet password
      </h2>

      <p style="margin:0 0 16px;font-size:14px;line-height:1.6;color:#cbd5e1;">
        Hi ${displayName}, use the code below to reset your password:
      </p>

      <div style="margin:20px 0;padding:16px;text-align:center;background:#1e293b;border:1px solid #334155;border-radius:10px;">
        <span style="font-size:28px;font-weight:700;letter-spacing:6px;color:#a78bfa;">
          ${safeCode}
        </span>
      </div>

      <p style="margin:0;font-size:12px;color:#94a3b8;">
        This code expires in 15 minutes.
      </p>
    </div>
  `;

  return sendMail({ to, subject, text, html });
}
