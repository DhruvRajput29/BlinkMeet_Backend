import User from "../models/User.js";
import { hashPassword } from "../utils/password.js";

const DEMO_PASSWORD = "User123!";

const DEMO_ACCOUNTS = [
  {
    id: "usr-demo-1",
    friendCode: "BM-C8DPSK",
    name: "Alex Rivera",
    email: "alex@blinkmeet.app",
    authProvider: "local",
    emailVerified: true,
    role: "user",
    status: "active",
    isDemo: true,
    country: "Canada",
    city: "Toronto",
    avatarColor: "#4f46e5",
    bio: "Always down to chat about tech, music, and travel.",
    preferences: {
      topic: "Technology",
      showOnlineStatus: true,
      allowTypingIndicator: true,
    },
    blockedUsers: [],
  },
  {
    id: "usr-demo-2",
    friendCode: "BM-R89LZ2",
    name: "Maya Lin",
    email: "maya@blinkmeet.app",
    authProvider: "local",
    emailVerified: true,
    role: "user",
    status: "active",
    isDemo: true,
    country: "United Kingdom",
    city: "London",
    avatarColor: "#0d9488",
    bio: "Coffee enthusiast & late-night design thinker.",
    preferences: {
      topic: "Any",
      showOnlineStatus: true,
      allowTypingIndicator: true,
    },
    blockedUsers: [],
  },
];

/**
 * Ensures the built-in demo accounts exist in MongoDB so the login page
 * demo buttons work on fresh deployments without manual seeding.
 */
export async function ensureDemoAccounts() {
  try {
    for (const account of DEMO_ACCOUNTS) {
      await User.updateOne(
        { email: account.email },
        {
          $setOnInsert: {
            ...account,
            passwordHash: hashPassword(DEMO_PASSWORD),
            createdAt: new Date().toISOString(),
          },
        },
        { upsert: true }
      );
    }
  } catch (error) {
    console.warn("Demo account seeding skipped:", error.message);
  }
}
