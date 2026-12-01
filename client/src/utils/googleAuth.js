/**
 * Google sign-in is enabled only when VITE_GOOGLE_CLIENT_ID is a real client ID.
 * Without one, Google's script answers 403 ("client ID is not found"), so the
 * provider, the button and One Tap are all left out.
 */
const PLACEHOLDER_IDS = ["", "your-google-client-id"];

export const GOOGLE_CLIENT_ID = (import.meta.env.VITE_GOOGLE_CLIENT_ID || "").trim();
export const GOOGLE_ENABLED = !PLACEHOLDER_IDS.includes(GOOGLE_CLIENT_ID);
