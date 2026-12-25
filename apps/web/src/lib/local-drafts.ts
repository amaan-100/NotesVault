export const DRAFT_PREFIX = "nv-draft:";
const SIGNED_IN_HINT_KEY = "nv-hint-signed-in";

/** Removes unsaved draft backups kept in this browser for recovery. */
export function clearAllLocalDrafts() {
  try {
    const keys: string[] = [];
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key?.startsWith(DRAFT_PREFIX)) keys.push(key);
    }
    for (const key of keys) window.localStorage.removeItem(key);
  } catch {
    // storage may be unavailable
  }
}

/** Clears local copies of note data after an account has been deleted. */
export function clearAccountLocalData() {
  clearAllLocalDrafts();
  try {
    window.localStorage.removeItem(SIGNED_IN_HINT_KEY);
  } catch {
    // ignore
  }
}
