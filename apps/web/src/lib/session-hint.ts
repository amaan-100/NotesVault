const KEY = "nv-hint-signed-in";

/** Non-authoritative UI hint so marketing pages avoid pinging the API on load. */
export function setSignedInHint(signedIn: boolean) {
  try {
    if (signedIn) window.localStorage.setItem(KEY, "1");
    else window.localStorage.removeItem(KEY);
  } catch {
    // ignore storage errors
  }
}

export function hasSignedInHint(): boolean {
  try {
    return typeof window !== "undefined" && window.localStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}
