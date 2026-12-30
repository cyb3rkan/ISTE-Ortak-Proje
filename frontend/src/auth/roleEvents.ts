/**
 * "The server refused this because of the account's role": sent by the API
 * client, heard by AuthProvider, which reads the account again. The role may
 * have been changed by an administrator while this session was open.
 */
const ROLE_CODES: readonly string[] = [
  "authentication-forbidden", "admin-protected", "system-admin-required", "manager-admin-required",
  "admin-analysis-not-allowed",
];

const listeners = new Set<() => void>();

export function onRoleRefused(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Reports a 403; other reasons (missing MFA, missing provider key…) are ignored. */
export function reportRefusal(problemType: unknown): void {
  if (typeof problemType !== "string") return;
  const code = problemType.slice(problemType.lastIndexOf("/") + 1);
  if (ROLE_CODES.includes(code)) listeners.forEach((listener) => listener());
}
