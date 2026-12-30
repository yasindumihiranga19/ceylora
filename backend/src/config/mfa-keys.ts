/** An AES-256 key and the version that marks what it encrypted. */
export interface MfaKey {
  version: number;
  key: string;
}

/** 32 random bytes in base64 or base64url: an AES-256 key. */
export const isAes256Key = (value: string): boolean =>
  /^[A-Za-z0-9+/_-]{43}=?$/.test(value) &&
  Buffer.from(value, 'base64').length === 32;

/** Parses "2:<base64 key>". Version 1 is always MFA_ENCRYPTION_KEY. */
export function parseMfaKey(value: string): MfaKey | null {
  const [, version, key] = /^([1-9]\d{0,2}):(.+)$/.exec(value) ?? [];
  if (!version || version === '1' || !isAes256Key(key)) return null;
  return { version: Number(version), key };
}

/** Every configured key, the original one first. */
export const allMfaKeys = (
  original: string | undefined,
  additional: string[],
): MfaKey[] => [
  ...(original === undefined ? [] : [{ version: 1, key: original }]),
  ...additional.map(parseMfaKey).filter((key) => key !== null),
];

/** Compares the bytes: base64 and base64url can write one key differently. */
export function hasDuplicates(keys: MfaKey[]): boolean {
  const bytes = keys.map(({ key }) =>
    Buffer.from(key, 'base64').toString('hex'),
  );
  return (
    new Set(bytes).size < keys.length ||
    new Set(keys.map(({ version }) => version)).size < keys.length
  );
}
