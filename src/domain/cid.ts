const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const SHA256_DIGEST = /^(?:0x|sha256-)([0-9a-f]{64})$/;

function digestBytes(value: string): Uint8Array {
  const match = SHA256_DIGEST.exec(value);
  if (!match) {
    throw new Error("Expected a lowercase SHA-256 digest");
  }

  return Uint8Array.from(match[1].match(/../g) ?? [], (byte) =>
    Number.parseInt(byte, 16),
  );
}

function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let buffer = 0;
  let encoded = "";

  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;

    while (bits >= 5) {
      bits -= 5;
      encoded += BASE32_ALPHABET[(buffer >>> bits) & 31];
    }
  }

  if (bits > 0) {
    encoded += BASE32_ALPHABET[(buffer << (5 - bits)) & 31];
  }

  return encoded;
}

export function cidV1FromSha256Hex(digest: string): string {
  const multihash = Uint8Array.of(0x01, 0x55, 0x12, 0x20, ...digestBytes(digest));
  return `b${base32Encode(multihash)}`;
}

export function feltPairFromSha256Hex(
  digest: string,
): readonly [high: string, low: string] {
  const hex = Array.from(digestBytes(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return [`0x${hex.slice(0, 32)}`, `0x${hex.slice(32)}`];
}
