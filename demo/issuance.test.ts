import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import {
  BN254_FIELD_MODULUS,
  decodeCredentialBase64,
  encodeCredentialBase64,
  hexField,
  isValidDomain,
  parseFieldElement,
  unpackEmailClaims,
  type IssuanceRecord,
} from "../sdk/types";
import { createGoogleKeyFetcher, verifyIssuance } from "./issuance";
import { checkCommitment, decodePublicInputs } from "./verification";

const toLittleEndianHex = (value: bigint | number) =>
  BigInt(value).toString(16).padStart(64, "0").match(/../g)!.reverse().join("");

const modulusBytes = Buffer.alloc(256, 0xab);
modulusBytes[0] = 0xc0;
const modulusBase64Url = modulusBytes.toString("base64url");
const clientId = "demo-google-client";
const issuer = { x: "11", y: "22" };
const verifiedAt = 1_794_873_600;
const issuerSchemaId = 65_001;
const commitment = "0x" + "05".repeat(32);

function sampleRecord(): IssuanceRecord {
  const clientIdHash = createHash("sha256").update(clientId).digest();
  const publicInputs = [
    ...Array.from(modulusBytes, (b) => toLittleEndianHex(b)),
    ...Array.from(clientIdHash, (b) => toLittleEndianHex(b)),
    toLittleEndianHex(verifiedAt),
    toLittleEndianHex(issuerSchemaId),
    toLittleEndianHex(BigInt(commitment)),
    toLittleEndianHex(11),
    toLittleEndianHex(22),
  ];
  return {
    version: 2,
    clientId,
    modulus: modulusBase64Url,
    verifiedAt,
    issuerSchemaId,
    commitment,
    issuer,
    proof: { public_inputs: publicInputs },
  };
}

const baseTrusted = {
  clientId,
  issuer,
  allowedSchemaIds: [65_001, 65_002],
  cli: "/nonexistent/provekit-cli",
  verifier: "/nonexistent/issuance.pkv",
  keys: async () => [{ kty: "RSA", e: "AQAB", n: modulusBase64Url, alg: "RS256" }],
};

describe("field, domain, and commitment validation", () => {
  test("validates canonical BN254 commitments and field elements", () => {
    const valid = "0x" + "01".repeat(32);
    expect(checkCommitment(valid)).toBe(valid);
    expect(() => checkCommitment("0x" + "00".repeat(32))).toThrow();
    expect(() => checkCommitment("0x" + BN254_FIELD_MODULUS.toString(16).padStart(64, "0"))).toThrow();
    expect(parseFieldElement(BN254_FIELD_MODULUS - 1n)).toBe(BN254_FIELD_MODULUS - 1n);
    expect(() => parseFieldElement(BN254_FIELD_MODULUS)).toThrow();
    expect(() => parseFieldElement("")).toThrow();
    expect(hexField("42")).toBe("0x" + "0".repeat(62) + "2a");
    expect(() => hexField("-1")).toThrow();
    expect(() => hexField(BN254_FIELD_MODULUS.toString())).toThrow();
  });

  test("validates DNS domain labels", () => {
    expect(isValidDomain("stanford.edu")).toBe(true);
    expect(isValidDomain("cs.stanford.edu")).toBe(true);
    expect(isValidDomain("a-1.example")).toBe(true);
    expect(isValidDomain("")).toBe(false);
    expect(isValidDomain("Stanford.edu")).toBe(false);
    expect(isValidDomain("sub..stanford.edu")).toBe(false);
    expect(isValidDomain("-stanford.edu")).toBe(false);
    expect(isValidDomain("stanford-.edu")).toBe(false);
    expect(isValidDomain("foo.-bar.edu")).toBe(false);
  });

  test("decodes base64 credentials and unpacks little-endian 31-byte email claims", () => {
    const raw = new TextEncoder().encode('{"issuer_schema_id":65001}');
    const encoded = encodeCredentialBase64(raw);
    expect(Array.from(decodeCredentialBase64(encoded))).toEqual(Array.from(raw));
    expect(() => decodeCredentialBase64("not!base64")).toThrow();

    const sample = "a@b.c";
    const chunk0 =
      BigInt(sample.charCodeAt(0)) |
      (BigInt(sample.charCodeAt(1)) << 8n) |
      (BigInt(sample.charCodeAt(2)) << 16n) |
      (BigInt(sample.charCodeAt(3)) << 24n) |
      (BigInt(sample.charCodeAt(4)) << 32n);
    expect(unpackEmailClaims([chunk0, 0n, 0n, 0n])).toBe("a@b.c");
    expect(() => unpackEmailClaims([chunk0, 0n, 0n, 1n << 24n])).toThrow("padding");
    expect(() => unpackEmailClaims([chunk0, 97n, 0n, 0n])).toThrow("null terminator");
  });

  test("decodes ProveKit little-endian public inputs and rejects out-of-range values", () => {
    expect(decodePublicInputs({ public_inputs: [toLittleEndianHex(42)] })).toEqual([42n]);
    const modulusLe = BN254_FIELD_MODULUS.toString(16)
      .padStart(64, "0")
      .match(/../g)!
      .reverse()
      .join("");
    expect(() => decodePublicInputs({ public_inputs: [modulusLe] })).toThrow("outside the field");
  });
});

describe("issuance statement checks before cryptographic verification", () => {
  test("rejects future timestamps, wrong client IDs, wrong schema IDs, and malformed commitments", async () => {
    const future = { ...sampleRecord(), verifiedAt: Math.floor(Date.now() / 1000) + 3600 };
    await expect(verifyIssuance(future, baseTrusted)).rejects.toThrow("Invalid issuance statement");

    const wrongClient = { ...sampleRecord(), clientId: "other-client" };
    await expect(verifyIssuance(wrongClient, baseTrusted)).rejects.toThrow("Invalid issuance statement");

    const wrongSchema = { ...sampleRecord(), issuerSchemaId: 99_999 };
    await expect(verifyIssuance(wrongSchema, baseTrusted)).rejects.toThrow("Invalid issuance statement");

    const badCommitment = { ...sampleRecord(), commitment: "not-a-field" };
    await expect(verifyIssuance(badCommitment, baseTrusted)).rejects.toThrow("Invalid issuance statement");
  });

  test("rejects untrusted Google keys and mismatched issuer coordinates", async () => {
    await expect(
      verifyIssuance(sampleRecord(), {
        ...baseTrusted,
        keys: async () => [{ kty: "RSA", e: "AQAE", n: modulusBase64Url, alg: "RS256" }],
      }),
    ).rejects.toThrow("untrusted Google key");

    const wrongRecordIssuer = { ...sampleRecord(), issuer: { x: "99", y: "22" } };
    let keyFetchCount = 0;
    await expect(
      verifyIssuance(wrongRecordIssuer, {
        ...baseTrusted,
        keys: async () => {
          keyFetchCount++;
          return [];
        },
      }),
    ).rejects.toThrow("Wrong credential issuer");
    expect(keyFetchCount).toBe(0);
  });

  test("refreshes cached Google keys on miss after the cooldown window", async () => {
    let clock = 1_000_000;
    let calls = 0;
    const oldKey = { kty: "RSA", e: "AQAB", n: "A".repeat(342), alg: "RS256" };
    const rotatedKey = { kty: "RSA", e: "AQAB", n: modulusBase64Url, alg: "RS256" };

    const fetcher = createGoogleKeyFetcher("https://unused.example/certs", {
      ttlMs: 3_600_000,
      minRefreshMs: 60_000,
      now: () => clock,
      fetchKeys: async () => {
        calls++;
        return calls === 1 ? [oldKey] : [rotatedKey];
      },
    });

    expect(await fetcher(false)).toEqual([oldKey]);
    expect(calls).toBe(1);

    // Within cooldown, forceRefresh reuses cache to prevent outbound fetch amplification.
    clock += 10_000;
    expect(await fetcher(true)).toEqual([oldKey]);
    expect(calls).toBe(1);

    // Past cooldown, forceRefresh fetches rotated keys before the 1-hour TTL expires.
    clock += 60_000;
    expect(await fetcher(true)).toEqual([rotatedKey]);
    expect(calls).toBe(2);
  });
});
