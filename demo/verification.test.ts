import { describe, expect, test } from "bun:test";
import {
  BN254_FIELD_MODULUS,
  decodeCredentialBase64,
  encodeCredentialBase64,
  hexField,
  isValidDomain,
  parseFieldElement,
} from "../sdk/types";
import { checkCommitment, decodePublicInputs } from "./verification";

const toLittleEndianHex = (value: bigint | number) =>
  BigInt(value).toString(16).padStart(64, "0").match(/../g)!.reverse().join("");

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

  test("decodes base64 credentials", () => {
    const raw = new TextEncoder().encode('{"issuer_schema_id":65001}');
    const encoded = encodeCredentialBase64(raw);
    expect(Array.from(decodeCredentialBase64(encoded))).toEqual(Array.from(raw));
    expect(() => decodeCredentialBase64("not!base64")).toThrow();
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
