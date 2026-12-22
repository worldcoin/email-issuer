import { describe, expect, test } from "bun:test";
import { circuitRequest, type ProofRequest } from "../sdk/types";
import { checkPublicInputs } from "./policy";

const request: ProofRequest = {
  nonce: "123",
  audience: "456",
  now: "1794873600",
  domain: "research.example",
  discloseEmail: false,
};
const trusted = { issuer: { x: "10", y: "20" }, issuerSchemaId: 65001, holder: "30" };

const toLittleEndianHex = (value: bigint | number | string) =>
  BigInt(value).toString(16).padStart(64, "0").match(/../g)!.reverse().join("");

function sampleProof(discloseEmail = false, genesisIssuedAtMin?: string) {
  const inputs = circuitRequest(
    { ...request, discloseEmail, genesisIssuedAtMin },
    "alice@research.example",
  );
  const publicValues = [
    inputs.nonce,
    inputs.audience,
    inputs.now,
    inputs.genesis_issued_at_min,
    inputs.domain_len,
    ...inputs.domain,
    discloseEmail ? 1 : 0,
    inputs.disclosed_email_len,
    ...inputs.disclosed_email,
    trusted.issuer.x,
    trusted.issuer.y,
    trusted.issuerSchemaId,
    trusted.holder,
  ];
  return { public_inputs: publicValues.map(toLittleEndianHex) };
}

describe("public input policy", () => {
  test("the domain result contains no email", () => {
    expect(checkPublicInputs(sampleProof(), request, trusted)).toEqual({
      valid: true,
      domain: "research.example",
    });
  });

  test("the email is returned only for a disclosure request", () => {
    expect(
      checkPublicInputs(sampleProof(true), { ...request, discloseEmail: true }, trusted),
    ).toEqual({
      valid: true,
      domain: "research.example",
      email: "alice@research.example",
    });
    expect(() => checkPublicInputs(sampleProof(true), request, trusted)).toThrow();
  });

  test("the genesis minimum must equal the requested one", () => {
    const required = { ...request, genesisIssuedAtMin: "1700000000" };
    expect(checkPublicInputs(sampleProof(false, "1700000000"), required, trusted).valid).toBe(true);
    // A proof made without the bound (min 0) or with a weaker bound must not satisfy the request.
    expect(() => checkPublicInputs(sampleProof(), required, trusted)).toThrow();
    expect(() => checkPublicInputs(sampleProof(false, "1699999999"), required, trusted)).toThrow();
    // An omitted requirement means 0.
    expect(() => checkPublicInputs(sampleProof(false, "1700000000"), request, trusted)).toThrow();
  });

  const tamperedIndices = [
    ["nonce", 0],
    ["audience", 1],
    ["time", 2],
    ["genesis minimum", 3],
    ["domain", 5],
    ["disclosure", 68],
    ["issuer", 166],
    ["schema", 168],
    ["root", 169],
  ] as const;

  for (const [name, index] of tamperedIndices) {
    test(`rejects a changed ${name}`, () => {
      const value = sampleProof();
      value.public_inputs[index] = toLittleEndianHex(999);
      expect(() => checkPublicInputs(value, request, trusted)).toThrow();
    });
  }

  test("rejects hidden email data and non-canonical input bytes", () => {
    const value = sampleProof();
    value.public_inputs[70] = toLittleEndianHex(97);
    expect(() => checkPublicInputs(value, request, trusted)).toThrow();
    value.public_inputs[70] = "00";
    expect(() => checkPublicInputs(value, request, trusted)).toThrow();
  });
});
