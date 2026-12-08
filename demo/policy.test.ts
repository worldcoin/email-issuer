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

function sampleProof(discloseEmail = false) {
  const inputs = circuitRequest({ ...request, discloseEmail }, "alice@research.example");
  const publicValues = [
    inputs.nonce,
    inputs.audience,
    inputs.now,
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

  const tamperedIndices = [
    ["nonce", 0],
    ["audience", 1],
    ["time", 2],
    ["domain", 4],
    ["disclosure", 67],
    ["issuer", 165],
    ["schema", 167],
    ["root", 168],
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
    value.public_inputs[69] = toLittleEndianHex(97);
    expect(() => checkPublicInputs(value, request, trusted)).toThrow();
    value.public_inputs[69] = "00";
    expect(() => checkPublicInputs(value, request, trusted)).toThrow();
  });
});
