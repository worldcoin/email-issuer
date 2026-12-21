import {
  DOMAIN_MAX,
  EMAIL_MAX,
  padded,
  parseFieldElement,
  type Fixture,
  type ProofRequest,
  type VerifiedResult,
} from "../sdk/types";
import { decodePublicInputs } from "./verification";

// Public input layout emitted by `proof/circuit` and `proof/live-circuit`:
// [nonce, audience, now, genesis_issued_at_min, domain_len, domain[63], disclose_email, disclosed_email_len, disclosed_email[96], issuer.x, issuer.y, issuer_schema_id, holder]
const DOMAIN_BYTES_START = 5;
const DISCLOSE_FLAG_INDEX = DOMAIN_BYTES_START + DOMAIN_MAX;
const EMAIL_LEN_INDEX = DISCLOSE_FLAG_INDEX + 1;
const EMAIL_BYTES_START = EMAIL_LEN_INDEX + 1;
const EMAIL_BYTES_END = EMAIL_BYTES_START + EMAIL_MAX;
const ISSUER_X_INDEX = EMAIL_BYTES_END;
const ISSUER_Y_INDEX = ISSUER_X_INDEX + 1;
const SCHEMA_ID_INDEX = ISSUER_Y_INDEX + 1;
const HOLDER_INDEX = SCHEMA_ID_INDEX + 1;
const PUBLIC_INPUT_COUNT = HOLDER_INDEX + 1;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export function checkPublicInputs(
  proof: unknown,
  request: ProofRequest,
  trusted: { issuer: Fixture["issuer"]; issuerSchemaId: number | bigint; holder: string },
): VerifiedResult {
  const values = decodePublicInputs(proof);
  if (values.length !== PUBLIC_INPUT_COUNT) {
    throw new Error("Wrong public input count.");
  }

  const domainByteLength = utf8Encoder.encode(request.domain).length;
  const expectedPrefix = [
    parseFieldElement(request.nonce, "nonce"),
    parseFieldElement(request.audience, "audience"),
    parseFieldElement(request.now, "timestamp"),
    parseFieldElement(request.genesisIssuedAtMin ?? 0, "genesis issued at minimum"),
    BigInt(domainByteLength),
    ...padded(request.domain, DOMAIN_MAX).map(BigInt),
    request.discloseEmail ? 1n : 0n,
  ];
  if (expectedPrefix.some((value, index) => values[index] !== value)) {
    throw new Error("The proof does not match the request.");
  }

  const disclosedLength = Number(values[EMAIL_LEN_INDEX]);
  const emailBytes = values.slice(EMAIL_BYTES_START, EMAIL_BYTES_END);
  if (
    !Number.isInteger(disclosedLength) ||
    disclosedLength < 0 ||
    disclosedLength > EMAIL_MAX ||
    emailBytes.some((byte) => byte > 255n)
  ) {
    throw new Error("Invalid email disclosure.");
  }
  if (emailBytes.slice(disclosedLength).some((byte) => byte !== 0n)) {
    throw new Error("Invalid email padding.");
  }
  if (!request.discloseEmail && disclosedLength !== 0) {
    throw new Error("Email disclosure was not requested.");
  }
  if (request.discloseEmail && disclosedLength === 0) {
    throw new Error("The requested email is missing.");
  }

  const expectedIssuerX = parseFieldElement(trusted.issuer.x, "issuer x");
  const expectedIssuerY = parseFieldElement(trusted.issuer.y, "issuer y");
  const expectedSchemaId = parseFieldElement(trusted.issuerSchemaId, "issuer schema id");
  const expectedHolder = parseFieldElement(trusted.holder, "holder commitment");
  if (
    expectedSchemaId === 0n ||
    values[ISSUER_X_INDEX] !== expectedIssuerX ||
    values[ISSUER_Y_INDEX] !== expectedIssuerY ||
    values[SCHEMA_ID_INDEX] !== expectedSchemaId ||
    values[HOLDER_INDEX] !== expectedHolder
  ) {
    throw new Error("The proof uses the wrong issuer, schema, or account commitment.");
  }

  if (!request.discloseEmail) {
    return { valid: true, domain: request.domain };
  }

  const rawBytes = Uint8Array.from(emailBytes.slice(0, disclosedLength), Number);
  const email = utf8Decoder.decode(rawBytes);
  const parts = email.split("@");
  if (!/^[!-~]+$/.test(email) || parts.length !== 2 || parts[1] !== request.domain) {
    throw new Error("The disclosed email has the wrong domain.");
  }

  return { valid: true, domain: request.domain, email };
}
