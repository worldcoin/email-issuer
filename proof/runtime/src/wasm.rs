use wasm_bindgen::prelude::*;

/// Builds the `proof/evidence` witness and expected statement. The result holds the token and
/// the salt; keep it on the device.
#[wasm_bindgen(js_name = evidenceWitness)]
pub fn evidence_witness(request: &str) -> Result<String, JsError> {
    let witness = crate::evidence_witness(serde_json::from_str(request)?)
        .map_err(|error| JsError::new(&error))?;
    Ok(serde_json::to_string(&witness)?)
}

/// Decodes an evidence proof's public statement and computes its evidence digest.
#[wasm_bindgen(js_name = evidenceStatement)]
pub fn evidence_statement(proof: &str) -> Result<String, JsError> {
    let proof: crate::EvidenceProof = serde_json::from_str(proof)?;
    let statement = crate::EvidenceStatement::from_public_inputs(&proof.public_inputs)
        .map_err(|error| JsError::new(&error))?;
    let digest = crate::evidence_digest(&proof).map_err(|error| JsError::new(&error))?;
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok(serde_json::to_string(
        &serde_json::json!({ "statement": statement, "evidenceDigest": hex }),
    )?)
}

/// WIP-103 context the issuer must return for this evidence digest (64 lowercase hex digits).
#[wasm_bindgen(js_name = ownershipContext)]
pub fn ownership_context(
    deployment: &str,
    operation: &str,
    issuer_schema_id: &str,
    evidence_digest: &str,
) -> Result<String, JsError> {
    let schema: u64 = issuer_schema_id.parse()?;
    let bytes: Vec<u8> = (0..evidence_digest.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(evidence_digest.get(i..i + 2).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()?;
    let digest: [u8; 32] = bytes
        .try_into()
        .map_err(|_| JsError::new("Invalid evidence digest"))?;
    Ok(crate::ownership_context(deployment, operation, schema, &digest).to_string())
}

/// Checks a returned credential against the opening the holder keeps.
#[wasm_bindgen(js_name = checkCredential)]
pub fn check_credential(expected: &str) -> Result<String, JsError> {
    let credential = crate::check_credential(&serde_json::from_str(expected)?)
        .map_err(|error| JsError::new(&error))?;
    Ok(serde_json::to_string(&credential)?)
}

#[wasm_bindgen(js_name = testInputs)]
pub fn test_inputs(request: &str, data: &str) -> Result<String, JsError> {
    let result = crate::inputs(serde_json::from_str(request)?, serde_json::from_str(data)?)
        .map_err(|error| JsError::new(&error))?;
    Ok(serde_json::to_string(&result)?)
}

#[wasm_bindgen(js_name = startProofThreads)]
pub fn init_thread_pool(threads: usize) -> js_sys::Promise {
    provekit_wasm::init_thread_pool(threads)
}

#[wasm_bindgen]
pub struct EmailProver(provekit_wasm::Prover);

#[wasm_bindgen]
impl EmailProver {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<EmailProver, JsError> {
        Ok(Self(provekit_wasm::Prover::new(key)?))
    }

    #[wasm_bindgen(js_name = getCircuit)]
    pub fn get_circuit(&self) -> Result<Box<[u8]>, JsError> {
        self.0.get_circuit()
    }

    #[wasm_bindgen(js_name = proveBytes)]
    pub fn prove_bytes(&mut self, witness: JsValue) -> Result<Box<[u8]>, JsError> {
        self.0.prove_bytes(witness)
    }
}
