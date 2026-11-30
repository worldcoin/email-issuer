use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = issuanceCommitment)]
pub fn issuance_commitment(credential: &str, opening: &str) -> Result<String, JsError> {
    crate::issuance_commitment(credential, opening).map_err(|error| JsError::new(&error))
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
