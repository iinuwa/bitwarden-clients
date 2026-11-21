use std::{
    collections::HashMap,
    sync::{mpsc::Receiver, Arc},
    time::Duration,
};

use autofill_provider::{
    BitwardenError, CallbackError, PasskeyRegistrationRequest, PasskeyRegistrationResponse,
    Position, TimedCallback, UserVerification, WindowDetails,
};
use coset::iana::EnumI64;
use passkey_types::webauthn::{
    AuthenticationExtensionsClientOutputs, AuthenticatorAttestationResponse, PublicKeyCredential,
    PublicKeyCredentialCreationOptions, PublicKeyCredentialType, UserVerificationRequirement,
};
use serde::Serialize;
use serde_with::{base64::Base64, base64::UrlSafe, serde_as};
// use desktop_core::autofill::create_context_string;

use crate::{authenticator::CredentialProviderError, ipc::IpcClient};

#[derive(Debug)]
pub(crate) struct MakeCredentialRequest {
    pub request_id: u32,
    pub options: PublicKeyCredentialCreationOptions,
    pub client_data_hash: Vec<u8>,
}

pub fn make_credential(
    ipc_client: &dyn IpcClient,
    request: MakeCredentialRequest,
    cancellation_token: Receiver<()>,
) -> Result<MakeCredentialResponse, CredentialProviderError> {
    tracing::debug!("=== PluginMakeCredential() called ===");
    // Extract RP information
    let rp_id = request.options.rp.id.expect("RP ID to be set");

    // Extract user information
    let user_handle = request.options.user.id.to_vec();

    let user_name = request.options.user.name;

    // Extract client data hash
    let client_data_hash = request.client_data_hash;

    // Extract supported algorithms
    let supported_algorithms: Vec<i32> = request
        .options
        .pub_key_cred_params
        .into_iter()
        .map(|params| params.alg.to_i64() as i32) // TODO: expand this parameter
        .collect();

    // Extract user verification requirement from authenticator options
    let user_verification = match request
        .options
        .authenticator_selection
        .map(|opts| opts.user_verification)
    {
        Some(UserVerificationRequirement::Required) => UserVerification::Required,
        Some(UserVerificationRequirement::Discouraged) => UserVerification::Discouraged,
        Some(UserVerificationRequirement::Preferred) => UserVerification::Preferred,
        None => UserVerification::Preferred,
    };

    // Extract excluded credentials from credential list
    let excluded_credentials: Vec<Vec<u8>> = request
        .options
        .exclude_credentials
        .into_iter()
        .flatten()
        .map(|cred| cred.id.to_vec())
        .collect();
    if !excluded_credentials.is_empty() {
        tracing::debug!(
            "Found {} excluded credentials for make credential",
            excluded_credentials.len()
        );
    }

    /*
    let client_pos = request
        .window_handle
        .center_position()
        .unwrap_or((640, 480));
    let client_window = WindowDetails {
        position: Position {
            x: client_pos.0,
            y: client_pos.1,
        },
        handle: Some(request.window_handle.0.addr().to_le_bytes().to_vec()),
    };
    */

    let client_window = WindowDetails {
        position: Position { x: 0, y: 0 },
        handle: None,
    };

    // let context = create_context_string(request.transaction_id, request.operation_request_hash());

    // Create Windows registration request
    let registration_request = PasskeyRegistrationRequest {
        rp_id: rp_id.clone(),
        user_handle,
        user_name,
        client_data_hash,
        excluded_credentials,
        user_verification,
        supported_algorithms,
        client_window,
        context: "".to_string(),
    };

    tracing::debug!("Make credential request - RP: {rp_id}");

    if let Ok(()) = cancellation_token.try_recv() {
        tracing::info!("Request cancelled");
        return Err(CredentialProviderError::Cancelled);
    }

    // Send registration request
    let passkey_response =
        send_registration_request(ipc_client, registration_request, cancellation_token)?;
    tracing::debug!("Registration response received: {:?}", passkey_response);

    /*
    // Create proper WebAuthn response from passkey_response
    tracing::debug!("Creating WebAuthn make credential response");
    let webauthn_response = create_make_credential_response(passkey_response)
        .map_err(|err| format!("Failed to create WebAuthn response: {err}"))?;
    tracing::debug!("Successfully created WebAuthn response: {webauthn_response:?}");
    Ok(webauthn_response)
    */
    Ok(MakeCredentialResponse {
        attestation_object: passkey_response.attestation_object,
        extensions: None,
    })
}

/// Helper for registration requests
fn send_registration_request(
    ipc_client: &dyn IpcClient,
    request: PasskeyRegistrationRequest,
    cancellation_token: Receiver<()>,
) -> Result<PasskeyRegistrationResponse, CredentialProviderError> {
    tracing::debug!("Registration request data - RP ID: {}, User ID: {} bytes, Client data hash: {} bytes, Algorithms: {:?}, Excluded credentials: {}",
        request.rp_id, request.user_handle.len(), request.client_data_hash.len(), request.supported_algorithms, request.excluded_credentials.len());

    let callback = Arc::new(TimedCallback::new());
    ipc_client.prepare_passkey_registration(request, callback.clone());
    // Corresponds to maximum recommended timeout for WebAuthn.
    // https://www.w3.org/TR/webauthn-3/#recommended-range-and-default-for-a-webauthn-ceremony-timeout
    let wait_time = Duration::from_secs(600);
    let response = callback
        .wait_for_response(wait_time, Some(cancellation_token))
        .map_err(|err| match err {
            CallbackError::Timeout => {
                tracing::error!("Registration request cancelled");
                CredentialProviderError::Cancelled
            }
            CallbackError::Cancelled => {
                tracing::error!("Registration request cancelled");
                CredentialProviderError::Cancelled
            }
        })?
        .map_err(|err| match err {
            BitwardenError::ExcludedCredentialMatched => {
                tracing::error!("Credential excluded");
                CredentialProviderError::CredentialExcluded
            }
            err => {
                tracing::error!(%err, "Registration request failed");
                CredentialProviderError::Failed
            }
        });
    if response.is_ok() {
        tracing::debug!("Requesting credential sync after registering a new credential.");
        ipc_client.send_native_status("request-sync".to_string(), "".to_string());
    }
    response
}

#[serde_as]
#[derive(Serialize)]
pub(crate) struct MakeCredentialResponse {
    /// A WebAuthn attestation object (i.e. with text labels, not numeric indexes from CTAP.)
    #[serde_as(as = "Base64<UrlSafe>")]
    attestation_object: Vec<u8>,
    /// JSON string representing webauthn ClientExtensionOutput
    extensions: Option<String>,
}

/*
/// Creates a CTAP2 authenticatorMakeCredential response from Bitwarden's
/// WebAuthn registration response.
fn create_make_credential_response(
    response: PasskeyRegistrationResponse,
) -> std::result::Result<MakeCredentialResponse, Box<dyn std::error::Error>> {
    let response = PublicKeyCredential {
        id: response.credential_id,
        raw_id: response.credential_id.into(),
        ty: PublicKeyCredentialType::PublicKey,
        response: AuthenticatorAttestationResponse {
            attestation_object: response.attestation_object.into(),
            client_data_json: todo!(),
            authenticator_data: todo!(),
            public_key: todo!(),
            public_key_algorithm: -7,
            transports: todo!(),
        },
        authenticator_attachment: None,
        client_extension_results: AuthenticationExtensionsClientOutputs {
            cred_props: None,
            prf: None,
        },
    };
    // Use the attestation object directly as the encoded response
    let att_obj_items = CborParser::parse(&attestation_object)
        .map_err(|err| format!("Failed to deserialize WebAuthn attestation object: {err}"))?
        .into_map()
        .map_err(|_| "object is not a CBOR map".to_string())?;

    let webauthn_att_obj: HashMap<&str, &CborValue> = att_obj_items
        .iter()
        .filter_map(|(k, v)| k.as_text().map(|s| (s, v)))
        .collect();

    let att_fmt = webauthn_att_obj
        .get("fmt")
        .and_then(|s| s.as_text())
        .ok_or("could not read `fmt` key as a string".to_string())?
        .to_string();
    let authenticator_data = webauthn_att_obj
        .get("authData")
        .and_then(|d| d.as_bytes())
        .ok_or("could not read `authData` key as bytes".to_string())?
        .to_vec();
    let attestation = PluginMakeCredentialResponse {
        format_type: att_fmt,
        authenticator_data,
        attestation_statement: None,
        attestation_object: None,
        credential_id: None,
        extensions: None,
        used_transport: CtapTransport::Internal,
        ep_att: false,
        large_blob_supported: false,
        resident_key: true,
        prf_enabled: false,
        unsigned_extension_outputs: None,
        hmac_secret: None,
        third_party_payment: false,
        transports: Some(vec![CtapTransport::Internal, CtapTransport::Hybrid]),
        client_data_json: None,
        registration_response_json: None,
    };
    Ok(attestation.to_ctap_response()?)
}
*/

#[cfg(test)]
mod tests {
    use std::{assert_matches, sync::mpsc};

    use super::*;
    use crate::ipc::test_util::FailingIpcClient;

    fn registration_request() -> PasskeyRegistrationRequest {
        PasskeyRegistrationRequest {
            rp_id: "example.com".to_string(),
            user_handle: vec![1, 2, 3],
            user_name: "user@example.com".to_string(),
            client_data_hash: vec![0; 32],
            excluded_credentials: vec![vec![4, 5, 6]],
            user_verification: UserVerification::Preferred,
            supported_algorithms: vec![-7],
            client_window: WindowDetails {
                position: Position { x: 0, y: 0 },
                handle: None,
            },
            context: "context".to_string(),
        }
    }

    fn send_failing_registration(error: fn() -> BitwardenError) -> CredentialProviderError {
        let (_cancel_tx, cancel_rx) = mpsc::channel();
        send_registration_request(
            &FailingIpcClient { error },
            registration_request(),
            cancel_rx,
        )
        .expect_err("registration should fail")
    }

    #[test]
    fn reports_an_excluded_credential_match_as_a_plugin_error() {
        let err = send_failing_registration(|| BitwardenError::ExcludedCredentialMatched);

        assert!(matches!(err, CredentialProviderError::CredentialExcluded));
    }

    #[test]
    fn reports_other_registration_failures_as_generic_errors() {
        let err = send_failing_registration(|| BitwardenError::Internal("boom".to_string()));

        assert_matches!(err, CredentialProviderError::Failed);
    }

    // These are not valid in the Linux implementation
    /*
    fn build_attestation_object(fmt: &str, auth_data: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut writer = CborWriter::new(&mut buf);
        writer.write_map_start(3).unwrap();
        writer.write_text("fmt").unwrap();
        writer.write_text(fmt).unwrap();
        writer.write_text("attStmt").unwrap();
        writer.write_map_start(0).unwrap();
        writer.write_text("authData").unwrap();
        writer.write_bytes(auth_data).unwrap();
        buf
    }

    #[test]
    fn returns_error_for_non_map_cbor() {
        // CBOR positive integer 1 — not a map
        let not_a_map = vec![0x01u8];
        assert!(create_make_credential_response(not_a_map).is_err());
    }

    #[test]
    fn returns_error_for_empty_input() {
        assert!(create_make_credential_response(vec![]).is_err());
    }

    #[test]
    fn returns_error_when_fmt_key_is_missing() {
        let mut buf = Vec::new();
        let mut writer = CborWriter::new(&mut buf);
        writer.write_map_start(1).unwrap();
        writer.write_text("authData").unwrap();
        writer.write_bytes([1, 2, 3, 4]).unwrap();
        assert!(create_make_credential_response(buf).is_err());
    }

    #[test]
    fn returns_error_when_auth_data_key_is_missing() {
        let mut buf = Vec::new();
        let mut writer = CborWriter::new(&mut buf);
        writer.write_map_start(1).unwrap();
        writer.write_text("fmt").unwrap();
        writer.write_text("none").unwrap();
        assert!(create_make_credential_response(buf).is_err());
    }

    #[test]
    fn parses_fmt_and_auth_data_from_attestation_object() {
        // Build a minimal valid attestation object and verify it is parsed without
        // error up to the Windows API call. The call to to_ctap_response() invokes
        // webauthn.dll, so we only assert that CBOR parsing succeeds by checking
        // that errors from the parser are distinct from Windows API errors.
        let att_obj = build_attestation_object("none", &[0x01, 0x02, 0x03, 0x04]);
        let result = create_make_credential_response(att_obj);
        // Either succeeds (Windows with webauthn.dll) or fails at the Windows API
        // layer — the important thing is it does not fail during CBOR parsing, which
        // would produce a string containing "Failed to deserialize" or "CBOR map".
        if let Err(e) = &result {
            let msg = e.to_string();
            assert!(
                !msg.contains("Failed to deserialize") && !msg.contains("CBOR map"),
                "unexpected CBOR parse error: {msg}"
            );
        }
    }
    */
}
