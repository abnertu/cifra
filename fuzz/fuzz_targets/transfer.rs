//! Give any bytes to the parts of the daemon that decode the transfer of a secret.
//!
//! A panic is a finding. An error is not.
#![forbid(unsafe_code)]
#![no_main]

use std::process;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use operculum_crypto::SecretBytes;
use operculum_service::WireSecret;
use operculum_transport::Transport;
use zbus::wire::{LE, serialized};

/// One session for all inputs, because an exchange takes most of the time of a run.
static SESSION: LazyLock<Transport> = LazyLock::new(|| match Transport::agree(&[2]) {
    Ok((session, _)) => session,
    Err(_) => process::abort(),
});

fuzz_target!(|input: &[u8]| {
    let Some((choice, bytes)) = input.split_first() else {
        return;
    };

    match choice % 4 {
        0 => {
            let _ = Transport::agree(bytes);
        }
        1 => {
            let context = serialized::Context::new(LE, 0);
            let body = serialized::Data::new(bytes, context);
            if let Ok((secret, _)) = body.deserialize::<WireSecret>() {
                let _ = Transport::Plain.open(&secret.parameters, secret.value.clone());
                let _ = SESSION.open(&secret.parameters, secret.value.clone());
            }
        }
        2 => {
            // The struct of the bus hides these fields behind its lengths, so they get bytes
            // of their own too.
            let (parameters, value) = bytes.split_at(bytes.len().min(16));
            let _ = SESSION.open(parameters, value.to_vec());
        }
        _ => {
            let sealed = SESSION.seal(&SecretBytes::new(bytes.to_vec()));
            let opened =
                sealed.and_then(|sealed| SESSION.open(&sealed.parameters, sealed.value.to_vec()));

            assert!(opened.is_ok_and(|opened| opened.expose() == bytes));
        }
    }
});
