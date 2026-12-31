//! Give any bytes to the readers of the control socket.
//!
//! A panic is a finding. A refusal is not.
#![forbid(unsafe_code)]
#![no_main]

use cifra_control::{Answer, HEAD, Request};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    // The input as it is reaches the length check. The start of a good head reaches the rest.
    let _ = (Request::decode(input), Answer::decode(input));
    let mut head = [0; HEAD];
    for (place, byte) in head.iter_mut().zip(b"CFCT\x01".iter().chain(input)) {
        *place = *byte;
    }

    if let Ok(request) = Request::decode(&head) {
        assert!(request.encode() == head);
        assert!(Request::new(request.kind(), request.length()) == Ok(request));
    }

    if let Ok(answer) = Answer::decode(&head) {
        assert!(answer.encode() == head);
        assert!(Answer::new(answer.code(), answer.length()) == Ok(answer));
    }
});
