#![allow(clippy::unwrap_used)]

use serde_json::json;

use super::*;

const ME: &str = "TMe";

fn codec(hex: &str) -> Option<String> {
    match hex {
        "41aa" => Some(ME.to_owned()),
        "41bb" => Some("TOther".to_owned()),
        "41cc" => Some("TContract".to_owned()),
        _ => None,
    }
}

fn entry(kind: &str, value: Value) -> Value {
    json!({"txID": "a".repeat(64), "blockNumber": 7, "block_timestamp": 5000, "ret": [{"contractRet": "SUCCESS", "fee": 280}],
           "raw_data": {"contract": [{"type": kind, "parameter": {"value": value}}]}})
}

#[test]
fn both_directions_calls_and_failures_are_read_and_spam_is_not() {
    let items = vec![
        entry(
            "TransferContract",
            json!({"owner_address": "41aa", "to_address": "41bb", "amount": 5}),
        ),
        entry(
            "TransferContract",
            json!({"owner_address": "41bb", "to_address": "41aa", "amount": 6}),
        ),
        entry(
            "TriggerSmartContract",
            json!({"owner_address": "41aa", "contract_address": "41cc"}),
        ),
        entry(
            "TransferAssetContract",
            json!({"owner_address": "41bb", "to_address": "41aa", "amount": 1}),
        ),
        json!({"internal_tx_id": "x"}),
    ];
    let rows = parse_transactions(ME, codec, &items).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(
        (
            rows[0].from.as_str(),
            rows[0].value.as_str(),
            rows[0].fee.as_deref(),
            rows[0].time
        ),
        (ME, "5", Some("280"), 5)
    );
    assert_eq!(rows[1].to, ME);
    assert_eq!(rows[2].operation.as_deref(), Some("TriggerSmartContract"));
    let mut failed = items[2].clone();
    failed["ret"][0]["contractRet"] = json!("REVERT");
    assert!(!parse_transactions(ME, codec, &[failed]).unwrap()[0].success);
}

#[test]
fn unlisted_trc20_tokens_stay_in_the_history_without_a_contract() {
    let item = json!({"transaction_id": "b".repeat(64), "token_info": {}, "block_timestamp": 9000, "from": ME,
                      "to": "TOther", "type": "Transfer", "value": "250000000000000000"});
    let rows = parse_trc20(ME, &[item]).unwrap();
    assert_eq!(
        (rows[0].kind, rows[0].contract.clone(), rows[0].decimals),
        (Kind::Token, None, None)
    );
}

#[test]
fn error_answers_are_not_empty_pages() {
    assert!(matches!(
        parse_page(200, br#"{"success":false,"error":"bad"}"#),
        Err(HistoryError::Service(_))
    ));
    assert!(matches!(
        parse_page(403, br#"{"Error":"The key exceeds the frequency limit"}"#),
        Err(HistoryError::RateLimited { .. })
    ));
    assert!(parse_page(502, b"<html>").is_err());
    assert!(
        parse_page(200, br#"{"success":true,"data":[]}"#)
            .unwrap()
            .items
            .is_empty()
    );
}
