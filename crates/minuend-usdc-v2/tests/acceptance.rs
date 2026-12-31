use minuend_usdc_v2::{risk::*, *};
use serde_json::{json, Value};
use std::collections::BTreeMap;
const ACCOUNT: &str = "0x1111111111111111111111111111111111111111";
const PAYEE: &str = "0x2222222222222222222222222222222222222222";

fn binding() -> Binding {
    Binding {
        venue: Venue::Lighter,
        chain: 19529,
        token: "0x53364c499376d259a9c4332255cbfaf3ea14d678".into(),
        epoch: "c805de65c9bc3d4069873815d1055d52e0549d72721f8fa99251cd44fd43b16b".into(),
        account: ACCOUNT.into(),
    }
}
fn receipt(n: u64) -> Receipt {
    Receipt {
        binding: binding(),
        tx: format!("0x{n:064x}"),
        index: 0,
        block: n,
    }
}
fn delta(before: u64, after: u64) -> Delta {
    Delta {
        before: Units(before),
        after: Units(after),
    }
}
fn fund(amount: u64) -> Event {
    Event::SimulateFunding {
        receipt: receipt(1),
        amount: Units(amount),
        wallet: delta(0, amount),
    }
}
fn reserve(id: &str, action: Action, amount: u64, block: u64) -> Event {
    Event::Reserve {
        permit: Permit {
            id: id.into(),
            binding: binding(),
            action,
            limit: Units(amount),
            max_fee: Units(1),
            recipient: if action == Action::Payout {
                PAYEE
            } else {
                ACCOUNT
            }
            .into(),
            nonce: block,
            deadline: block + 2,
        },
        amount: Units(amount),
        block,
    }
}
fn journal(events: Vec<Event>) -> Journal {
    Journal {
        domain: DOMAIN.into(),
        asset: USDC,
        decimals: 6,
        binding: binding(),
        events,
    }
}
fn rows(j: &Journal) -> BTreeMap<String, u64> {
    simulate(j)
        .unwrap()
        .proof
        .rows
        .into_iter()
        .map(|(k, v)| (k, v.parse().unwrap()))
        .collect()
}
fn reject(j: &Journal, event: Event) {
    let mut copy = j.clone();
    copy.events.push(event);
    assert!(simulate(&copy).is_err());
}
fn partial() -> Journal {
    journal(vec![
        fund(2000 * SCALE),
        reserve("in", Action::ToCore, 1500 * SCALE, 2),
        Event::Queue {
            id: "in".into(),
            request: "41".into(),
            receipt: receipt(3),
            wallet: delta(2000 * SCALE, 500 * SCALE),
        },
        Event::CoreResult {
            id: "in".into(),
            request: "41".into(),
            block: 4,
            outcome: Outcome::Executed,
            accepted: Units(1200 * SCALE),
            fee: Units(0),
            scheduled_tx: Some(receipt(5).tx),
            core: delta(0, 1200 * SCALE),
        },
    ])
}
fn refund() -> Event {
    Event::Deliver {
        id: "in".into(),
        request: "41".into(),
        receipt: receipt(5),
        amount: Units(300 * SCALE),
        wallet: delta(500 * SCALE, 800 * SCALE),
    }
}
fn outbound() -> Journal {
    let mut j = partial();
    j.events.extend([
        refund(),
        reserve("out", Action::ToWallet, 1200 * SCALE, 6),
        Event::Queue {
            id: "out".into(),
            request: "42".into(),
            receipt: receipt(7),
            wallet: delta(800 * SCALE, 800 * SCALE),
        },
    ]);
    j
}
fn result(net: u64, fee: u64, outcome: Outcome) -> Event {
    Event::CoreResult {
        id: "out".into(),
        request: "42".into(),
        block: 8,
        outcome,
        accepted: Units(net),
        fee: Units(fee),
        scheduled_tx: (net > 0).then(|| receipt(9).tx),
        core: delta(1200 * SCALE, 1200 * SCALE - net - fee),
    }
}

#[test]
fn zero_genesis_and_no_legacy_or_borrowing_operations() {
    let j = journal(vec![]);
    assert!(rows(&j).values().all(|&n| n == 0));
    for bad in [
        json!({"aa_unit":"old"}),
        json!({"op":"deposit","verified":true}),
        json!({"op":"repay"}),
        json!({"op":"borrow"}),
        json!({"op":"trigger","kind":0}),
        json!({"op":"venue_report"}),
        json!(27),
        json!({"op":"asset_withdraw","signature":"old"}),
    ] {
        assert!(serde_json::from_value::<Event>(bad).is_err());
    }
    let mut v = serde_json::to_value(&j).unwrap();
    v["loans"] = json!([]);
    assert!(serde_json::from_value::<Journal>(v).is_err());
    let mut old = j.clone();
    old.domain = "minuend-v2".into();
    assert!(simulate(&old).is_err());
    old = j.clone();
    old.decimals = 18;
    assert!(simulate(&old).is_err());
    old = j;
    old.asset = AssetId(1);
    assert!(simulate(&old).is_err());
}

#[test]
fn canonical_units_and_checked_supply() {
    for bad in [
        "-1",
        "1.0",
        "+1",
        " 1",
        "1e6",
        "00",
        "01",
        "18446744073709551616",
    ] {
        assert!(serde_json::from_value::<Units>(json!(bad)).is_err());
    }
    assert!(serde_json::from_value::<Units>(json!(100)).is_err());
    let j = journal(vec![fund(u64::MAX)]);
    assert_eq!(rows(&j)["deposited"], u64::MAX);
    reject(
        &j,
        Event::SimulateFunding {
            receipt: receipt(2),
            amount: Units(1),
            wallet: delta(u64::MAX, 0),
        },
    );
    reject(&journal(vec![]), fund(0));
}

#[test]
fn deposit_rejects_wrong_route_replayed_receipt_old_deployment_and_fake_delta() {
    let j = journal(vec![fund(5)]);
    reject(
        &j,
        Event::SimulateFunding {
            receipt: receipt(1),
            amount: Units(5),
            wallet: delta(5, 10),
        },
    );
    for (k, v) in [
        ("chain", json!(998)),
        ("account", json!(PAYEE)),
        ("epoch", json!("a".repeat(64))),
        ("token", json!("0x10846f5b52bf7962fabac54ebbf981a03acdbe1a")),
    ] {
        let mut copy = serde_json::to_value(&j).unwrap();
        copy["events"][0]["receipt"]["binding"][k] = v.clone();
        assert!(simulate(&serde_json::from_value(copy.clone()).unwrap()).is_err());
        if k != "account" {
            copy["binding"][k] = v;
            assert!(simulate(&serde_json::from_value(copy).unwrap()).is_err());
        }
    }
    reject(
        &j,
        Event::SimulateFunding {
            receipt: receipt(2),
            amount: Units(3),
            wallet: delta(5, 7),
        },
    );
    let mut next = receipt(1);
    next.index = 1;
    let mut j = j;
    j.events.push(Event::SimulateFunding {
        receipt: next,
        amount: Units(1),
        wallet: delta(5, 6),
    });
    assert_eq!(rows(&j)["available"], 6);
}

#[test]
fn competing_reservations_are_serial_and_never_cross_network() {
    let mut j = partial();
    j.events.truncate(2);
    assert_eq!(rows(&j)["available"], 500 * SCALE);
    reject(&j, reserve("other", Action::ToCore, 1500 * SCALE, 3));
    reject(&j, reserve("in", Action::ToCore, 1, 3));
    reject(&j, reserve("other", Action::ToCore, 1, 2));
    let mut foreign = reserve("other", Action::ToCore, 1, 3);
    if let Event::Reserve { permit, .. } = &mut foreign {
        permit.binding.venue = Venue::Hl;
    }
    reject(&j, foreign);
    let mut too_large = reserve("other", Action::ToCore, 5, 3);
    if let Event::Reserve { permit, .. } = &mut too_large {
        permit.limit = Units(4);
    }
    reject(&j, too_large);
    let mut redirect = reserve("other", Action::ToCore, 1, 3);
    if let Event::Reserve { permit, .. } = &mut redirect {
        permit.recipient = PAYEE.into();
    }
    reject(&j, redirect);
    j.events
        .push(reserve("other", Action::Payout, 500 * SCALE, 3));
    assert_eq!(rows(&j)["available"], 0);
}

#[test]
fn timeout_is_not_cancellation_and_revoke_cannot_recall_queued_funds() {
    let mut j = partial();
    let q = j.events[2].clone();
    let cancel = Event::CancelUnsent {
        id: "in".into(),
        receipt: receipt(50),
        nonce_invalidated: true,
        wallet: delta(2000 * SCALE, 2000 * SCALE),
    };
    j.events.truncate(3);
    j.events.push(Event::RevokeThrough {
        nonce: 2,
        block: 40,
    });
    assert_eq!(rows(&j)["locked:in"], 1500 * SCALE);
    reject(&j, cancel.clone());
    j.events.truncate(2);
    reject(&j, cancel.clone());
    let mut late = q.clone();
    if let Event::Queue { receipt, .. } = &mut late {
        receipt.block = 5;
    }
    reject(&j, late);
    j.events.push(Event::RevokeThrough { nonce: 2, block: 2 });
    reject(&j, q);
    j.events.push(cancel);
    assert_eq!(rows(&j)["available"], 2000 * SCALE);
}

#[test]
fn partial_no_double_credit_or_refund_on_failure() {
    let mut j = partial();
    let r = rows(&j);
    assert_eq!(
        (r["available"], r["core"], r["refund:in"]),
        (500 * SCALE, 1200 * SCALE, 300 * SCALE)
    );
    reject(&j, j.events[3].clone());
    let mut fake = refund();
    if let Event::Deliver { amount, .. } = &mut fake {
        amount.0 += 1;
    }
    reject(&j, fake);
    let mut wrong = refund();
    if let Event::Deliver { request, .. } = &mut wrong {
        *request = "42".into();
    }
    reject(&j, wrong);
    let loss = Event::DeliveryLost {
        id: "in".into(),
        request: "41".into(),
        receipt: receipt(5),
        wallet: delta(500 * SCALE, 500 * SCALE),
    };
    let mut failed = j.clone();
    failed.events.push(loss.clone());
    assert_eq!(rows(&failed)["lost"], 300 * SCALE);
    assert_eq!(rows(&failed)["available"], 500 * SCALE);
    reject(&failed, refund());
    j.events.push(refund());
    assert_eq!(rows(&j)["available"], 800 * SCALE);
    reject(&j, refund());
    reject(&j, loss);
}

#[test]
fn core_status_does_not_release_funds_until_delivery() {
    let mut j = outbound();
    let net = 1200 * SCALE - 1;
    let delivered = Event::Deliver {
        id: "out".into(),
        request: "42".into(),
        receipt: receipt(9),
        amount: Units(net),
        wallet: delta(800 * SCALE, 2000 * SCALE - 1),
    };
    reject(&j, delivered.clone());
    reject(&j, result(0, 0, Outcome::Executed));
    let mut failed = j.clone();
    failed.events.push(result(0, 0, Outcome::RejectedFinal));
    assert_eq!(rows(&failed)["core"], 1200 * SCALE);
    reject(&failed, delivered.clone());
    j.events.push(result(net, 1, Outcome::Executed));
    let r = rows(&j);
    assert_eq!(
        (r["available"], r["core"], r["return:out"], r["fees"]),
        (800 * SCALE, 0, net, 1)
    );
    j.events.push(delivered.clone());
    assert_eq!(rows(&j)["available"], 2000 * SCALE - 1);
    reject(&j, delivered);
}

#[test]
fn request_ids_and_observation_order_are_bound() {
    let mut j = outbound();
    let mut q = j.events.pop().unwrap();
    if let Event::Queue { request, .. } = &mut q {
        *request = "41".into();
    }
    reject(&j, q);
    let mut j = partial();
    let mut result = j.events.pop().unwrap();
    if let Event::CoreResult { block, .. } = &mut result {
        *block = 3;
    }
    reject(&j, result);
    reject(&j, refund());
    j.events.swap(1, 2);
    assert!(simulate(&j).is_err());
}

#[test]
fn exit_only_once_to_specified_payee() {
    let mut j = journal(vec![fund(20), reserve("exit", Action::Payout, 12, 2)]);
    let pay = |addr: &str| Event::Paid {
        id: "exit".into(),
        receipt: receipt(3),
        recipient: addr.into(),
        amount: Units(12),
        wallet: delta(20, 8),
    };
    reject(&j, pay(ACCOUNT));
    j.events.push(pay(PAYEE));
    assert_eq!(rows(&j)["paid"], 12);
    reject(&j, pay(PAYEE));
}

#[test]
fn pinned_replay_authenticates_history_beyond_rows() {
    let j = partial();
    let mut snapshot = simulate(&j).unwrap();
    let pin = snapshot.commitment.clone();
    let encoded = serde_json::to_vec(&j).unwrap();
    let mut restored: Journal = serde_json::from_slice(&encoded).unwrap();
    verify(&restored, &snapshot, &pin).unwrap();
    if let Event::Reserve { permit, .. } = &mut restored.events[1] {
        permit.deadline += 1;
    }
    let other = simulate(&restored).unwrap();
    assert_eq!(other.proof.root, snapshot.proof.root);
    assert!(verify(&restored, &other, &pin).is_err());
    snapshot.proof.rows[0].1 = "999".into();
    assert!(verify(&j, &snapshot, &pin).is_err());
    let mut v = serde_json::from_slice::<Value>(&encoded).unwrap();
    v["events"][0]["verified"] = json!(true);
    assert!(serde_json::from_value::<Journal>(v).is_err());
}

#[test]
fn single_leg_stress_and_local_floor_do_not_net_unverified_profit() {
    let good = Exposure {
        unit: Unit::HlCross,
        equity: 2000,
        maintenance: 100,
        verified: true,
        fresh: true,
        unresolved: false,
        stress: Some((100, 100)),
    };
    let mut danger = Exposure {
        unit: Unit::LighterCross,
        equity: 99,
        ..good
    };
    let a = assess(&[good, danger]);
    assert_eq!(
        (a.shortfall, a.reduce_first, a.cancel_increases),
        (1, Some(1), true)
    );
    danger.equity = 149;
    assert!(assess(&[good, danger]).cancel_increases);
    danger.equity = 150;
    assert!(!assess(&[good, danger]).cancel_increases);
    danger.stress = Some((99, 100));
    assert!(assess(&[good, danger]).cancel_increases);
    danger.fresh = false;
    assert_eq!(assess(&[good, danger]).shortfall, 100);
    danger.equity = -7;
    assert_eq!(assess(&[good, danger]).shortfall, 107);
    assert!(
        assess(&[Exposure {
            unresolved: true,
            ..good
        }])
        .cancel_increases
    );
    assert!(
        assess(&[Exposure {
            unit: Unit::Isolated(Venue::Hl, 1),
            ..good
        }])
        .cancel_increases
    );
    assert!(assess(&[]).cancel_increases);
}

#[test]
fn delivery_hash_cannot_be_reassigned_even_for_equal_amounts() {
    let j = partial();
    let mut wrong = refund();
    if let Event::Deliver { receipt: r, .. } = &mut wrong {
        *r = receipt(6);
    }
    reject(&j, wrong);
    reject(
        &j,
        Event::SimulateFunding {
            receipt: receipt(5),
            amount: Units(1),
            wallet: delta(500 * SCALE, 500 * SCALE + 1),
        },
    );
    let mut j = outbound();
    for hash in [None, Some(receipt(5).tx), Some(receipt(7).tx)] {
        let mut debit = result(1200 * SCALE, 0, Outcome::Executed);
        if let Event::CoreResult { scheduled_tx, .. } = &mut debit {
            *scheduled_tx = hash;
        }
        reject(&j, debit);
    }
    reject(&j, result(1200 * SCALE - 2, 2, Outcome::Executed));
    let mut q = j.events.pop().unwrap();
    if let Event::Queue { request, .. } = &mut q {
        *request = "042".into();
    }
    reject(&j, q);
}

#[test]
fn all_small_partial_acceptances_conserve_and_refund_only_the_remainder() {
    for n in 1..=16 {
        for accepted in 0..=n {
            let mut j = journal(vec![
                fund(n),
                reserve("in", Action::ToCore, n, 2),
                Event::Queue {
                    id: "in".into(),
                    request: "7".into(),
                    receipt: receipt(3),
                    wallet: delta(n, 0),
                },
                Event::CoreResult {
                    id: "in".into(),
                    request: "7".into(),
                    block: 4,
                    outcome: Outcome::Executed,
                    accepted: Units(accepted),
                    fee: Units(0),
                    core: delta(0, accepted),
                    scheduled_tx: (accepted < n).then(|| receipt(5).tx),
                },
            ]);
            let r = rows(&j);
            assert_eq!(r["core"], accepted);
            assert_eq!(r["available"], 0);
            if accepted < n {
                assert_eq!(r["refund:in"], n - accepted);
                j.events.push(Event::Deliver {
                    id: "in".into(),
                    request: "7".into(),
                    receipt: receipt(5),
                    amount: Units(n - accepted),
                    wallet: delta(0, n - accepted),
                });
            }
            assert_eq!(rows(&j)["available"], n - accepted);
        }
    }
}
