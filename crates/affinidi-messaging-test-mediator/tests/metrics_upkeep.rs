//! The metrics upkeep task runs in a started mediator.
//!
//! A process of its own: the metrics recorder is installed once per process,
//! and only the mediator that installs it runs the task.

use affinidi_messaging_test_mediator::TestMediator;
use serde_json::Value;

#[tokio::test(flavor = "multi_thread")]
async fn a_started_mediator_keeps_its_metrics_up() {
    let mediator = TestMediator::spawn().await.expect("spawn mediator");
    let ready: Value = reqwest::get(format!("{}readyz", mediator.endpoint()))
        .await
        .expect("GET readyz")
        .json()
        .await
        .expect("a JSON body");
    let task = ready["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|c| c["name"] == "metrics_upkeep")
        .unwrap_or_else(|| panic!("no upkeep task in {ready}"));
    assert_eq!(task["has_error"], false, "{task}");
    assert_eq!(task["restarts"], 0, "{task}");
}
