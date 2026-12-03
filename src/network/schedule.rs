//! Schedule rules: a VM suspended or deleted when its clock says.

use std::{
    collections::HashMap,
    time::{Duration, SystemTime},
};

use axum::extract::{Path, State};

use super::spec::ScheduleAction;
use crate::{api::handlers::AppState, store::VmState};

const TICK: Duration = Duration::from_secs(1);

pub fn spawn(app: &AppState) {
    let app = app.clone();
    tokio::spawn(async move {
        app.control_plane.ready().await;
        let mut running_since = HashMap::new();
        let mut ticker = tokio::time::interval(TICK);
        loop {
            ticker.tick().await;
            tick(&app, &mut running_since).await;
        }
    });
}

/// Fires every rule that is due and has not fired at the time it is due.
/// `running_since` is when each VM was last seen to start running.
async fn tick(app: &AppState, running_since: &mut HashMap<String, SystemTime>) {
    let now = SystemTime::now();
    for vm in app.store.all().await {
        if vm.state == VmState::Running {
            running_since.entry(vm.vm_id).or_insert(now);
        } else {
            running_since.remove(&vm.vm_id);
        }
    }
    for (vm_id, rules) in app.networks.scheduled().await {
        let Some(vm) = app.store.get(&vm_id).await else {
            continue;
        };
        for rule in rules {
            let Some(due) = rule.due(vm.created_at, running_since.get(&vm_id).copied()) else {
                continue;
            };
            if due > now || app.networks.fired(&vm_id, &rule.id).await == Some(due) {
                continue;
            }
            let done = match rule.action {
                ScheduleAction::Suspend => suspend(app, &vm_id).await,
                ScheduleAction::Delete => delete(app, &vm_id).await,
            };
            if done {
                app.networks.mark_fired(&vm_id, &rule.id, due).await;
            }
            if rule.action == ScheduleAction::Delete && done {
                break;
            }
        }
    }
}

/// Suspends the VM if it runs; a VM with a run in flight is suspended once
/// the run ends. Whether the rule is done.
async fn suspend(app: &AppState, vm_id: &str) -> bool {
    let _gate = app.lifecycle_gate.read().await;
    let Some(held) = crate::api::handlers::try_lock_vm(app, vm_id) else {
        return false;
    };
    let Some(current) = app.store.get(vm_id).await else {
        return true;
    };
    if current.state != VmState::Running {
        return true;
    }
    crate::lifecycle::suspend_vm(app, &current, "schedule", Some(held)).await;
    app.store
        .get(vm_id)
        .await
        .map_or(true, |vm| vm.state != VmState::Running)
}

async fn delete(app: &AppState, vm_id: &str) -> bool {
    match crate::api::handlers::delete_vm(State(app.clone()), Path(vm_id.to_owned())).await {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(vm_id, err = ?error, "a scheduled deletion failed; retrying");
            false
        }
    }
}
