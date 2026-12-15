//! Batch plans: many changes over one connection, each reported on its own.

use serde::{Deserialize, Serialize};

use crate::cache::CachedStore;
use crate::config::{Access, AccountConfig, Config};
use crate::error::Error;
use crate::service::{self, ActionReport, ForwardJob};
use crate::store::{MailSender, MailStore};
use crate::types::{EmailAddress, Expect, MailboxName, MessageId, Uid};

/// A batch of changes for one account.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// Account name from the configuration.
    pub account: String,
    /// Default folder of the mails in this plan.
    #[serde(default = "default_folder")]
    pub folder: MailboxName,
    /// Only check, change nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// The changes, executed in order.
    pub ops: Vec<PlanOp>,
}

fn default_folder() -> MailboxName {
    MailboxName::inbox()
}

/// One change in a [`Plan`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlanOp {
    /// Move a mail, optionally marking it read first.
    Move {
        /// UID in the folder.
        uid: Uid,
        /// `Message-ID` or mail reference.
        expect: String,
        /// Target folder.
        to: MailboxName,
        /// Mark as read before moving.
        #[serde(default)]
        mark_read: bool,
        /// Folder of the mail, if not the plan default.
        #[serde(default)]
        folder: Option<MailboxName>,
    },
    /// Mark a mail as read.
    MarkRead {
        /// UID in the folder.
        uid: Uid,
        /// `Message-ID` or mail reference.
        expect: String,
        /// Folder of the mail, if not the plan default.
        #[serde(default)]
        folder: Option<MailboxName>,
    },
    /// Forward a mail to an allowed recipient.
    Forward {
        /// UID in the folder.
        uid: Uid,
        /// `Message-ID` or mail reference.
        expect: String,
        /// Recipient.
        to: EmailAddress,
        /// Optional note.
        #[serde(default)]
        note: Option<String>,
        /// Folder of the mail, if not the plan default.
        #[serde(default)]
        folder: Option<MailboxName>,
    },
    /// Create a folder.
    CreateFolder {
        /// Folder name.
        name: MailboxName,
    },
}

/// Result of one operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpResult {
    /// Position in the plan, starting at 0.
    pub index: usize,
    /// The operation succeeded.
    pub ok: bool,
    /// Report on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<ActionReport>,
    /// Error message on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of a whole plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanResult {
    /// Per-operation results.
    pub results: Vec<OpResult>,
    /// Number of failed operations.
    pub failed: usize,
}

impl PlanOp {
    /// The access level this operation needs.
    #[must_use]
    pub fn required_access(&self) -> Access {
        match self {
            Self::MarkRead { .. } => Access::Flag,
            Self::Move { .. } | Self::CreateFolder { .. } => Access::Organize,
            Self::Forward { .. } => Access::Send,
        }
    }
}

impl Plan {
    /// Parses a plan from JSON.
    ///
    /// # Errors
    /// Returns [`Error::InvalidInput`] for malformed JSON.
    pub fn parse(json: &str) -> Result<Self, Error> {
        serde_json::from_str(json).map_err(|e| Error::InvalidInput(format!("plan: {e}")))
    }
}

/// Number of consecutive moves that are carried out together.
pub const MOVE_BATCH: usize = 200;

/// Runs a plan. Each operation is independent; a failure does not stop the rest.
///
/// Consecutive moves from the same folder to the same target (with the same
/// `mark_read`) are carried out together, up to [`MOVE_BATCH`] at a time, with
/// one command per step for all of them; each still gets its own result.
pub fn run(
    plan: &Plan,
    account: &AccountConfig,
    config: &Config,
    store: &mut dyn MailStore,
    sender: &mut dyn MailSender,
    new_message_id: &mut dyn FnMut() -> Result<MessageId, Error>,
) -> PlanResult {
    // One folder listing and capability check for the whole plan.
    let mut store = CachedStore::new(store);
    let mut results: Vec<OpResult> = Vec::with_capacity(plan.ops.len());
    let mut batch: Vec<(usize, Uid, Expect)> = Vec::new();
    let mut batch_key: Option<MoveKey<'_>> = None;
    for (index, op) in plan.ops.iter().enumerate() {
        let key = move_key(plan, op);
        // A repeated UID starts a new batch, so it sees the earlier move.
        let repeated =
            matches!(op, PlanOp::Move { uid, .. } if batch.iter().any(|(_, u, _)| u == uid));
        if batch_key.is_some() && (key != batch_key || batch.len() >= MOVE_BATCH || repeated) {
            flush(plan, &mut store, &mut batch, &mut batch_key, &mut results);
        }
        if let (Some(k), PlanOp::Move { uid, expect, .. }) = (&key, op) {
            let checked = account
                .access
                .require(&account.name, op.required_access())
                .and_then(|()| Expect::parse(expect));
            match checked {
                Ok(expect) => {
                    batch.push((index, *uid, expect));
                    batch_key = Some(k.clone());
                }
                Err(e) => results.push(failure(index, &e)),
            }
            continue;
        }
        let outcome = run_op(
            plan,
            op,
            account,
            config,
            &mut store,
            sender,
            new_message_id,
        );
        // A dry run creates nothing, but later operations of the same plan
        // may use the folder (`create_folder X`, then `move` into X).
        if let (true, Ok(_), PlanOp::CreateFolder { name }) = (plan.dry_run, &outcome, op) {
            store.assume_folder(name);
        }
        results.push(match outcome {
            Ok(report) => success(index, report),
            Err(e) => failure(index, &e),
        });
    }
    flush(plan, &mut store, &mut batch, &mut batch_key, &mut results);
    results.sort_by_key(|r| r.index);
    let failed = results.iter().filter(|r| !r.ok).count();
    PlanResult { results, failed }
}

/// What consecutive moves must share to be carried out together.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MoveKey<'a> {
    folder: &'a MailboxName,
    to: &'a MailboxName,
    mark_read: bool,
}

fn move_key<'a>(plan: &'a Plan, op: &'a PlanOp) -> Option<MoveKey<'a>> {
    match op {
        PlanOp::Move {
            to,
            mark_read,
            folder,
            ..
        } => Some(MoveKey {
            folder: folder.as_ref().unwrap_or(&plan.folder),
            to,
            mark_read: *mark_read,
        }),
        PlanOp::MarkRead { .. } | PlanOp::Forward { .. } | PlanOp::CreateFolder { .. } => None,
    }
}

/// Carries out the collected moves and records one result for each. A key
/// is only set while moves are collected.
fn flush(
    plan: &Plan,
    store: &mut dyn MailStore,
    batch: &mut Vec<(usize, Uid, Expect)>,
    key: &mut Option<MoveKey<'_>>,
    results: &mut Vec<OpResult>,
) {
    let Some(key) = key.take() else {
        return;
    };
    let items: Vec<(Uid, Expect)> = batch.iter().map(|(_, uid, e)| (*uid, e.clone())).collect();
    let outcomes = service::move_mails(
        store,
        key.folder,
        &items,
        key.to,
        key.mark_read,
        plan.dry_run,
    );
    for ((index, _, _), outcome) in batch.drain(..).zip(outcomes) {
        results.push(match outcome {
            Ok(report) => success(index, report),
            Err(e) => failure(index, &e),
        });
    }
}

fn success(index: usize, report: ActionReport) -> OpResult {
    OpResult {
        index,
        ok: true,
        report: Some(report),
        error: None,
    }
}

fn failure(index: usize, error: &Error) -> OpResult {
    OpResult {
        index,
        ok: false,
        report: None,
        error: Some(error.to_string()),
    }
}

fn run_op(
    plan: &Plan,
    op: &PlanOp,
    account: &AccountConfig,
    config: &Config,
    store: &mut dyn MailStore,
    sender: &mut dyn MailSender,
    new_message_id: &mut dyn FnMut() -> Result<MessageId, Error>,
) -> Result<ActionReport, Error> {
    account
        .access
        .require(&account.name, op.required_access())?;
    match op {
        // `run` carries moves out in batches; a single one is a batch of one.
        PlanOp::Move {
            uid,
            expect,
            to,
            mark_read,
            folder,
        } => service::move_mails(
            store,
            folder.as_ref().unwrap_or(&plan.folder),
            &[(*uid, Expect::parse(expect)?)],
            to,
            *mark_read,
            plan.dry_run,
        )
        .into_iter()
        .next()
        .unwrap_or(Err(Error::NotFound(uid.get()))),
        PlanOp::MarkRead {
            uid,
            expect,
            folder,
        } => service::mark_read(
            store,
            folder.as_ref().unwrap_or(&plan.folder),
            *uid,
            &Expect::parse(expect)?,
            plan.dry_run,
        ),
        PlanOp::Forward {
            uid,
            expect,
            to,
            note,
            folder,
        } => {
            let expect = Expect::parse(expect)?;
            let id = new_message_id()?;
            service::forward(
                store,
                sender,
                config,
                &ForwardJob {
                    folder: folder.as_ref().unwrap_or(&plan.folder),
                    uid: *uid,
                    expect: &expect,
                    to,
                    from: &account.address,
                    sent_folder: account.sent_copy_folder(),
                    new_message_id: &id,
                    note: note.as_deref(),
                    dry_run: plan.dry_run,
                },
            )
        }
        PlanOp::CreateFolder { name } => service::create_folder(store, name, plan.dry_run),
    }
}

#[cfg(test)]
#[path = "tests/plan.rs"]
mod tests;
