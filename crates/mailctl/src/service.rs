//! All decisions: listing, verifying and changing mail. Works on the traits from
//! [`crate::store`] only.

use std::collections::HashMap;

use serde::Serialize;

use crate::config::Config;
use crate::error::Error;
use crate::forward::{self, ForwardRequest};
use crate::model::{self, MailDetail, MailSummary};
use crate::store::{
    FLAG_DELETED, FLAG_FORWARDED, FLAG_SEEN, FolderInfo, MailSender, MailStore, MoveSupport,
    RawHeader, has_flag,
};
use crate::types::{EmailAddress, Expect, MailboxName, MessageId, Uid};

/// Result of a changing command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionReport {
    /// What was done: `mark_read`, `move`, `forward` or `create_folder`.
    pub op: &'static str,
    /// The mail concerned, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mail: Option<MailSummary>,
    /// Target folder or recipient.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Nothing was changed because of `--dry-run`.
    pub dry_run: bool,
    /// The change was made and confirmed by reading it back from the server.
    /// `false` after a live move of a mail without `Message-ID`: it left the
    /// source folder, but cannot be identified in the target.
    pub confirmed: bool,
}

/// Lists folders.
///
/// # Errors
/// Server errors.
pub fn folders(store: &mut dyn MailStore) -> Result<Vec<FolderInfo>, Error> {
    store.folders()
}

/// Number of mails whose headers are fetched per IMAP request.
pub const FETCH_CHUNK: usize = 500;

/// Lists up to `limit` mails of a folder, newest (highest UID) first,
/// optionally only below the UID `before` for paging.
///
/// # Errors
/// Server errors.
pub fn list(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    limit: usize,
    before: Option<Uid>,
) -> Result<Vec<MailSummary>, Error> {
    let mut all = Vec::new();
    list_each(store, folder, limit, before, FETCH_CHUNK, &mut |mail| {
        all.push(mail);
        Ok(())
    })?;
    Ok(all)
}

/// Like [`list`], but fetches headers in chunks of `chunk` mails and hands each
/// mail to `on_mail` as soon as its chunk arrived, newest first. Returns the
/// number of mails delivered.
///
/// # Errors
/// Server errors and errors returned by `on_mail`.
pub fn list_each(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    limit: usize,
    before: Option<Uid>,
    chunk: usize,
    on_mail: &mut dyn FnMut(MailSummary) -> Result<(), Error>,
) -> Result<usize, Error> {
    // EXAMINE: reading must not clear `\Recent` for other clients.
    store.select_read_only(folder)?;
    let mut uids: Vec<Uid> = store
        .uids()?
        .into_iter()
        .filter(|uid| before.is_none_or(|b| *uid < b))
        .collect();
    uids.sort_unstable_by_key(|u| std::cmp::Reverse(*u));
    uids.truncate(limit);
    let mut delivered = 0_usize;
    for part in uids.chunks(chunk.max(1)) {
        let mut summaries: Vec<MailSummary> = store
            .headers(part)?
            .iter()
            .map(model::summary_from_header)
            .collect();
        summaries.sort_unstable_by_key(|s| std::cmp::Reverse(s.uid));
        for mail in summaries {
            on_mail(mail)?;
            delivered = delivered.saturating_add(1);
        }
    }
    Ok(delivered)
}

fn header_of(store: &mut dyn MailStore, uid: Uid) -> Result<RawHeader, Error> {
    store
        .headers(&[uid])?
        .into_iter()
        .find(|h| h.uid == uid)
        .ok_or(Error::NotFound(uid.get()))
}

/// Opens `folder` for a change: read-write, or with EXAMINE for a dry run, so
/// a preview does not clear `\Recent` for other clients.
fn open(store: &mut dyn MailStore, folder: &MailboxName, dry_run: bool) -> Result<(), Error> {
    if dry_run {
        store.select_read_only(folder)
    } else {
        store.select(folder)
    }
}

/// Checks that the mail at `uid` in the selected folder is the expected one.
fn verify(store: &mut dyn MailStore, uid: Uid, expect: &Expect) -> Result<MailSummary, Error> {
    identify(&header_of(store, uid)?, expect)
}

/// Checks that `header` belongs to the expected mail.
fn identify(header: &RawHeader, expect: &Expect) -> Result<MailSummary, Error> {
    let summary = model::summary_from_header(header);
    let matches = match expect {
        Expect::MessageId(id) => summary.message_id.as_ref() == Some(id),
        Expect::Ref(r) => &summary.mail_ref == r,
    };
    if matches {
        Ok(summary)
    } else {
        // `found` is the same kind of value as `expected`, so a wrong UID and
        // a stale reference can be told apart without another lookup.
        let (expected, found) = match expect {
            Expect::MessageId(id) => (
                id.to_string(),
                summary
                    .message_id
                    .as_ref()
                    .map_or_else(|| "no Message-ID".to_owned(), ToString::to_string),
            ),
            Expect::Ref(r) => (r.to_string(), summary.mail_ref.to_string()),
        };
        Err(Error::MessageIdMismatch {
            uid: header.uid.get(),
            expected,
            found,
        })
    }
}

/// Shows one mail, optionally checking its identity first.
///
/// # Errors
/// [`Error::NotFound`], [`Error::MessageIdMismatch`] or server errors.
pub fn show(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    uid: Uid,
    expect: Option<&Expect>,
    max_chars: usize,
) -> Result<MailDetail, Error> {
    store.select_read_only(folder)?;
    if let Some(expect) = expect {
        verify(store, uid, expect)?;
    }
    let raw = store.message(uid)?.ok_or(Error::NotFound(uid.get()))?;
    Ok(model::detail_from_message(&raw, max_chars))
}

/// The attachments of one mail with their content, optionally checking its
/// identity first. Reads only: the folder is opened with `EXAMINE` and the
/// mail is fetched without setting `\Seen`.
///
/// # Errors
/// [`Error::NotFound`], [`Error::MessageIdMismatch`] or server errors.
pub fn attachments(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    uid: Uid,
    expect: Option<&Expect>,
) -> Result<(MailSummary, Vec<model::AttachmentData>), Error> {
    store.select_read_only(folder)?;
    if let Some(expect) = expect {
        verify(store, uid, expect)?;
    }
    let raw = store.message(uid)?.ok_or(Error::NotFound(uid.get()))?;
    let summary = model::detail_from_message(&raw, 0).summary;
    Ok((summary, model::attachments_of(&raw)))
}

/// Marks a mail as read.
///
/// # Errors
/// [`Error::NotFound`], [`Error::MessageIdMismatch`], [`Error::NotConfirmed`] or server errors.
pub fn mark_read(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    uid: Uid,
    expect: &Expect,
    dry_run: bool,
) -> Result<ActionReport, Error> {
    open(store, folder, dry_run)?;
    let mail = verify(store, uid, expect)?;
    let mut confirmed = false;
    if !dry_run {
        store.add_flags(&[uid], &[FLAG_SEEN])?;
        if !has_flag(&header_of(store, uid)?.flags, FLAG_SEEN) {
            return Err(Error::NotConfirmed(format!("\\Seen not set on UID {uid}")));
        }
        confirmed = true;
    }
    Ok(ActionReport {
        op: "mark_read",
        mail: Some(mail),
        target: None,
        dry_run,
        confirmed,
    })
}

fn require_folder(store: &mut dyn MailStore, name: &MailboxName) -> Result<(), Error> {
    let exists = store
        .folders()?
        .iter()
        .any(|f| &f.name == name && f.selectable);
    if exists {
        Ok(())
    } else {
        Err(Error::FolderMissing(name.to_string()))
    }
}

/// Checks that `folder` holds a mail whose `Message-ID` is exactly `id` (the
/// server's header search only matches substrings), with `required_flag` set
/// on the newest such mail.
fn confirm_in_folder(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    id: &MessageId,
    required_flag: Option<&str>,
) -> Result<(), Error> {
    let Some(header) = newest_with_id(store, folder, id)? else {
        return Err(Error::NotConfirmed(format!("{id} not found in {folder}")));
    };
    if let Some(flag) = required_flag
        && !has_flag(&header.flags, flag)
    {
        return Err(Error::NotConfirmed(format!(
            "{flag} not set on {id} in {folder}"
        )));
    }
    Ok(())
}

/// Selects `folder` and returns the newest mail whose `Message-ID` is exactly
/// `id` (the server's header search only matches substrings).
fn newest_with_id(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    id: &MessageId,
) -> Result<Option<RawHeader>, Error> {
    store.select(folder)?;
    let candidates = store.find_message_id(id)?;
    Ok(store
        .headers(&candidates)?
        .into_iter()
        .filter(|h| model::summary_from_header(h).message_id.as_ref() == Some(id))
        .max_by_key(|h| h.uid))
}

/// Selects `folder` and returns its highest UID, if it holds any mail.
fn newest_uid(store: &mut dyn MailStore, folder: &MailboxName) -> Result<Option<Uid>, Error> {
    store.select(folder)?;
    Ok(store.uids()?.into_iter().max())
}

/// Selects `folder` and returns the newest mail above `after` whose
/// `Message-ID` is exactly `id`. Reads the headers of those mails instead of
/// using the server's header search.
fn newest_with_id_above(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    id: &MessageId,
    after: Option<Uid>,
) -> Result<Option<RawHeader>, Error> {
    store.select(folder)?;
    let newer: Vec<Uid> = store
        .uids()?
        .into_iter()
        .filter(|&u| Some(u) > after)
        .collect();
    Ok(store
        .headers(&newer)?
        .into_iter()
        .filter(|h| model::summary_from_header(h).message_id.as_ref() == Some(id))
        .max_by_key(|h| h.uid))
}

/// Moves a mail to another folder of the same account, optionally marking it read first.
///
/// Servers without `MOVE` get a copy, which is confirmed in the target before
/// the original is marked `\Deleted` and removed: with `UIDPLUS` exactly this
/// mail (`UID EXPUNGE`), otherwise with a plain `EXPUNGE` only when no other
/// mail in the folder is marked.
///
/// # Errors
/// [`Error::FolderMissing`], [`Error::MoveUnsupported`],
/// [`Error::OthersMarkedDeleted`], [`Error::NotFound`],
/// [`Error::MessageIdMismatch`], [`Error::NotConfirmed`], [`Error::Partial`]
/// or server errors.
pub fn move_mail(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    uid: Uid,
    expect: &Expect,
    target: &MailboxName,
    mark_read_first: bool,
    dry_run: bool,
) -> Result<ActionReport, Error> {
    require_folder(store, target)?;
    let support = store.move_support()?;
    open(store, folder, dry_run)?;
    let mail = verify(store, uid, expect)?;
    // Without MOVE the copy is identified by Message-ID.
    let copy_id = match support {
        MoveSupport::Move => None,
        _ => Some(check_copy_fallback(
            store,
            folder,
            uid,
            mail.message_id.as_ref(),
            support,
        )?),
    };
    let mut confirmed = false;
    if !dry_run {
        if mark_read_first {
            store.add_flags(&[uid], &[FLAG_SEEN])?;
        }
        match copy_id {
            None => store.move_to(&[uid], target)?,
            Some(id) => {
                let flag = mark_read_first.then_some(FLAG_SEEN);
                move_by_copy(store, folder, uid, id, target, flag, support)?;
            }
        }
        // The source folder is selected again after the move.
        if !store.headers(&[uid])?.is_empty() {
            return Err(Error::NotConfirmed(format!("UID {uid} still in {folder}")));
        }
        if copy_id.is_some() {
            // The copy was confirmed by its new UID before the original was
            // removed; servers without MOVE (iCloud) may not answer a header
            // search, so it is not looked up again.
            confirmed = true;
        } else if let Some(id) = &mail.message_id {
            // Without a Message-ID the mail cannot be found again in the
            // target: it left the source, but that is not confirmed as filed.
            let flag = mark_read_first.then_some(FLAG_SEEN);
            confirm_in_folder(store, target, id, flag)?;
            confirmed = true;
        }
    }
    Ok(ActionReport {
        op: "move",
        mail: Some(mail),
        target: Some(target.to_string()),
        dry_run,
        confirmed,
    })
}

/// Whether a mail can be moved without `MOVE`: its copy must be identifiable
/// by `Message-ID`, and without `UIDPLUS` no other mail in the folder may be
/// marked `\Deleted`, because a plain `EXPUNGE` would remove it too. The
/// mail's own mark, left by an interrupted attempt, does not count.
fn check_copy_fallback<'a>(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    uid: Uid,
    id: Option<&'a MessageId>,
    support: MoveSupport,
) -> Result<&'a MessageId, Error> {
    let id = id.ok_or(Error::MoveUnsupported)?;
    if support == MoveSupport::CopyExpunge {
        let count = store
            .deleted_uids()?
            .into_iter()
            .filter(|&d| d != uid)
            .count();
        if count > 0 {
            return Err(Error::OthersMarkedDeleted {
                folder: folder.to_string(),
                count,
            });
        }
    }
    Ok(id)
}

/// Moves a mail on a server without `MOVE`. The original is only removed once
/// its own copy is confirmed in the target: a mail with this `Message-ID`
/// above every UID the target had before the copy. An existing one is never
/// taken as the copy, because two different mails can share a `Message-ID` (a
/// CC to oneself and the list copy); a retry after an interruption leaves a
/// duplicate instead. The copy is found by UID, not by the server's header
/// search, which some servers without `MOVE` (iCloud) never match.
fn move_by_copy(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    uid: Uid,
    id: &MessageId,
    target: &MailboxName,
    flag: Option<&str>,
    support: MoveSupport,
) -> Result<(), Error> {
    // UIDs only grow within a folder, so the copy is above everything before.
    let before = newest_uid(store, target)?;
    store.select(folder)?;
    store.copy_to(&[uid], target)?;
    let Some(copy) = newest_with_id_above(store, target, id, before)? else {
        return Err(Error::NotConfirmed(format!(
            "no new copy of {id} in {target}"
        )));
    };
    if let Some(flag) = flag
        && !has_flag(&copy.flags, flag)
    {
        return Err(Error::NotConfirmed(format!(
            "{flag} not set on the copy of {id} in {target}"
        )));
    }
    store.select(folder)?;
    store.add_flags(&[uid], &[FLAG_DELETED])?;
    if support == MoveSupport::CopyUidExpunge {
        return store.expunge_uids(&[uid]);
    }
    // Checked before the copy; checked again right before EXPUNGE in case
    // another client marked a mail in between.
    let deleted = store.deleted_uids()?;
    if deleted != [uid] {
        store.remove_flags(&[uid], &[FLAG_DELETED])?;
        return Err(Error::Partial(format!(
            "copied to {target}, but the original stays in {folder}: another mail there was marked deleted meanwhile, so EXPUNGE would remove it too"
        )));
    }
    store.expunge_all_deleted()
}

/// Moves several mails from `folder` to `target` with one command per step
/// instead of one round of commands per mail, optionally marking them read
/// first. The checks are those of [`move_mail`], made for the whole batch:
/// every mail is identified before anything changes, a copy is only taken as
/// filed when it arrived in the target as a new mail with the same
/// `Message-ID` (and `\Seen` when asked), and an original is only removed
/// once its own copy is there. Mails whose check fails stay where they are
/// and get their own error; the others are moved.
///
/// The result has one entry per item, in order. A server error or a check
/// that concerns the whole folder (another mail marked `\Deleted` on a
/// server that can only `EXPUNGE` everything) fails every item.
pub fn move_mails(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    items: &[(Uid, Expect)],
    target: &MailboxName,
    mark_read_first: bool,
    dry_run: bool,
) -> Vec<Result<ActionReport, Error>> {
    move_batch(store, folder, items, target, mark_read_first, dry_run)
        .unwrap_or_else(|e| items.iter().map(|_| Err(e.clone())).collect())
}

/// The state of one mail of a batch move.
enum Step {
    /// Identified and still to be moved.
    Ready(MailSummary),
    /// Failed; nothing was changed for this mail.
    Failed(Error),
    /// Done; the report says whether the move is confirmed.
    Done(ActionReport),
}

fn move_batch(
    store: &mut dyn MailStore,
    folder: &MailboxName,
    items: &[(Uid, Expect)],
    target: &MailboxName,
    mark_read_first: bool,
    dry_run: bool,
) -> Result<Vec<Result<ActionReport, Error>>, Error> {
    require_folder(store, target)?;
    let support = store.move_support()?;
    // UIDs only grow within a folder: what arrives above this is new.
    let before = if dry_run {
        None
    } else {
        newest_uid(store, target)?
    };
    open(store, folder, dry_run)?;
    let uids: Vec<Uid> = items.iter().map(|(uid, _)| *uid).collect();
    let mut headers = HashMap::new();
    for part in uids.chunks(FETCH_CHUNK) {
        headers.extend(store.headers(part)?.into_iter().map(|h| (h.uid, h)));
    }
    let mut seen = Vec::with_capacity(items.len());
    let mut steps: Vec<Step> = Vec::with_capacity(items.len());
    for (uid, expect) in items {
        // A second move of the same UID would act on a mail the first one
        // already moved; `plan::run` starts a new batch instead.
        let checked = if seen.contains(uid) {
            Err(Error::InvalidInput(format!(
                "UID {uid} appears twice in one batch"
            )))
        } else {
            seen.push(*uid);
            headers
                .get(uid)
                .ok_or(Error::NotFound(uid.get()))
                .and_then(|h| check_movable(h, expect, support))
        };
        steps.push(checked.map_or_else(Step::Failed, Step::Ready));
    }
    let ready: Vec<Uid> = ready_uids(&steps);
    if support == MoveSupport::CopyExpunge && !ready.is_empty() {
        // A plain EXPUNGE would remove every marked mail. None of ours is
        // marked (see `check_movable`), so every marked one is another's.
        let count = store.deleted_uids()?.len();
        if count > 0 {
            return Err(Error::OthersMarkedDeleted {
                folder: folder.to_string(),
                count,
            });
        }
    }
    if !dry_run && !ready.is_empty() {
        move_ready(
            store,
            &mut steps,
            &ready,
            &Batch {
                folder,
                target,
                support,
                before,
                mark_read_first,
            },
        )?;
    }
    Ok(steps
        .into_iter()
        .map(|step| match step {
            Step::Ready(mail) => Ok(ActionReport {
                op: "move",
                mail: Some(mail),
                target: Some(target.to_string()),
                dry_run,
                confirmed: false,
            }),
            Step::Failed(e) => Err(e),
            Step::Done(report) => Ok(report),
        })
        .collect())
}

/// Whether the mail behind `header` is the expected one and can be moved in
/// a batch. A mail already marked `\Deleted` is refused: its copy would carry
/// the mark, and the next `EXPUNGE` in the target could remove it. Without
/// `MOVE` the copy is identified by `Message-ID`, so a mail needs one.
fn check_movable(
    header: &RawHeader,
    expect: &Expect,
    support: MoveSupport,
) -> Result<MailSummary, Error> {
    let mail = identify(header, expect)?;
    if has_flag(&header.flags, FLAG_DELETED) {
        return Err(Error::MarkedDeleted(header.uid.get()));
    }
    if support != MoveSupport::Move && mail.message_id.is_none() {
        return Err(Error::MoveUnsupported);
    }
    Ok(mail)
}

/// UIDs of the mails still to be moved.
fn ready_uids(steps: &[Step]) -> Vec<Uid> {
    steps
        .iter()
        .filter_map(|step| match step {
            Step::Ready(mail) => Some(mail.uid),
            Step::Failed(_) | Step::Done(_) => None,
        })
        .collect()
}

/// Where a batch goes and how.
struct Batch<'a> {
    folder: &'a MailboxName,
    target: &'a MailboxName,
    support: MoveSupport,
    /// Highest UID in the target before the batch.
    before: Option<Uid>,
    mark_read_first: bool,
}

/// Moves the ready mails and settles each step.
fn move_ready(
    store: &mut dyn MailStore,
    steps: &mut [Step],
    ready: &[Uid],
    batch: &Batch<'_>,
) -> Result<(), Error> {
    if batch.mark_read_first {
        store.add_flags(ready, &[FLAG_SEEN])?;
    }
    if batch.support == MoveSupport::Move {
        store.move_to(ready, batch.target)?;
    } else {
        store.copy_to(ready, batch.target)?;
    }
    // The copies (or the moved mails) that arrived, by Message-ID. A copy
    // marked `\Deleted` (the source was marked meanwhile) does not count.
    let flag = batch.mark_read_first.then_some(FLAG_SEEN);
    let mut arrived: HashMap<MessageId, usize> = HashMap::new();
    for header in arrivals(store, batch.target, batch.before)? {
        if flag.is_none_or(|f| has_flag(&header.flags, f))
            && !has_flag(&header.flags, FLAG_DELETED)
            && let Some(id) = model::summary_from_header(&header).message_id
        {
            count_up(&mut arrived, id);
        }
    }
    // How many of the batch share each Message-ID.
    let mut needed: HashMap<MessageId, usize> = HashMap::new();
    for step in steps.iter() {
        if let Step::Ready(MailSummary {
            message_id: Some(id),
            ..
        }) = step
        {
            count_up(&mut needed, id.clone());
        }
    }
    for step in steps.iter_mut() {
        if let Step::Ready(mail) = step {
            *step = settle_arrival(mail, &arrived, &needed, batch);
        }
    }
    store.select(batch.folder)?;
    if batch.support != MoveSupport::Move {
        remove_originals(store, steps, batch)?;
    }
    // Whatever is still in the source was not moved.
    let left: Vec<Uid> = store
        .headers(&moved_uids(steps))?
        .into_iter()
        .map(|h| h.uid)
        .collect();
    for step in steps.iter_mut() {
        if let Step::Done(report) = step
            && report.mail.as_ref().is_some_and(|m| left.contains(&m.uid))
        {
            let uid = report.mail.as_ref().map_or(0, |m| m.uid.get());
            *step = Step::Failed(Error::NotConfirmed(format!(
                "UID {uid} still in {}",
                batch.folder
            )));
        }
    }
    Ok(())
}

/// Adds one to the count of `id`.
fn count_up(counts: &mut HashMap<MessageId, usize>, id: MessageId) {
    let count = counts.entry(id).or_insert(0);
    *count = count.saturating_add(1);
}

/// Whether the mail arrived in the target. It counts as arrived when at
/// least as many new mails with its `Message-ID` arrived as the batch moves
/// with that `Message-ID`. Mails that share one (a CC to oneself and the list
/// copy) cannot be told apart by it, so they are confirmed together or not
/// at all: if only some copies arrived, every original stays. Without a
/// `Message-ID` (only with MOVE) the mail cannot be found again, so the move
/// stays unconfirmed.
fn settle_arrival(
    mail: &MailSummary,
    arrived: &HashMap<MessageId, usize>,
    needed: &HashMap<MessageId, usize>,
    batch: &Batch<'_>,
) -> Step {
    let report = |confirmed| ActionReport {
        op: "move",
        mail: Some(mail.clone()),
        target: Some(batch.target.to_string()),
        dry_run: false,
        confirmed,
    };
    let Some(id) = &mail.message_id else {
        return Step::Done(report(false));
    };
    let have = arrived.get(id).copied().unwrap_or(0);
    let need = needed.get(id).copied().unwrap_or(1);
    if have >= need {
        return Step::Done(report(true));
    }
    Step::Failed(Error::NotConfirmed(if need > 1 {
        format!(
            "{have} of {need} mails with {id} arrived in {}; they cannot be told apart, so none is taken as moved",
            batch.target
        )
    } else if batch.support == MoveSupport::Move {
        format!("{id} not found in {}", batch.target)
    } else {
        format!("no new copy of {id} in {}", batch.target)
    }))
}

/// UIDs of the mails reported as moved.
fn moved_uids(steps: &[Step]) -> Vec<Uid> {
    steps
        .iter()
        .filter_map(|step| match step {
            Step::Done(report) => report.mail.as_ref().map(|m| m.uid),
            Step::Ready(_) | Step::Failed(_) => None,
        })
        .collect()
}

/// Mails that arrived in `target` above `before`.
fn arrivals(
    store: &mut dyn MailStore,
    target: &MailboxName,
    before: Option<Uid>,
) -> Result<Vec<RawHeader>, Error> {
    store.select(target)?;
    let newer: Vec<Uid> = store
        .uids()?
        .into_iter()
        .filter(|&u| Some(u) > before)
        .collect();
    let mut headers = Vec::new();
    for part in newer.chunks(FETCH_CHUNK) {
        headers.extend(store.headers(part)?);
    }
    Ok(headers)
}

/// Removes the originals whose copies arrived, with the source selected.
/// Without `UIDPLUS` the plain `EXPUNGE` only runs when exactly these mails
/// are marked; otherwise the marks are taken back and the originals stay.
fn remove_originals(
    store: &mut dyn MailStore,
    steps: &mut [Step],
    batch: &Batch<'_>,
) -> Result<(), Error> {
    let copied = moved_uids(steps);
    if copied.is_empty() {
        return Ok(());
    }
    store.add_flags(&copied, &[FLAG_DELETED])?;
    if batch.support == MoveSupport::CopyUidExpunge {
        return store.expunge_uids(&copied);
    }
    let mut deleted = store.deleted_uids()?;
    deleted.sort_unstable();
    let mut ours = copied.clone();
    ours.sort_unstable();
    if deleted != ours {
        store.remove_flags(&copied, &[FLAG_DELETED])?;
        for step in steps.iter_mut() {
            if let Step::Done(_) = step {
                *step = Step::Failed(Error::Partial(format!(
                    "copied to {}, but the original stays in {}: another mail there was marked deleted meanwhile, so EXPUNGE would remove it too",
                    batch.target, batch.folder
                )));
            }
        }
        return Ok(());
    }
    store.expunge_all_deleted()
}

/// Creates a folder if it does not exist yet.
///
/// # Errors
/// [`Error::FolderExists`], [`Error::NotConfirmed`] or server errors.
pub fn create_folder(
    store: &mut dyn MailStore,
    name: &MailboxName,
    dry_run: bool,
) -> Result<ActionReport, Error> {
    if store.folders()?.iter().any(|f| &f.name == name) {
        return Err(Error::FolderExists(name.to_string()));
    }
    let mut confirmed = false;
    if !dry_run {
        store.create_folder(name)?;
        if !store.folders()?.iter().any(|f| &f.name == name) {
            return Err(Error::NotConfirmed(format!(
                "folder {name} not listed after creation"
            )));
        }
        confirmed = true;
    }
    Ok(ActionReport {
        op: "create_folder",
        mail: None,
        target: Some(name.to_string()),
        dry_run,
        confirmed,
    })
}

/// After sending: flags the original as `$Forwarded` and stores the copy in
/// the sent folder, and confirms both. The copy does not depend on the flag:
/// both steps run, and every failure is reported. `sent_before` is the sent
/// folder's highest UID before sending.
fn record_forward(
    store: &mut dyn MailStore,
    job: &ForwardJob<'_>,
    bytes: &[u8],
    sent_before: Option<Uid>,
) -> Result<(), Error> {
    let flagged = flag_forwarded(store, job);
    let copied = match job.sent_folder {
        Some(sent) => copy_unless_filed(store, sent, job.new_message_id, bytes, sent_before),
        None => Ok(()),
    };
    match (flagged, copied) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Err(flag), Err(copy)) => Err(Error::NotConfirmed(format!("{flag}; {copy}"))),
    }
}

/// Stores the copy in the sent folder, unless the SMTP server has filed one
/// there itself (as Gmail and Microsoft 365 do), and confirms it. A copy is
/// a mail with this `Message-ID` above `before`, the folder's highest UID
/// before sending, read from its headers. No header search: some servers
/// (iCloud) never match one, and the `Message-ID` is new for this forward,
/// so no mail at or below `before` can carry it.
fn copy_unless_filed(
    store: &mut dyn MailStore,
    sent: &MailboxName,
    id: &MessageId,
    bytes: &[u8],
    before: Option<Uid>,
) -> Result<(), Error> {
    if newest_with_id_above(store, sent, id, before)?.is_some() {
        return Ok(());
    }
    store.append(sent, bytes, &[FLAG_SEEN])?;
    if newest_with_id_above(store, sent, id, before)?.is_none() {
        return Err(Error::NotConfirmed(format!("{id} not found in {sent}")));
    }
    Ok(())
}

fn flag_forwarded(store: &mut dyn MailStore, job: &ForwardJob<'_>) -> Result<(), Error> {
    store.add_flags(&[job.uid], &[FLAG_FORWARDED])?;
    if has_flag(&header_of(store, job.uid)?.flags, FLAG_FORWARDED) {
        Ok(())
    } else {
        Err(Error::NotConfirmed(format!(
            "{FLAG_FORWARDED} not set on UID {}",
            job.uid
        )))
    }
}

/// Everything [`forward()`] needs besides the connections.
#[derive(Debug, Clone)]
pub struct ForwardJob<'a> {
    /// Folder of the original.
    pub folder: &'a MailboxName,
    /// UID of the original.
    pub uid: Uid,
    /// Identity check for the original.
    pub expect: &'a Expect,
    /// Recipient; must be on the allow list.
    pub to: &'a EmailAddress,
    /// Sender address of the account.
    pub from: &'a EmailAddress,
    /// Sent folder for the copy; `None` where the server files sent mail
    /// itself (Gmail, Microsoft 365), so a second copy is not stored.
    pub sent_folder: Option<&'a MailboxName>,
    /// `Message-ID` for the new message.
    pub new_message_id: &'a MessageId,
    /// Optional note.
    pub note: Option<&'a str>,
    /// Only check, change nothing.
    pub dry_run: bool,
}

/// Forwards a mail with its attachments, stores a copy in the sent folder and
/// flags the original as `$Forwarded`. Refuses recipients outside the allow
/// list and mails that were already forwarded.
///
/// # Errors
/// [`Error::ForwardNotAllowed`], [`Error::AlreadyForwarded`], [`Error::NotFound`],
/// [`Error::MessageIdMismatch`], [`Error::NotConfirmed`], send or server errors.
pub fn forward(
    store: &mut dyn MailStore,
    sender: &mut dyn MailSender,
    config: &Config,
    job: &ForwardJob<'_>,
) -> Result<ActionReport, Error> {
    if !config.forward_allowed(job.to) {
        return Err(Error::ForwardNotAllowed(job.to.to_string()));
    }
    // SELECT even in a dry run: EXAMINE reports no permanent flags, and the
    // keyword check below must see the real ones.
    store.select(job.folder)?;
    let mail = verify(store, job.uid, job.expect)?;
    if mail.flags.forwarded {
        return Err(Error::AlreadyForwarded(job.uid.get()));
    }
    if !store.keywords_allowed()? {
        return Err(Error::KeywordsUnsupported(job.folder.to_string()));
    }
    let original = store
        .message(job.uid)?
        .ok_or(Error::NotFound(job.uid.get()))?;
    let bytes = forward::build(&ForwardRequest {
        from: job.from,
        to: job.to,
        message_id: job.new_message_id,
        note: job.note,
        original: &original.body,
    })?;
    // Before anything is sent, also in a dry run: the copy must have a place.
    if let Some(sent) = job.sent_folder {
        require_folder(store, sent)?;
    }
    let mut confirmed = false;
    if !job.dry_run {
        // The sent folder's highest UID before sending: a copy above it is
        // new and is found without the server's header search, which some
        // servers (iCloud) never match. Reading it selects the sent folder,
        // so the original's folder is selected again for the flag.
        let sent_before = match job.sent_folder {
            Some(sent) => {
                let newest = newest_uid(store, sent)?;
                store.select(job.folder)?;
                newest
            }
            None => None,
        };
        sender.send(job.from, job.to, &bytes)?;
        // The mail is out. Flag the original first, so a retry is refused as
        // `AlreadyForwarded` even if storing the copy fails; report anything
        // that fails from here on as partly done instead of as a plain error.
        record_forward(store, job, &bytes, sent_before).map_err(|e| {
            Error::Partial(format!(
                "UID {} was forwarded to {}, but {e}",
                job.uid, job.to
            ))
        })?;
        confirmed = true;
    }
    Ok(ActionReport {
        op: "forward",
        mail: Some(mail),
        target: Some(job.to.to_string()),
        dry_run: job.dry_run,
        confirmed,
    })
}

#[cfg(test)]
#[path = "tests/service.rs"]
mod tests;
