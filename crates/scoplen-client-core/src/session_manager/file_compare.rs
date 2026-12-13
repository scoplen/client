// SPDX-License-Identifier: Apache-2.0

use super::*;
use serde::Deserialize;

const MAX_ALIGNMENT_CELLS: usize = 1_000_000;
const MAX_BLOCK_ROWS: usize = 240;
const CONTEXT_ROWS: usize = 2;

/// One exact existing terminal transport for a read-only comparison.
#[allow(missing_docs)]
#[derive(Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FileComparisonPeer {
    pub session_id: String,
    pub transport_id: String,
}

/// A complete comparison. Only unchanged context is omitted.
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FileComparison {
    pub identical: bool,
    pub alignment_limited: bool,
    pub omitted_rows: u32,
    pub differences: u32,
    pub blocks: Vec<ComparedBlock>,
}

/// Consecutive rows with the same change status, including original line endings.
/// Start numbers are one-based. A shorter side is blank after its final line.
#[allow(missing_docs)]
#[derive(PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ComparedBlock {
    pub left_start: u32,
    pub right_start: u32,
    pub left: String,
    pub right: String,
    pub count: u32,
    pub changed: bool,
}

impl std::fmt::Debug for ComparedBlock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ComparedBlock")
            .field("left_start", &self.left_start)
            .field("right_start", &self.right_start)
            .field("count", &self.count)
            .field("changed", &self.changed)
            .finish_non_exhaustive()
    }
}

/// An admission or read failure. No content is disclosed on either side.
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Eq, Serialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum FileComparisonError {
    InvalidPath,
    SameHost,
    Left { issue: RemoteTextPreviewIssue },
    Right { issue: RemoteTextPreviewIssue },
    Unavailable,
}

impl SessionManager {
    /// Read the same absolute path through two current Local or Personal transports.
    /// Only two complete reads from the original active attempts can produce a conclusion.
    pub async fn compare_files(
        &self,
        store: &Arc<Store>,
        left: FileComparisonPeer,
        right: FileComparisonPeer,
        operation_id: &str,
        path: Vec<u8>,
    ) -> Result<FileComparison, FileComparisonError> {
        use FileComparisonError as Error;
        if !path.starts_with(b"/")
            || path.ends_with(b"/")
            || session_files::validate_path(&path).is_err()
        {
            return Err(Error::InvalidPath);
        }
        if left.session_id == right.session_id {
            return Err(Error::SameHost);
        }
        let left_issue = |issue| Error::Left { issue };
        let right_issue = |issue| Error::Right { issue };
        let unavailable = RemoteTextPreviewIssue::Unavailable;
        {
            let sessions = self.sessions.lock().map_err(|_| Error::Unavailable)?;
            let left_context = comparison_context(&sessions, store, &left)
                .ok_or_else(|| left_issue(unavailable))?;
            let right_context = comparison_context(&sessions, store, &right)
                .ok_or_else(|| right_issue(unavailable))?;
            if left_context.host_id == right_context.host_id {
                return Err(Error::SameHost);
            }
        }
        let (left_abort, left_cancel) = AbortHandle::new_pair();
        let (right_abort, right_cancel) = AbortHandle::new_pair();
        let left_guard = self
            .reserve_file_operation(&left.session_id, &left.transport_id, operation_id, left_abort)
            .map_err(|_| left_issue(unavailable))?;
        let right_guard = self
            .reserve_file_operation(
                &right.session_id,
                &right.transport_id,
                operation_id,
                right_abort,
            )
            .map_err(|_| right_issue(unavailable))?;
        let (first, second) = tokio::try_join!(
            async {
                self.read_preview(&left_guard, left_cancel, path.clone()).await.map_err(left_issue)
            },
            async {
                self.read_preview(&right_guard, right_cancel, path.clone())
                    .await
                    .map_err(right_issue)
            },
        )?;
        let result = tokio::task::spawn_blocking(move || compare(&first.text, &second.text))
            .await
            .map_err(|_| Error::Unavailable)?;
        let sessions = self.sessions.lock().map_err(|_| Error::Unavailable)?;
        if left_guard.abort.is_aborted() || comparison_context(&sessions, store, &left).is_none() {
            return Err(left_issue(unavailable));
        }
        if right_guard.abort.is_aborted() || comparison_context(&sessions, store, &right).is_none()
        {
            return Err(right_issue(unavailable));
        }
        Ok(result)
    }
}

fn comparison_context<'a>(
    sessions: &'a HashMap<String, SessionEntry>,
    store: &Arc<Store>,
    peer: &FileComparisonPeer,
) -> Option<&'a PreparationContext> {
    let id = Uuid::parse_str(&peer.transport_id).ok()?;
    let entry = sessions.get(&peer.session_id)?;
    let active = entry.active.as_ref()?;
    let checkpoint = entry.checkpoint.as_ref()?;
    if *entry.intent.borrow() != Intent::None
        || !active.ready
        || active.id != id
        || checkpoint.transport != id
        || !Arc::ptr_eq(&checkpoint.store, store)
    {
        return None;
    }
    active.context.as_ref().filter(|context| context.source.is_none())
}

fn compare(left: &str, right: &str) -> FileComparison {
    let mut result = FileComparison {
        identical: left == right,
        alignment_limited: false,
        omitted_rows: 0,
        differences: 0,
        blocks: Vec::new(),
    };
    if result.identical {
        return result;
    }
    let left: Vec<_> = left.split_inclusive('\n').collect();
    let right: Vec<_> = right.split_inclusive('\n').collect();
    let prefix = left.iter().zip(&right).take_while(|(a, b)| a == b).count();
    let suffix = left[prefix..]
        .iter()
        .rev()
        .zip(right[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let a = &left[prefix..left.len() - suffix];
    let b = &right[prefix..right.len() - suffix];
    // A file can consist of 262,144 newlines. Send text once per contiguous run
    // in bounded chunks, without allocating or serializing an object per line.
    let mut add = |i: usize, j: usize, n: usize, m: usize, changed: bool| {
        for offset in (0..n.max(m)).step_by(MAX_BLOCK_ROWS) {
            let end = offset + MAX_BLOCK_ROWS;
            let first = i + offset.min(n);
            let second = j + offset.min(m);
            let l = &left[first..i + end.min(n)];
            let r = &right[second..j + end.min(m)];
            result.blocks.push(ComparedBlock {
                left_start: first as u32 + 1,
                right_start: second as u32 + 1,
                left: l.concat(),
                right: r.concat(),
                count: l.len().max(r.len()) as u32,
                changed,
            });
        }
    };
    let (mut next_left, mut next_right) = (0, 0);
    let mut change = |first: std::ops::Range<usize>, second: std::ops::Range<usize>| {
        if first.is_empty() && second.is_empty() {
            return;
        }
        let (i, j) = (prefix + first.start, prefix + second.start);
        let gap = i - next_left;
        let after = if result.differences == 0 { 0 } else { gap.min(CONTEXT_ROWS) };
        let before = (gap - after).min(CONTEXT_ROWS);
        result.omitted_rows += (gap - after - before) as u32;
        add(next_left, next_right, after, after, false);
        add(i - before, j - before, before, before, false);
        add(i, j, first.len(), second.len(), true);
        result.differences += first.len().max(second.len()) as u32;
        (next_left, next_right) = (prefix + first.end, prefix + second.end);
    };
    let width = b.len() + 1;
    let cells = (a.len() + 1).saturating_mul(width);
    let align = !a.is_empty() && !b.is_empty() && cells <= MAX_ALIGNMENT_CELLS;
    if align {
        let mut line_ids = HashMap::new();
        let mut intern = |line| {
            let next = line_ids.len();
            *line_ids.entry(line).or_insert(next)
        };
        let a_ids: Vec<_> = a.iter().copied().map(&mut intern).collect();
        let b_ids: Vec<_> = b.iter().copied().map(&mut intern).collect();
        let mut lengths = vec![0u32; cells];
        for i in (0..a.len()).rev() {
            for j in (0..b.len()).rev() {
                let k = i * width + j;
                lengths[k] = if a_ids[i] == b_ids[j] {
                    1 + lengths[k + width + 1]
                } else {
                    lengths[k + width].max(lengths[k + 1])
                };
            }
        }
        let (mut i, mut j, mut first, mut second) = (0, 0, 0, 0);
        while i < a.len() && j < b.len() {
            if a_ids[i] == b_ids[j] {
                change(first..i, second..j);
                i += 1;
                j += 1;
                (first, second) = (i, j);
            } else if lengths[(i + 1) * width + j] >= lengths[i * width + j + 1] {
                i += 1;
            } else {
                j += 1;
            }
        }
        change(first..a.len(), second..b.len());
    } else {
        change(0..a.len(), 0..b.len());
    }
    let trailing = left.len() - next_left;
    let after = trailing.min(CONTEXT_ROWS);
    add(next_left, next_right, after, after, false);
    result.omitted_rows += (trailing - after) as u32;
    result.alignment_limited = !a.is_empty() && !b.is_empty() && !align;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &tempfile::TempDir, name: &str) -> Arc<Store> {
        Arc::new(
            Store::open(&dir.path().join(name), &scoplen_crypto::LocalDatabaseKey::new([7; 32]))
                .unwrap(),
        )
    }

    fn ready(
        manager: &SessionManager,
        store: &Arc<Store>,
        name: &str,
        port: u16,
    ) -> (FileComparisonPeer, mpsc::Receiver<FileCommand>) {
        manager.reserve(name, true).unwrap();
        let transport = Uuid::now_v7();
        let (sender, _) = mpsc::channel(1);
        let (files, receiver) = mpsc::channel(1);
        let mut guard = manager.sessions.lock().unwrap();
        let entry = guard.get_mut(name).unwrap();
        entry.checkpoint = Some(CheckpointOwner {
            store: store.clone(),
            transport,
            history: Uuid::now_v7(),
            sequence: 0,
        });
        entry.active = Some(ActiveAttempt {
            id: transport,
            control: PreparationControl::default(),
            sender,
            files,
            file: None,
            ready: true,
            context: Some(PreparationContext {
                revision: None,
                terminal_profile: None,
                environment: None,
                authentication: None,
                source: None,
                profile_id: name.into(),
                host_id: name.into(),
                login: "ops".into(),
                host: name.into(),
                username: "ops".into(),
                address: "localhost".into(),
                port,
                position: 1,
                total: 1,
                target: true,
            }),
        });
        (
            FileComparisonPeer { session_id: name.into(), transport_id: transport.to_string() },
            receiver,
        )
    }

    #[tokio::test]
    async fn refuses_other_profiles_team_unready_and_relative_paths_before_either_read() {
        let dir = tempfile::tempdir().unwrap();
        let local = store(&dir, "local.db");
        let foreign = store(&dir, "foreign.db");
        let manager = SessionManager::default();
        let (left, mut left_files) = ready(&manager, &local, "first", 22);
        let (right, mut right_files) = ready(&manager, &foreign, "second", 2222);
        let op = Uuid::now_v7().to_string();
        let result = manager.compare_files(&local, left, right, &op, b"/tmp/config".to_vec()).await;
        assert_eq!(
            result,
            Err(FileComparisonError::Right { issue: RemoteTextPreviewIssue::Unavailable })
        );
        let (left, mut third_files) = ready(&manager, &local, "third", 22);
        let (right, mut local_files) = ready(&manager, &local, "fourth", 2223);
        let result = manager.compare_files(&local, left, right, &op, b"tmp/config".to_vec()).await;
        assert_eq!(result, Err(FileComparisonError::InvalidPath));
        let peer = |name: &str| {
            let sessions = manager.sessions.lock().unwrap();
            FileComparisonPeer {
                session_id: name.to_owned(),
                transport_id: sessions[name].active.as_ref().unwrap().id.to_string(),
            }
        };
        {
            let mut sessions = manager.sessions.lock().unwrap();
            let right = sessions.get_mut("fourth").unwrap().active.as_mut().unwrap();
            right.context.as_mut().unwrap().source = Some(crate::personal_server::TeamSshSource {
                origin: "https://fixture.test".into(),
                account_id: "account".into(),
                organization_id: "team".into(),
                device_id: "device".into(),
            });
        }
        let unavailable =
            Err(FileComparisonError::Right { issue: RemoteTextPreviewIssue::Unavailable });
        assert_eq!(
            manager
                .compare_files(&local, peer("third"), peer("fourth"), &op, b"/tmp/config".to_vec())
                .await,
            unavailable
        );
        {
            let mut sessions = manager.sessions.lock().unwrap();
            let right = sessions.get_mut("fourth").unwrap().active.as_mut().unwrap();
            right.context.as_mut().unwrap().source = None;
            right.ready = false;
        }
        assert_eq!(
            manager
                .compare_files(&local, peer("third"), peer("fourth"), &op, b"/tmp/config".to_vec())
                .await,
            unavailable
        );
        assert!(
            left_files.try_recv().is_err()
                && right_files.try_recv().is_err()
                && third_files.try_recv().is_err()
                && local_files.try_recv().is_err()
        );
    }

    #[tokio::test]
    async fn reads_exactly_the_same_path_and_requires_both_complete_results() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir, "local.db");
        let manager = SessionManager::default();
        let (left, mut left_files) = ready(&manager, &store, "first", 22);
        let (right, mut right_files) = ready(&manager, &store, "second", 2222);
        let repeat_peer = |peer: &FileComparisonPeer| FileComparisonPeer {
            session_id: peer.session_id.clone(),
            transport_id: peer.transport_id.clone(),
        };
        for succeeds in [false, true] {
            let op = Uuid::now_v7().to_string();
            let path = b"/tmp/config".to_vec();
            let compare = manager.compare_files(
                &store,
                repeat_peer(&left),
                repeat_peer(&right),
                &op,
                path.clone(),
            );
            let answer = async {
                let FileCommand::Preview { path: first, reply: send_left } =
                    left_files.recv().await.unwrap()
                else {
                    panic!("read required")
                };
                let FileCommand::Preview { path: second, reply: send_right } =
                    right_files.recv().await.unwrap()
                else {
                    panic!("read required")
                };
                assert_eq!(first, path);
                assert_eq!(second, path);
                send_left
                    .send(Ok(RemoteTextPreview {
                        text: "value=1\n".into(),
                        size_bytes: 8,
                        comparison_path: None,
                    }))
                    .unwrap();
                send_right
                    .send(if succeeds {
                        Ok(RemoteTextPreview {
                            text: "value=2\n".into(),
                            size_bytes: 8,
                            comparison_path: None,
                        })
                    } else {
                        Err(RemoteTextPreviewIssue::FileChanged)
                    })
                    .unwrap();
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(compare, answer)
            })
            .await
            .unwrap();
            if succeeds {
                let result = result.unwrap();
                assert_eq!(result.differences, 1);
                assert_eq!(result.blocks[0].right, "value=2\n");
                assert!(!format!("{result:?}").contains("value="));
            } else {
                assert_eq!(
                    result,
                    Err(FileComparisonError::Right { issue: RemoteTextPreviewIssue::FileChanged })
                );
            }
        }
    }

    #[test]
    fn one_added_line_does_not_shift_the_rest_and_endings_are_compared() {
        assert!(compare("", "").identical);
        let result = compare("one\ntwo\nthree\n", "one\ninsert\ntwo\nthree\r\n");
        assert_eq!(result.differences, 2);
        assert!(result.blocks[1].left.is_empty());
        assert_eq!(result.blocks[1].right, "insert\n");
        assert_eq!(result.blocks[2].right_start, 3);
        assert_eq!(result.blocks[3].right, "three\r\n");
    }

    #[test]
    fn folds_only_matching_context_between_first_and_last_changes() {
        let middle: String = (2..500).map(|n| format!("line {n}\n")).collect();
        let result = compare(&format!("a\n{middle}b\n"), &format!("x\n{middle}y\n"));
        assert_eq!(result.differences, 2);
        assert_eq!(result.omitted_rows, 494);
        assert!(!result.alignment_limited);
        let [first, after, before, last] = &result.blocks[..] else {
            panic!("expected two changes with matching context")
        };
        assert!(first.changed && last.changed && !after.changed && !before.changed);
        assert_eq!((first.left_start, last.right_start), (1, 500));
        assert_eq!(after.left, "line 2\nline 3\n");
        assert_eq!(before.right, "line 498\nline 499\n");
        assert_eq!(last.left, "b\n");
        assert_eq!(last.right, "y\n");
    }

    #[test]
    fn preserves_asymmetric_changes_and_original_line_numbers_across_blocks() {
        let result = compare(
            "head\nremoved\ntail\n",
            &format!("head\n{}last\ntail\n", "added\n".repeat(MAX_BLOCK_ROWS)),
        );
        assert_eq!(result.differences, MAX_BLOCK_ROWS as u32 + 1);
        assert_eq!(result.omitted_rows, 0);
        assert_eq!(result.blocks[1].count, MAX_BLOCK_ROWS as u32);
        assert_eq!(result.blocks[1].left, "removed\n");
        assert_eq!(result.blocks[2].count, 1);
        assert!(result.blocks[2].left.is_empty());
        assert_eq!(result.blocks[2].right, "last\n");
        assert_eq!(result.blocks[2].right_start, MAX_BLOCK_ROWS as u32 + 2);
        assert_eq!(result.blocks[3].left_start, 3);
        assert_eq!(result.blocks[3].right_start, MAX_BLOCK_ROWS as u32 + 3);
    }

    #[test]
    fn newline_only_and_alternating_changes_keep_the_ipc_payload_compact() {
        let many = compare("", &"\n".repeat(262_144));
        assert_eq!(many.differences, 262_144);
        assert_eq!(many.blocks.len(), 262_144usize.div_ceil(MAX_BLOCK_ROWS));
        assert_eq!(many.omitted_rows, 0);
        assert!(serde_json::to_vec(&many).unwrap().len() < 700_000);

        let alternating = compare(&"x\n=\n".repeat(499), &"y\n=\n".repeat(499));
        assert_eq!(alternating.differences, 499);
        assert_eq!(alternating.omitted_rows, 0);
        assert!(serde_json::to_vec(&alternating).unwrap().len() < 120_000);
    }

    #[test]
    fn covers_the_last_byte_and_bounds_large_alignments() {
        let common = "a".repeat(262_143);
        let result = compare(&format!("{common}b"), &format!("{common}c"));
        assert!(!result.identical);
        assert!(result.blocks[0].right.ends_with('c'));
        let large = compare(&"a\n".repeat(2000), &"b\n".repeat(2000));
        assert!(large.alignment_limited);
        assert_eq!(large.blocks.len(), 2000usize.div_ceil(MAX_BLOCK_ROWS));
        assert_eq!(large.blocks.iter().map(|block| block.count).sum::<u32>(), 2000);
        assert_eq!(large.omitted_rows, 0);
    }
}
