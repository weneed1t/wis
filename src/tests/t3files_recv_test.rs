#![deny(clippy::indexing_slicing)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::as_conversions)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(clippy::integer_division)]
//#![deny(clippy::expect_used)]
#![deny(clippy::unreachable)]
#![deny(clippy::todo)]
#![deny(clippy::float_cmp)]
#![forbid(unsafe_code)]
use crate::t3files_m::*;
use crate::w1types::Rcc;

#[cfg(test)]
mod tests_recv {
    #![allow(clippy::indexing_slicing)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::as_conversions)]

    use super::*;
    fn make_stream(files: &[Vec<u8>], chunk_sizes: &[usize]) -> Vec<u8> {
        let max_len = files.iter().map(Vec::len).max().unwrap();
        let mut sender = WSFileSplitter::new(Some(max_len)).unwrap();
        let mut chunk_iter = chunk_sizes.iter().cycle();
        let mut stream = Vec::new();

        for file in files {
            sender
                .write_new_rc_file(Rcc::new(file.clone().into_boxed_slice()))
                .unwrap();

            loop {
                let chunk_size = *chunk_iter.next().unwrap();
                assert!(chunk_size > 0, "test chunk size must be positive");
                let mut chunk = vec![0u8; chunk_size];
                let remaining = sender.file_to_slices(&mut chunk).unwrap();
                sender.commit_send().unwrap();
                stream.extend_from_slice(&chunk);
                if remaining.is_none() {
                    break;
                }
            }
        }

        stream
    }

    #[test]
    fn test_slices_to_files_as_iter_matches_collecting_api() {
        let files = vec![
            b"first".to_vec(),
            (0..=255).collect::<Vec<u8>>(),
            b"third file".to_vec(),
        ];
        let max_len = files.iter().map(Vec::len).max().unwrap();
        let stream = make_stream(&files, &[1, 2, 3, 5, 7, 11]);

        let collecting = WSFileSplitter::new(Some(max_len)).unwrap();
        let incremental = WSFileSplitter::new(Some(max_len)).unwrap();
        let mut collecting_files = Vec::new();
        let mut incremental_files = Vec::new();

        for chunk in stream.chunks(13) {
            let files_from_old_api = collecting.slices_to_files(chunk).unwrap();
            collecting_files.extend(files_from_old_api.iter().map(|file| file.to_vec()));

            incremental
                .slices_to_files_as_iter(chunk, |file| {
                    incremental_files.push(file.to_vec());
                    Ok(())
                })
                .unwrap();
            incremental.commit_recv().unwrap();
        }

        assert_eq!(collecting_files, files);
        assert_eq!(incremental_files, files);
    }

    #[test]
    fn test_slices_to_files_as_iter_handles_partial_file_and_empty_input() {
        let file = (0..100).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[17]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();
        let mut received = Vec::new();

        splitter
            .slices_to_files_as_iter(&[], |file| {
                received.push(file.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert!(received.is_empty());

        let split_at = 1;
        splitter
            .slices_to_files_as_iter(&stream[..split_at], |file| {
                received.push(file.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert!(received.is_empty());

        splitter
            .slices_to_files_as_iter(&stream[split_at..], |file| {
                received.push(file.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(received, vec![file]);
    }

    #[test]
    fn test_slices_to_files_as_iter_propagates_callback_error() {
        let file = (0..50).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[7]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();

        let err = splitter
            .slices_to_files_as_iter(&stream, |_| Err("callback stop".to_string()))
            .unwrap_err();

        assert_eq!(err, "callback stop");
        assert!(!splitter.i_have_some_recv());
    }

    #[test]
    fn test_slices_to_files_as_iter_matches_collecting_api_on_error() {
        let bad_stream = [9, 1, 1, 1, 1];
        let collecting = WSFileSplitter::new(Some(50)).unwrap();
        let incremental = WSFileSplitter::new(Some(50)).unwrap();

        let collecting_err = collecting.slices_to_files(&bad_stream).unwrap_err();
        let incremental_err = incremental
            .slices_to_files_as_iter(&bad_stream, |_| Ok(()))
            .unwrap_err();

        assert_eq!(collecting_err, incremental_err);
    }

    #[test]
    fn test_recv_double_read_is_rejected_until_commit() {
        let file = (0..20).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[3]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();
        let mut received = Vec::new();

        splitter
            .slices_to_files_as_iter(&stream[..1], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        assert!(splitter.i_have_some_recv());
        assert!(splitter.recv_data.as_ref().unwrap().drain.weak.is_some());
        assert!(splitter.remaining_len_of_recv_file().is_err());

        let error = splitter
            .slices_to_files_as_iter(&stream[1..], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap_err();
        assert!(error.contains("previous read is not committed"), "{error}");

        splitter.commit_recv().unwrap();
        assert!(splitter.recv_data.as_ref().unwrap().drain.weak.is_none());
        splitter
            .slices_to_files_as_iter(&stream[1..], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(received, vec![file]);
    }

    #[test]
    fn test_abort_recv_restores_new_file_start_for_full_replay() {
        let file = (0..12).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[5]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();
        let mut received = Vec::new();

        splitter
            .slices_to_files_as_iter(&stream[..4], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        let strong_before = splitter.recv_data.as_ref().unwrap().drain.strong.clone();
        assert!(splitter.recv_data.as_ref().unwrap().drain.weak.is_some());
        assert_eq!(
            splitter.recv_data.as_ref().unwrap().drain.strong,
            strong_before
        );

        splitter.abort_recv().unwrap();
        let state = splitter.recv_data.as_ref().unwrap();
        assert!(state.drain.weak.is_none());
        assert_eq!(state.drain.strong, strong_before);
        assert!(!splitter.i_have_some_recv());

        splitter
            .slices_to_files_as_iter(&stream, |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(received, vec![file]);
    }

    #[test]
    fn test_abort_recv_in_continuation_restores_committed_body_and_replays() {
        let file = (0..40).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[13]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();
        let mut received = Vec::new();
        let first_end = 10;

        splitter
            .slices_to_files_as_iter(&stream[..first_end], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        let strong_before = splitter.recv_data.as_ref().unwrap().drain.strong.clone();
        let committed_len_before = splitter
            .recv_data
            .as_ref()
            .unwrap()
            .bodies
            .borrow()
            .committed
            .as_ref()
            .map(|body| body.len());
        assert_eq!(committed_len_before, Some(8));

        let second_end = 22;
        splitter
            .slices_to_files_as_iter(&stream[first_end..second_end], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        {
            let state = splitter.recv_data.as_ref().unwrap();
            assert!(state.drain.weak.is_some());
            assert_eq!(state.drain.strong, strong_before);
            let bodies = state.bodies.borrow();
            assert!(bodies.committed.is_none());
            assert_eq!(bodies.working.as_ref().map(|body| body.len()), Some(20));
        }

        splitter.abort_recv().unwrap();
        {
            let state = splitter.recv_data.as_ref().unwrap();
            assert!(state.drain.weak.is_none());
            assert_eq!(state.drain.strong, strong_before);
            let bodies = state.bodies.borrow();
            assert_eq!(bodies.committed.as_ref().map(|body| body.len()), Some(8));
            assert!(bodies.working.is_none());
        }

        splitter
            .slices_to_files_as_iter(&stream[first_end..second_end], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        splitter
            .slices_to_files_as_iter(&stream[second_end..], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(received, vec![file]);
    }

    #[test]
    fn test_abort_recv_after_committed_file_preserves_progress_across_garbage() {
        let first = b"first".to_vec();
        let second = (0..30).map(|x| x as u8).collect::<Vec<u8>>();
        let first_stream = make_stream(std::slice::from_ref(&first), &[7]);
        let second_stream = make_stream(std::slice::from_ref(&second), &[9]);
        let mut stream = first_stream.clone();
        stream.extend(std::iter::repeat_n(0, 5));
        stream.extend_from_slice(&second_stream);
        let max_len = first.len().max(second.len());
        let splitter = WSFileSplitter::new(Some(max_len)).unwrap();
        let mut received = Vec::new();

        splitter
            .slices_to_files_as_iter(&first_stream, |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(received, vec![first.clone()]);

        let abort_end = first_stream.len() + 5 + 6;
        splitter
            .slices_to_files_as_iter(&stream[first_stream.len()..abort_end], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        assert!(splitter.recv_data.as_ref().unwrap().drain.weak.is_some());
        splitter.abort_recv().unwrap();
        assert!(!splitter.i_have_some_recv());

        splitter
            .slices_to_files_as_iter(&stream[first_stream.len()..], |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(received, vec![first, second]);
    }

    #[test]
    fn test_abort_recv_after_callback_error_allows_replay() {
        let file = (0..50).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[7]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();

        let err = splitter
            .slices_to_files_as_iter(&stream, |_| Err("callback stop".to_string()))
            .unwrap_err();
        assert_eq!(err, "callback stop");
        assert!(!splitter.i_have_some_recv());
        assert!(splitter.recv_data.as_ref().unwrap().drain.weak.is_some());

        splitter.abort_recv().unwrap();
        assert!(splitter.recv_data.as_ref().unwrap().drain.weak.is_none());
        let mut received = Vec::new();
        splitter
            .slices_to_files_as_iter(&stream, |part| {
                received.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(received, vec![file]);
    }

    #[test]
    fn test_abort_recv_then_collecting_api_works() {
        let file = (0..25).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[6]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();

        splitter
            .slices_to_files_as_iter(&stream[..5], |_| Ok(()))
            .unwrap();
        splitter.abort_recv().unwrap();
        let files = splitter.slices_to_files(&stream).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(&files[0][..], &file[..]);
    }

    #[test]
    fn test_abort_recv_without_pending_read_is_noop() {
        let file = (0..20).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[5]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();
        let strong_before = splitter.recv_data.as_ref().unwrap().drain.strong.clone();

        splitter.abort_recv().unwrap();
        assert!(splitter.recv_data.as_ref().unwrap().drain.weak.is_none());
        assert_eq!(
            splitter.recv_data.as_ref().unwrap().drain.strong,
            strong_before
        );
        splitter
            .slices_to_files_as_iter(&stream, |_| Ok(()))
            .unwrap();
        splitter.commit_recv().unwrap();
        assert!(!splitter.i_have_some_recv());
    }

    #[test]
    fn test_abort_recv_after_completed_continuation_restores_prefix_and_replays() {
        let file = (0..40).map(|x| x as u8).collect::<Vec<u8>>();
        let stream = make_stream(std::slice::from_ref(&file), &[11]);
        let splitter = WSFileSplitter::new(Some(file.len())).unwrap();
        let first_end = 10;

        splitter
            .slices_to_files_as_iter(&stream[..first_end], |_| Ok(()))
            .unwrap();
        splitter.commit_recv().unwrap();
        let strong_before = splitter.recv_data.as_ref().unwrap().drain.strong.clone();

        let mut first_completion = Vec::new();
        splitter
            .slices_to_files_as_iter(&stream[first_end..], |part| {
                first_completion.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        assert_eq!(first_completion, vec![file.clone()]);
        {
            let state = splitter.recv_data.as_ref().unwrap();
            assert!(state.drain.weak.is_some());
            assert_eq!(state.drain.strong, strong_before);
            let bodies = state.bodies.borrow();
            assert_eq!(bodies.committed.as_ref().map(|body| body.len()), Some(8));
            assert!(bodies.working.is_none());
        }

        splitter.abort_recv().unwrap();
        {
            let state = splitter.recv_data.as_ref().unwrap();
            assert!(state.drain.weak.is_none());
            assert_eq!(state.drain.strong, strong_before);
            assert_eq!(
                state
                    .bodies
                    .borrow()
                    .committed
                    .as_ref()
                    .map(|body| body.len()),
                Some(8)
            );
        }

        let mut replay = Vec::new();
        splitter
            .slices_to_files_as_iter(&stream[first_end..], |part| {
                replay.push(part.to_vec());
                Ok(())
            })
            .unwrap();
        splitter.commit_recv().unwrap();
        assert_eq!(replay, vec![file]);
    }
}
