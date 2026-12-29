//! Finds out when the terminal has got as far as what was written to it last.
//!
//! On a slow connection, or after a lot of output, that is long after it was written. Every terminal says where its
//! cursor is when it is asked, and answers in order. The agent can ask that as well, and as often as it likes, so this
//! asks at places that nobody can guess, several in a row.

use std::collections::VecDeque;
use std::fmt::Write;

use moatvm_proto::WinSize;

use crate::files;

/// Row and column of the cursor, from 1.
pub(crate) type Place = (u16, u16);

/// How many places. In the smallest terminal that has room for a question there are some hundred.
const PLACES: usize = 4;
/// How many answers that have not come yet are remembered, so that the agent does not get them later.
const MAX_OPEN: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct Fence {
    /// Where the cursor was put when the terminal was last asked. Nothing if there was no way to choose.
    wanted: Vec<Place>,
    /// The last answers, whoever has asked.
    last: VecDeque<Place>,
    /// The answers to Moat that have not come yet.
    open: VecDeque<Place>,
}

/// Whose answer it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Agents,
    Ours,
    /// The terminal has got as far as the last call of [`Fence::ask`].
    Arrived,
}

impl Fence {
    /// Asks the terminal. The cursor is somewhere else after that.
    pub fn ask(&mut self, size: WinSize, out: &mut String) {
        self.wanted.clear();
        // Without random numbers nothing ever arrives, and there is no yes.
        let Ok(random) = files::random::<{ 4 * PLACES }>() else {
            return;
        };
        // Not further out than in a usual terminal: the size can be a guess.
        let (rows, cols) = (size.rows.clamp(1, 24), size.cols.clamp(1, 80));
        for bytes in random.as_chunks::<4>().0 {
            let [a, b, c, d] = *bytes;
            let place = (
                u16::from_le_bytes([a, b]) % rows + 1,
                u16::from_le_bytes([c, d]) % cols + 1,
            );
            let _ = write!(out, "\x1b[{};{}H\x1b[6n", place.0, place.1);
            self.wanted.push(place);
            if self.open.len() == MAX_OPEN {
                self.open.pop_front();
            }
            self.open.push_back(place);
        }
    }

    /// The terminal has said where its cursor is.
    pub fn reply(&mut self, place: Place) -> Reply {
        if self.last.len() == PLACES {
            self.last.pop_front();
        }
        self.last.push_back(place);
        let Some(at) = self.open.iter().position(|&open| open == place) else {
            return Reply::Agents;
        };
        self.open.remove(at);
        if self.wanted.len() == PLACES && self.last == self.wanted {
            self.wanted.clear();
            return Reply::Arrived;
        }
        Reply::Ours
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: WinSize = WinSize { rows: 40, cols: 100 };

    /// Asks, and returns what a terminal answers.
    fn ask(fence: &mut Fence) -> Vec<Place> {
        let mut out = String::new();
        fence.ask(SIZE, &mut out);
        let places: Vec<Place> = out
            .split_terminator("\x1b[6n")
            .map(|part| {
                let place = part.strip_prefix("\x1b[").and_then(|part| part.strip_suffix('H'));
                let (row, col) = place.and_then(|place| place.split_once(';')).expect("a place");
                (row.parse().expect("a row"), col.parse().expect("a column"))
            })
            .collect();
        assert_eq!(places.len(), PLACES);
        assert!(
            places
                .iter()
                .all(|&(row, col)| (1..=24).contains(&row) && (1..=80).contains(&col))
        );
        places
    }

    fn replies(fence: &mut Fence, places: &[Place]) -> Vec<Reply> {
        places.iter().map(|&place| fence.reply(place)).collect()
    }

    #[test]
    fn it_has_arrived_with_the_last_answer_and_only_once() {
        let mut fence = Fence::default();
        let places = ask(&mut fence);
        // The agent has asked before.
        assert_eq!(replies(&mut fence, &[(200, 1); 9]), [Reply::Agents; 9]);
        assert_eq!(
            replies(&mut fence, &places),
            [Reply::Ours, Reply::Ours, Reply::Ours, Reply::Arrived]
        );
        assert_eq!(replies(&mut fence, &places), [Reply::Agents; PLACES]);
    }

    #[test]
    fn answers_to_an_earlier_question_do_not_count() {
        let mut fence = Fence::default();
        let (first, second) = (ask(&mut fence), ask(&mut fence));
        assert!(!replies(&mut fence, &first).contains(&Reply::Arrived));
        assert_eq!(replies(&mut fence, &second).last(), Some(&Reply::Arrived));
    }

    /// The agent has asked at every place there is before, in order, and all of the answers come now.
    #[test]
    fn the_agent_cannot_answer_for_the_terminal() {
        let mut fence = Fence::default();
        ask(&mut fence);
        for row in 1..=24 {
            for col in 1..=80 {
                assert_ne!(fence.reply((row, col)), Reply::Arrived);
            }
        }
    }

    #[test]
    fn what_is_remembered_is_bounded() {
        let mut fence = Fence::default();
        for _ in 0..1000 {
            ask(&mut fence);
        }
        assert_eq!((fence.open.len(), fence.wanted.len()), (MAX_OPEN, PLACES));
    }
}
