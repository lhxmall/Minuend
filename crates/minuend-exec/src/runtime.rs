//! Explicit recovery boundary. Legacy CHAIN_ID ("minuend-v2") does not
//! identify the USDC ledger. Never infer genesis from a missing V2 snapshot.
use crate::{v2, Engine};
use minuend_state::v2::signed::{
    BoundGenesis, Entry, Genesis, Head, ReviewBatch, SignedState, SignedUnit, UserGenesis, UserUnit,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX: u64 = 8 << 20;
const SEGMENT: &str = "minuend/usdc/offline-segment/v1";
const USDC: &str = "usdc-v2";

pub enum Recovery<'a> {
    LegacyObyte,
    SignedUsdcV2 { height: usize, commitment: &'a str },
}

pub enum Runtime {
    Legacy(Box<Engine>),
    Signed(Box<SignedStore>),
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) fn require_legacy_store(root: &Path) -> io::Result<()> {
    if root.join(USDC).try_exists()?
        || root.file_name().is_some_and(|s| s == USDC)
        || root
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|s| s == USDC)
    {
        return Err(invalid("USDC V2 store cannot initialize the Obyte engine"));
    }
    Ok(())
}

pub fn require_usdc_store(root: &Path) -> io::Result<()> {
    if !root.try_exists()? {
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if name == minuend_state::journal::JOURNAL_FILE
            || (name.starts_with(minuend_state::persist::SNAPSHOT_PREFIX)
                && name.ends_with(".snap"))
        {
            return Err(invalid("legacy Obyte state in USDC V2 store"));
        }
    }
    Ok(())
}

impl Engine {
    pub fn open_versioned(root: &Path, recovery: Recovery<'_>) -> io::Result<Runtime> {
        match recovery {
            Recovery::LegacyObyte => Ok(Runtime::Legacy(Box::new(Self::load_or_genesis(root)?))),
            Recovery::SignedUsdcV2 { height, commitment } => Ok(Runtime::Signed(Box::new(
                SignedStore::open(root, height, commitment, None)?,
            ))),
        }
    }
}

pub struct SignedStore {
    root: PathBuf,
    state: SignedState,
    head: Head,
}

impl SignedStore {
    pub fn initialize(root: &Path, genesis: Genesis) -> io::Result<Self> {
        Self::initialize_state(root, SignedState::new(genesis))
    }

    pub fn initialize_bound(root: &Path, genesis: BoundGenesis) -> io::Result<Self> {
        Self::initialize_state(root, SignedState::new_bound(genesis))
    }

    pub fn initialize_user(root: &Path, registration: UserGenesis) -> io::Result<Self> {
        Self::initialize_state(root, SignedState::new_user(registration))
    }

    pub fn apply_user(self, unit: UserUnit, pins: (&str, &str)) -> io::Result<Self> {
        let (state, head) = self
            .state
            .advance_user(&self.head.commitment, unit)
            .map_err(invalid)?;
        state.check_user_store(Some(pins)).map_err(invalid)?;
        Self::finish(self.root, state, head)
    }

    fn initialize_state(root: &Path, state: SignedState) -> io::Result<Self> {
        require_usdc_store(root)?;
        let head = state.replay().map_err(invalid)?;
        let store = Self {
            root: root.into(),
            state,
            head,
        };
        // A missing 0.json in an existing history never permits replacing its identity.
        fs::create_dir_all(root.join(USDC))?;
        fs::create_dir(store.directory())?;
        store.publish()?;
        Ok(store)
    }

    fn directory(&self) -> PathBuf {
        self.root.join(USDC).join("signed")
    }

    pub fn reopen_offline_user(root: &Path, pin: &str, pins: (&str, &str)) -> io::Result<Self> {
        Self::open(root, 1, pin, Some(pins))
    }

    fn open(root: &Path, height: usize, pin: &str, pins: Option<(&str, &str)>) -> io::Result<Self> {
        require_usdc_store(root)?;
        let file = File::open(
            root.join(USDC)
                .join("signed")
                .join(format!("{height}.json")),
        )?;
        let mut bytes = Vec::new();
        file.take(MAX + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX {
            return Err(invalid("oversized signed snapshot"));
        }
        let state: SignedState = serde_json::from_slice(&bytes)?;
        if state.height() != height || serde_json::to_vec(&state)? != bytes {
            return Err(invalid("bad signed snapshot"));
        }
        state.check_user_store(pins).map_err(invalid)?;
        let (state, head) = v2::execute_signed(state, pin, None).map_err(invalid)?;
        Ok(Self {
            root: root.into(),
            state,
            head,
        })
    }

    pub fn head(&self) -> &Head {
        &self.head
    }
    pub fn state(&self) -> &SignedState {
        &self.state
    }

    /// Read-only replica check. No publication, votes or finality implied.
    pub fn verify_next(&self, bytes: &[u8], expected: &str) -> io::Result<Head> {
        self.check_next(bytes, expected, false, None)
    }

    /// Staging requires an actual local commit, not just a valid peer proposal.
    pub fn verify_stored_next(&self, bytes: &[u8], expected: &str) -> io::Result<Head> {
        if self.state.is_user_profile() {
            return Err(invalid("user profile AA staging disabled"));
        }
        self.check_next(bytes, expected, true, None)
    }

    pub fn verify_offline_user_next(
        &self,
        bytes: &[u8],
        expected: &str,
        pins: (&str, &str),
    ) -> io::Result<Head> {
        self.check_next(bytes, expected, false, Some(pins))
    }

    fn check_next(
        &self,
        bytes: &[u8],
        expected: &str,
        stored: bool,
        pins: Option<(&str, &str)>,
    ) -> io::Result<Head> {
        if bytes.len() as u64 > MAX {
            return Err(invalid("oversized candidate"));
        }
        let candidate: SignedState = serde_json::from_slice(bytes)?;
        if candidate.height() != self.head.height + 1 || serde_json::to_vec(&candidate)? != bytes {
            return Err(invalid("bad candidate height or encoding"));
        }
        candidate.check_user_store(pins).map_err(invalid)?;
        let next = candidate
            .verify_successor(&self.head.commitment, expected)
            .map_err(invalid)?;
        // Two owner-authorized children can both replay correctly. Never
        // endorse a different child over an already published local height.
        let path = self.directory().join(format!("{}.json", next.height));
        match File::open(path) {
            Ok(file) => {
                let mut local = Vec::new();
                file.take(MAX + 1).read_to_end(&mut local)?;
                if local != bytes {
                    return Err(invalid("candidate conflicts with local successor"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if stored {
                    return Err(invalid("successor not committed locally"));
                }
            }
            Err(e) => return Err(e),
        }
        Ok(next)
    }

    /// Replay a pinned offline source history. Each height is independently durable.
    pub fn sync_local(self, source: &Path, height: usize, pin: &str) -> io::Result<Self> {
        let target = Self::open(source, height, pin, None)?;
        let suffix = target.state.into_suffix(&self.state).map_err(invalid)?;
        self.replay_entries(suffix)
    }

    pub fn export_segment(&self, height: usize, pin: &str) -> io::Result<Vec<u8>> {
        let target = Self::open(&self.root, height, pin, None)?;
        let suffix = target.state.into_suffix(&self.state).map_err(invalid)?;
        let data = serde_json::to_vec(&(SEGMENT, &self.head.commitment, height, pin, suffix))?;
        if data.len() as u64 > MAX {
            return Err(invalid("oversized segment"));
        }
        Ok(data)
    }

    pub fn import_segment(mut self, data: &[u8], height: usize, pin: &str) -> io::Result<Self> {
        if data.len() as u64 > MAX {
            return Err(invalid("oversized segment"));
        }
        type Segment = (String, String, usize, String, Vec<Entry>);
        let segment: Segment = serde_json::from_slice(data)?;
        if segment.0 != SEGMENT
            || segment.1 != self.head.commitment
            || segment.2 != height
            || segment.3 != pin
            || self.head.height.checked_add(segment.4.len()) != Some(height)
            || serde_json::to_vec(&segment)? != data
        {
            return Err(invalid("invalid segment bounds or encoding"));
        }
        let entries = self
            .state
            .checked_segment(segment.4, pin)
            .map_err(invalid)?;
        self.replay_entries(entries)
    }

    fn replay_entries(mut self, suffix: Vec<Entry>) -> io::Result<Self> {
        for entry in suffix {
            let prev = &self.head.commitment;
            let (state, head) = match entry {
                Entry::Single(unit) => v2::execute_signed(self.state, prev, Some(unit)),
                Entry::Dag { batch } => v2::execute_signed_dag(self.state, prev, batch),
                Entry::User { .. } => return Err(invalid("user sync disabled")),
            }
            .map_err(invalid)?;
            self.state = state;
            self.head = head;
            // Retrying from the original pin must never replace existing history.
            if self
                .directory()
                .join(format!("{}.json", self.head.height))
                .try_exists()?
            {
                let saved = Self::open(&self.root, self.head.height, &self.head.commitment, None)?;
                if serde_json::to_vec(&saved.state)? != serde_json::to_vec(&self.state)? {
                    return Err(invalid("different local history"));
                }
            } else {
                self.publish()?;
            }
        }
        Ok(self)
    }

    pub fn apply(self, unit: SignedUnit) -> io::Result<Self> {
        let (state, head) =
            v2::execute_signed(self.state, &self.head.commitment, Some(unit)).map_err(invalid)?;
        Self::finish(self.root, state, head)
    }

    pub fn apply_batch(self, batch: ReviewBatch) -> io::Result<Self> {
        let (state, head) =
            v2::execute_signed_dag(self.state, &self.head.commitment, batch).map_err(invalid)?;
        Self::finish(self.root, state, head)
    }

    fn finish(root: PathBuf, state: SignedState, head: Head) -> io::Result<Self> {
        let next = Self { root, state, head };
        next.publish()?;
        Ok(next)
    }

    fn publish(&self) -> io::Result<()> {
        require_usdc_store(&self.root)?;
        let dir = self.directory();
        let data = serde_json::to_vec(&self.state)?;
        if data.len() as u64 > MAX {
            return Err(invalid("oversized signed snapshot"));
        }
        let tmp = dir.join(format!(".pending-{}", std::process::id()));
        let mut file = File::create_new(&tmp)?;
        let result = (|| {
            file.write_all(&data)?;
            file.sync_all()?;
            fs::hard_link(&tmp, dir.join(format!("{}.json", self.head.height)))?;
            File::open(&dir)?.sync_all()
        })();
        let _ = fs::remove_file(tmp);
        result
    }
}
