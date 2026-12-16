//! The engine behind the module: a job worker, and the open wallet with its sync thread.
//!
//! The sync thread owns the writer connection. Reads use a second connection, so a
//! scan in progress never delays a balance or an address.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_client_backend::data_api::{Account as _, WalletRead, WalletWrite};
use zcash_client_sqlite::AccountUuid;
use zcash_keys::keys::UnifiedAddressRequest;
use zeroize::{Zeroize, Zeroizing};

use crate::jobs::{JobState, Jobs};
use crate::keys::Phrase;
use crate::net::client::CallClass;
use crate::net::ipc::{is_local_node_url, LOCAL_NODE_URL};
use crate::net::socks::ProxyAddr;
use crate::network::ZNetwork;
use crate::sync::driver::{ErrorSource, Progress, Step, SyncConfig, Syncer, HEAD};
use crate::sync::fetch;
use crate::wallet::{self, borrow_db, Db, Meta, WalletDir};

pub enum Event {
    WalletState(Value),
    SyncProgress(Value),
    BalanceChanged(Value),
    MigrationChanged(Value),
    JobFinished { id: String, state: &'static str },
}

pub type Sink = Arc<dyn Fn(Event) + Send + Sync>;

#[derive(Deserialize, Clone)]
pub struct Routes {
    pub proxy: String,
    pub servers: Vec<String>,
    /// Where transactions go out, if not the sync servers: a wallet syncing from its local
    /// node still broadcasts through servers over Tor. Empty means nowhere: sends are refused.
    #[serde(default)]
    pub broadcast: Option<Vec<String>>,
    /// Servers the user chose to reach without Tor. Each must be https.
    #[serde(default)]
    pub direct: Vec<String>,
    /// Classes reached without Tor, onion services excepted: `sync` and `tip` at most, with Tor
    /// for what identifies you. Lookups and sends never go direct this way.
    #[serde(default, rename = "directFor")]
    pub direct_for: Vec<CallClass>,
    /// Where transactions are looked up by txid and by transparent address, if not the sync servers.
    #[serde(default)]
    pub details: Option<Vec<String>>,
    #[serde(default)]
    pub taddr: Option<Vec<String>>,
    /// Each server's operator, so the lookups can go to another one than the direct sync.
    #[serde(default)]
    pub operators: BTreeMap<String, String>,
    /// True when syncing from a pruned local node (zakurad_module).
    #[serde(default, rename = "localPruned")]
    pub local_pruned: bool,
    /// Lowest retained block height on the pruned local node.
    #[serde(default, rename = "lowestRetainedHeight")]
    pub lowest_retained_height: Option<u64>,
    /// Public fallback servers (over Tor) for historical blocks/tree states below retention.
    #[serde(default, rename = "fallbackSync")]
    pub fallback_sync: Vec<String>,
    /// Public fallback servers (over Tor) for historical tx details below retention.
    #[serde(default, rename = "fallbackDetails")]
    pub fallback_details: Vec<String>,
    /// Public fallback servers (over Tor) for historical transparent address scans below retention.
    #[serde(default, rename = "fallbackTaddr")]
    pub fallback_taddr: Vec<String>,
}

impl Routes {
    fn config(&self) -> Result<SyncConfig, String> {
        use crate::net::client::{is_lan_url, is_onion_url};
        if self.servers.is_empty() {
            return Err("no servers".into());
        }
        if let Some(c) = self.direct_for.iter().find(|c| !matches!(c, CallClass::Sync | CallClass::Tip)) {
            return Err(format!("{c:?} calls name the wallet and never go direct"));
        }
        let broadcast = self.broadcast.clone().unwrap_or_else(|| self.servers.clone());
        let details = self.details.clone().unwrap_or_else(|| self.servers.clone());
        let taddr = self.taddr.clone().unwrap_or_else(|| self.servers.clone());
        let remote: Vec<&String> = self
            .servers
            .iter()
            .chain(&broadcast)
            .chain(&details)
            .chain(&taddr)
            .chain(&self.fallback_sync)
            .chain(&self.fallback_details)
            .chain(&self.fallback_taddr)
            .filter(|s| !is_local_node_url(s))
            .collect();
        if let Some(bad) = remote.iter().find(|s| !(is_lan_url(s) || s.starts_with("https://") || is_onion_url(s))) {
            return Err(format!("{bad}: servers must be https:// URLs, http:// onion services, or on your own network"));
        }
        if let Some(bad) = self.direct.iter().find(|s| is_onion_url(s)) {
            return Err(format!("{bad}: an onion service is reached through Tor only"));
        }
        // Tor cannot reach the user's own network, and the user may have a server skip it.
        let through_tor = remote.iter().find(|s| !is_lan_url(s) && !self.direct.contains(s));
        let proxy = match through_tor {
            None => ProxyAddr::direct(),
            Some(s) => ProxyAddr::parse(&self.proxy).map_err(|e| format!("{s} goes through Tor: {e}"))?,
        };
        let proxy = proxy.bypassing(self.direct.iter().cloned()).direct_for(self.direct_for.iter().copied());
        let mut cfg = SyncConfig::new(proxy, self.servers.clone());
        (cfg.details, cfg.taddr) = (details.clone(), taddr.clone());
        cfg.local_pruned = self.local_pruned;
        cfg.lowest_retained_height = self.lowest_retained_height;
        cfg.fallback_sync = self.fallback_sync.clone();
        cfg.fallback_details = self.fallback_details.clone();
        cfg.fallback_taddr = self.fallback_taddr.clone();
        // Tips come from the first server. The local node answers in memory and a LAN server is
        // close, so polling them often costs nothing.
        if is_local_node_url(&self.servers[0]) || is_lan_url(&self.servers[0]) {
            cfg.tip_poll = cfg.tip_poll.min(Duration::from_secs(5));
        }
        // A regtest chain on loopback mines on demand.
        if !remote.is_empty() && remote.iter().all(|s| s.starts_with("http://127.0.0.1:")) {
            cfg.tip_poll = Duration::from_secs(2);
        }
        // Reading from the local node, the servers that send transactions check its chain.
        if is_local_node_url(&self.servers[0]) {
            cfg.checkers = broadcast.iter().filter(|s| !is_local_node_url(s)).cloned().collect();
        }
        cfg.broadcast = broadcast;
        if cfg.proxy.splits() {
            self.split_operators(&mut cfg);
        }
        Ok(cfg)
    }

    /// With sync direct from a third party, one operator could see this IP download a block and
    /// a Tor user look up a transaction in it. With a second operator, sync stays with the first
    /// server's, lookups go to the others, sends try the others first, and the others check the
    /// sync operator's chain. No fallback for sync or tips dials them directly.
    fn split_operators(&self, cfg: &mut SyncConfig) {
        use crate::net::client::is_lan_url;
        let first = &cfg.servers[0];
        if is_local_node_url(first) || is_lan_url(first) {
            return;
        }
        let op = |url: &String| self.operators.get(url).unwrap_or(url).to_ascii_lowercase();
        let syncing = op(first);
        let elsewhere = |list: &[String]| -> Vec<String> { list.iter().filter(|u| op(u) != syncing).cloned().collect() };
        let (details, taddr, broadcast) = (elsewhere(&cfg.details), elsewhere(&cfg.taddr), elsewhere(&cfg.broadcast));
        if details.is_empty() && taddr.is_empty() && broadcast.is_empty() {
            return;
        }
        cfg.servers.retain(|u| op(u) == syncing);
        let mut checkers: Vec<String> = vec![];
        for u in broadcast.iter().chain(&details).chain(&taddr) {
            if !checkers.contains(u) {
                checkers.push(u.clone());
            }
        }
        cfg.checkers = checkers;
        if !details.is_empty() {
            cfg.details = details;
        }
        if !taddr.is_empty() {
            cfg.taddr = taddr;
        }
        let rest: Vec<String> = cfg.broadcast.iter().filter(|u| op(u) == syncing).cloned().collect();
        cfg.broadcast = broadcast.into_iter().chain(rest).collect();
    }
}

/// After `accepted` took a transaction: who must know it within two minutes, another broadcast
/// server or else the local node when it syncs the wallet, and where it goes again if not. Only a
/// broadcast server sends it, so the local node is asked, never told.
fn relay_check(cfg: &SyncConfig, accepted: &str) -> Option<(String, String)> {
    let check = cfg.broadcast.iter().chain(&cfg.servers).find(|s| *s != accepted)?.clone();
    let resend = if cfg.broadcast.contains(&check) { check.clone() } else { accepted.to_string() };
    Some((check, resend))
}

/// A job's parameters, parsed and taken out of the caller's string at once.
enum Task {
    Create { network: ZNetwork, name: String, password: Zeroizing<String>, routes: Routes },
    Restore { network: ZNetwork, name: String, password: Zeroizing<String>, phrase: Phrase, birthday: u32, routes: Routes },
    Open { network: ZNetwork, name: String, password: Zeroizing<String>, routes: Routes },
    Close,
    Propose { input: crate::send::SendInput },
    ProposeShielding { address: String },
    ProposeMigrateNow,
    SignAndSend { proposal: String, password: Zeroizing<String> },
    PlanMigration,
    SignMigration { plan: String, digest: String, password: Zeroizing<String> },
    MigrationControl(&'static str),
    ChangePassword { network: ZNetwork, name: String, old: Zeroizing<String>, new: Zeroizing<String> },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Params {
    network: Option<String>,
    name: Option<String>,
    password: Option<String>,
    old_password: Option<String>,
    new_password: Option<String>,
    phrase: Option<String>,
    birthday_height: Option<u32>,
    routes: Option<Routes>,
    send: Option<crate::send::SendInput>,
    proposal_id: Option<String>,
    address: Option<String>,
    plan_id: Option<String>,
    digest: Option<String>,
}

impl Drop for Params {
    fn drop(&mut self) {
        for s in [&mut self.password, &mut self.old_password, &mut self.new_password, &mut self.phrase].into_iter().flatten() {
            s.zeroize();
        }
    }
}

fn parse_task(kind: &str, raw: &str) -> Result<Task, String> {
    let mut p: Params = serde_json::from_str(raw).map_err(|e| format!("params: {e}"))?;
    let network = || {
        p.network.as_deref().and_then(ZNetwork::parse).ok_or_else(|| "network must be mainnet or testnet".to_string())
    };
    let name = |p: &Params| -> Result<String, String> {
        let n = p.name.clone().ok_or("name is required")?;
        if wallet::valid_name(&n) { Ok(n) } else { Err("names use letters, digits, - and _ (at most 64)".into()) }
    };
    let take = |s: &mut Option<String>, what: &str| -> Result<Zeroizing<String>, String> {
        s.take().filter(|v| !v.is_empty()).map(Zeroizing::new).ok_or_else(|| format!("{what} is required"))
    };
    Ok(match kind {
        "create_wallet" => Task::Create {
            network: network()?,
            name: name(&p)?,
            password: take(&mut p.password, "password")?,
            routes: p.routes.clone().ok_or("routes are required")?,
        },
        "restore_wallet" => {
            let phrase = Phrase::parse(&take(&mut p.phrase, "phrase")?).map_err(|e| e.to_string())?;
            Task::Restore {
                network: network()?,
                name: name(&p)?,
                password: take(&mut p.password, "password")?,
                phrase,
                birthday: p.birthday_height.ok_or("birthdayHeight is required")?,
                routes: p.routes.clone().ok_or("routes are required")?,
            }
        }
        "open_wallet" => Task::Open {
            network: network()?,
            name: name(&p)?,
            password: take(&mut p.password, "password")?,
            routes: p.routes.clone().ok_or("routes are required")?,
        },
        "close_wallet" => Task::Close,
        "propose" => Task::Propose { input: p.send.clone().ok_or("send is required")? },
        "plan_migration" => Task::PlanMigration,
        "sign_migration" => Task::SignMigration {
            plan: p.plan_id.clone().ok_or("planId is required")?,
            digest: p.digest.clone().ok_or("digest is required")?,
            password: take(&mut p.password, "password")?,
        },
        "pause_migration" => Task::MigrationControl("pause"),
        "resume_migration" => Task::MigrationControl("resume"),
        "cancel_migration" => Task::MigrationControl("cancel"),
        "propose_shielding" => Task::ProposeShielding { address: p.address.clone().ok_or("address is required")? },
        "propose_migrate_now" => Task::ProposeMigrateNow,
        "sign_and_send" => Task::SignAndSend {
            proposal: p.proposal_id.clone().ok_or("proposalId is required")?,
            password: take(&mut p.password, "password")?,
        },
        "change_password" => Task::ChangePassword {
            network: network()?,
            name: name(&p)?,
            old: take(&mut p.old_password, "oldPassword")?,
            new: take(&mut p.new_password, "newPassword")?,
        },
        other => return Err(format!("unknown job kind {other}")),
    })
}

enum WalletCmd {
    NewAddress(Sender<Result<Value, String>>),
    Propose(crate::send::SendInput, Sender<Result<Value, String>>),
    ProposeShielding(String, Sender<Result<Value, String>>),
    ProposeMigrateNow(Sender<Result<Value, String>>),
    PlanMigration(Sender<Result<Value, String>>),
    SignMigration(String, String, Phrase, Sender<Result<Value, String>>),
    MigrationControl(&'static str, Sender<Result<Value, String>>),
    MigrationStatus(Sender<Result<Value, String>>),
    Sign(String, Phrase, Arc<zcash_proofs::prover::LocalTxProver>, Sender<Result<(Vec<(String, Vec<u8>)>, bool), String>>),
}

impl WalletCmd {
    /// Picks shielded notes, which no pool offers while a block the wallet knows of is unscanned.
    fn selects_notes(&self) -> bool {
        matches!(self, WalletCmd::Propose(..) | WalletCmd::ProposeMigrateNow(..) | WalletCmd::PlanMigration(..))
    }
}

/// How long a proposal waits for the wallet to scan the blocks it already knows of.
const SCAN_WAIT: Duration = Duration::from_secs(30);

/// A block past the last fully scanned one is known: until it is scanned, nothing is spendable.
fn behind_tip(db: &Db) -> bool {
    match (db.chain_height(), db.block_fully_scanned()) {
        (Ok(Some(tip)), Ok(Some(done))) => done.block_height() < tip,
        _ => false,
    }
}

struct OpenWallet {
    meta: Meta,
    network: ZNetwork,
    account: AccountUuid,
    dir: WalletDir,
    reader: Mutex<rusqlite::Connection>,
    cmd: Sender<WalletCmd>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    progress: Arc<Mutex<Progress>>,
    routes: Routes,
}

impl OpenWallet {
    fn shut(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Queue {
    items: Mutex<VecDeque<(String, Task)>>,
    ready: Condvar,
    closed: AtomicBool,
}

pub struct Engine {
    root: PathBuf,
    rt: Arc<tokio::runtime::Runtime>,
    jobs: Arc<Mutex<Jobs>>,
    queue: Arc<Queue>,
    open: Arc<Mutex<Option<OpenWallet>>>,
    sink: Sink,
    worker: Mutex<Option<JoinHandle<()>>>,
    /// age's scrypt work factor; only tests lower it.
    work_factor: Option<u8>,
    params_dir: Option<PathBuf>,
    prover: Mutex<Option<Arc<zcash_proofs::prover::LocalTxProver>>>,
}

impl Engine {
    pub fn new(root: PathBuf, sink: Sink, work_factor: Option<u8>, params_dir: Option<PathBuf>) -> Arc<Self> {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("zcash-net")
                .enable_all()
                .build()
                .expect("tokio runtime"),
        );
        let engine = Arc::new(Self {
            root,
            rt,
            jobs: Arc::default(),
            queue: Arc::new(Queue { items: Mutex::default(), ready: Condvar::new(), closed: AtomicBool::new(false) }),
            open: Arc::default(),
            sink,
            worker: Mutex::new(None),
            work_factor,
            params_dir,
            prover: Mutex::new(None),
        });
        let e = Arc::downgrade(&engine);
        let q = engine.queue.clone();
        let handle = std::thread::Builder::new()
            .name("zcash-jobs".into())
            .spawn(move || loop {
                let next = {
                    let mut items = q.items.lock().unwrap();
                    loop {
                        if q.closed.load(Ordering::SeqCst) {
                            return;
                        }
                        if let Some(n) = items.pop_front() {
                            break n;
                        }
                        items = q.ready.wait(items).unwrap();
                    }
                };
                let Some(engine) = e.upgrade() else { return };
                engine.run(next.0, next.1);
            })
            .expect("job thread");
        *engine.worker.lock().unwrap() = Some(handle);
        engine
    }

    pub fn start_job(&self, kind: &str, params: String) -> Value {
        let params = Zeroizing::new(params);
        let task = match parse_task(kind, &params) {
            Ok(t) => t,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        let (id, receipt, _) = self.jobs.lock().unwrap().add(kind);
        self.queue.items.lock().unwrap().push_back((id.clone(), task));
        self.queue.ready.notify_one();
        json!({"ok": true, "jobId": id, "receipt": receipt})
    }

    pub fn jobs(&self) -> std::sync::MutexGuard<'_, Jobs> {
        self.jobs.lock().unwrap()
    }

    fn run(&self, id: String, task: Task) {
        if !self.jobs.lock().unwrap().begin(&id) {
            return;
        }
        let outcome = match task {
            Task::Create { network, name, password, routes } => {
                self.create(network, &name, &password, None, None, &routes).and_then(|_| self.open_new(network, &name, &password, &routes))
            }
            Task::Restore { network, name, password, phrase, birthday, routes } => self
                .create(network, &name, &password, Some(phrase), Some(birthday), &routes)
                .and_then(|_| self.open_new(network, &name, &password, &routes)),
            Task::Open { network, name, password, routes } => self.open_wallet(network, &name, &password, &routes),
            Task::Close => Ok(self.close()),
            Task::Propose { input } => self.propose(input),
            Task::ProposeShielding { address } => self.ask(|tx| WalletCmd::ProposeShielding(address, tx), Duration::from_secs(60)),
            Task::ProposeMigrateNow => self.ask(WalletCmd::ProposeMigrateNow, Duration::from_secs(60)),
            Task::PlanMigration => self.ask(WalletCmd::PlanMigration, Duration::from_secs(120)),
            Task::SignMigration { plan, digest, password } => self.sign_migration(plan, digest, &password),
            Task::MigrationControl(what) => self.ask(|tx| WalletCmd::MigrationControl(what, tx), Duration::from_secs(60)),
            Task::SignAndSend { proposal, password } => self.sign_and_send(&proposal, &password),
            Task::ChangePassword { network, name, old, new } => WalletDir::new(&self.root, network, &name)
                .change_password(&old, &new, self.work_factor)
                .map(|_| json!({"name": name}))
                .map_err(|e| e.to_string()),
        };
        if let Some(state) = self.jobs.lock().unwrap().finish(&id, outcome) {
            (self.sink)(Event::JobFinished { id, state: state.as_str() });
        }
        let _ = JobState::Done;
    }

    /// Creates a wallet; with a phrase, restores one from `birthday`.
    fn create(
        &self,
        network: ZNetwork,
        name: &str,
        password: &str,
        phrase: Option<Phrase>,
        birthday: Option<u32>,
        routes: &Routes,
    ) -> Result<Value, String> {
        let cfg = routes.config()?;
        let dir = WalletDir::new(&self.root, network, name);
        if dir.exists() {
            return Err(format!("a wallet named {name} already exists"));
        }
        // A restore starts from a bundled checkpoint, so no server learns the birthday.
        // A new wallet starts at the grid height at least HEAD blocks below the tip:
        // every new wallet of that hour asks for the same tree state.
        let state = match birthday {
            Some(h) => crate::checkpoints::restore_point(network, h)?,
            None => self.rt.block_on(fetch::start_state(&cfg.servers, &cfg.proxy, HEAD)).map_err(|e| e.to_string())?.to_chain_state().map_err(|e| e.to_string())?,
        };
        let phrase = phrase.unwrap_or_else(Phrase::generate);
        let meta = dir.create(network, name, password, &phrase, state, self.work_factor).map_err(|e| e.to_string())?;
        Ok(json!({"name": meta.name, "network": meta.network, "birthdayHeight": meta.birthday_height, "accountUuid": meta.account_uuid}))
    }

    /// A wallet just created or restored opens at once, with the password just given.
    fn open_new(&self, network: ZNetwork, name: &str, password: &str, routes: &Routes) -> Result<Value, String> {
        self.open_wallet(network, name, password, routes).map_err(|e| format!("{name} was created but did not open: {e}"))
    }

    fn open_wallet(&self, network: ZNetwork, name: &str, password: &str, routes: &Routes) -> Result<Value, String> {
        let cfg = routes.config()?;
        let dir = WalletDir::new(&self.root, network, name);
        if !dir.exists() {
            return Err(format!("no wallet named {name} on {}", network.name()));
        }
        self.close();
        let meta = dir.meta().map_err(|e| e.to_string())?;
        let account = dir.account().map_err(|e| e.to_string())?;
        let key = dir.unlock_db_key(password).map_err(|e| e.to_string())?;
        let mut writer = dir.open_db(network, &key).map_err(|e| e.to_string())?;
        // Before anything reads it: a wallet made by an older build may lack migrations.
        dir.migrate(&mut writer, password).map_err(|e| e.to_string())?;
        let reader = dir.open_conn(&key).map_err(|e| e.to_string())?;
        let cache = Arc::new(dir.open_cache(&key).map_err(|e| e.to_string())?);
        let mig_conn = dir.open_conn(&key).map_err(|e| e.to_string())?;
        drop(key);

        let stop = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(Mutex::new(Progress::default()));
        let (cmd_tx, cmd_rx) = channel();
        let net = (self.rt.handle().clone(), cfg.clone());
        let paused_flag = dir.path.join("migration-paused");
        let syncer = Syncer::new(network, cfg, self.rt.handle().clone(), cache, meta.birthday_height);
        let thread = {
            let (stop, progress, sink) = (stop.clone(), progress.clone(), self.sink.clone());
            std::thread::Builder::new()
                .name("zcash-wallet".into())
                .spawn(move || wallet_loop(writer, syncer, cmd_rx, stop, progress, sink, account, mig_conn, net, paused_flag))
                .map_err(|e| e.to_string())?
        };
        let result = json!({"name": meta.name, "network": meta.network, "birthdayHeight": meta.birthday_height, "accountUuid": meta.account_uuid});
        *self.open.lock().unwrap() = Some(OpenWallet {
            meta,
            network,
            account,
            dir,
            reader: Mutex::new(reader),
            cmd: cmd_tx,
            stop,
            thread: Some(thread),
            progress,
            routes: routes.clone(),
        });
        (self.sink)(Event::WalletState(self.wallet_status()));
        Ok(result)
    }

    /// Stops sync and drops the database keys. Returns the wallet that was open.
    pub fn close(&self) -> Value {
        let taken = self.open.lock().unwrap().take();
        match taken {
            Some(mut w) => {
                w.shut();
                (self.sink)(Event::WalletState(json!({"ok": true, "open": false})));
                json!({"closed": w.meta.name})
            }
            None => json!({"closed": null}),
        }
    }

    /// Stops everything; used when the module unloads.
    pub fn shutdown(&self) {
        self.close();
        self.queue.closed.store(true, Ordering::SeqCst);
        self.queue.ready.notify_all();
        if let Some(h) = self.worker.lock().unwrap().take() {
            let _ = h.join();
        }
    }

    fn ask<T>(&self, make: impl FnOnce(Sender<Result<T, String>>) -> WalletCmd, wait: Duration) -> Result<T, String> {
        let rx = self.with_open(|w| {
            let (tx, rx) = channel();
            w.cmd.send(make(tx)).map_err(|_| "wallet is closing".to_string())?;
            Ok(rx)
        })?;
        rx.recv_timeout(wait).map_err(|_| "the wallet did not answer".to_string())?
    }

    fn propose(&self, input: crate::send::SendInput) -> Result<Value, String> {
        self.ask(|tx| WalletCmd::Propose(input, tx), Duration::from_secs(60))
    }

    fn prover(&self) -> Result<Arc<zcash_proofs::prover::LocalTxProver>, String> {
        let mut g = self.prover.lock().unwrap();
        if let Some(p) = g.as_ref() {
            return Ok(p.clone());
        }
        let dir = self.params_dir.clone().ok_or("no Sapling parameter directory is configured")?;
        let p = Arc::new(crate::send::load_prover(&dir)?);
        *g = Some(p.clone());
        Ok(p)
    }

    /// Decrypts the seed, has the wallet thread prove and sign, then broadcasts each
    /// transaction on a fresh circuit, trying the servers in order.
    fn sign_and_send(&self, proposal: &str, password: &str) -> Result<Value, String> {
        let (dir, routes) = self.with_open(|w| Ok((WalletDir { path: w.dir.path.clone() }, w.routes.clone())))?;
        let phrase = dir.unseal_phrase(password).map_err(|e| e.to_string())?;
        let prover = self.prover()?;
        let (built, spaced) = self.ask(|tx| WalletCmd::Sign(proposal.to_string(), phrase, prover, tx), Duration::from_secs(300))?;
        let cfg = routes.config()?;
        if cfg.broadcast.is_empty() {
            return Err("no server is usable to broadcast through".into());
        }
        let mut sent = vec![];
        let mut built: Vec<(String, Vec<u8>)> = built;
        if spaced {
            // The first goes now; the rest follow 2-10 minutes apart, each on its own circuit.
            let later: Vec<(String, Vec<u8>)> = built.split_off(1);
            for (txid, _) in &later {
                sent.push(json!({"txid": txid, "accepted": null, "scheduled": true}));
            }
            let (servers, proxy) = (cfg.broadcast.clone(), cfg.proxy.clone());
            self.rt.spawn(async move {
                for (txid, raw) in later {
                    let wait = rand::RngExt::random_range(&mut rand::rng(), 120..600);
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    let server = crate::sync::enhance::pick(&servers).to_string();
                    let r = fetch::send_transaction(&server, &proxy, raw).await;
                    tracing::info!(target: "zcash", "scheduled shielding {txid}: {r:?}");
                }
            });
        }
        for (txid, raw) in built {
            let mut outcome = json!({"txid": txid, "accepted": false});
            for server in &cfg.broadcast {
                match self.rt.block_on(fetch::send_transaction(server, &cfg.proxy, raw.clone())) {
                    Ok((0, _)) => {
                        outcome = json!({"txid": txid, "accepted": true, "server": server});
                        if let Some((check, resend)) = relay_check(&cfg, server) {
                            let (proxy, raw, id) = (cfg.proxy.clone(), raw.clone(), txid_bytes(&txid));
                            self.rt.spawn(async move {
                                let note = fetch::confirm_elsewhere(&check, &resend, &proxy, id, raw).await;
                                tracing::info!(target: "zcash", "{note}");
                            });
                        }
                        break;
                    }
                    Ok((code, msg)) => outcome = json!({"txid": txid, "accepted": false, "server": server, "error": format!("{code}: {msg}")}),
                    Err(e) => outcome = json!({"txid": txid, "accepted": false, "server": server, "error": e.to_string()}),
                }
            }
            sent.push(outcome);
        }
        Ok(json!({"transactions": sent}))
    }

    /// Decrypts the phrase and has the wallet thread commit exactly the plan reviewed.
    fn sign_migration(&self, plan: String, digest: String, password: &str) -> Result<Value, String> {
        let dir = self.with_open(|w| Ok(WalletDir { path: w.dir.path.clone() }))?;
        let phrase = dir.unseal_phrase(password).map_err(|e| e.to_string())?;
        self.ask(|tx| WalletCmd::SignMigration(plan, digest, phrase, tx), Duration::from_secs(600))
    }

    pub fn migration_status(&self) -> Value {
        self.ask(WalletCmd::MigrationStatus, Duration::from_secs(15)).unwrap_or_else(|e| json!({"ok": false, "error": e}))
    }

    pub fn list_wallets(&self, network: &str) -> Value {
        let Some(n) = ZNetwork::parse(network) else { return json!({"ok": false, "error": "unknown network"}) };
        match wallet::list(&self.root, n) {
            Ok(list) => json!({"ok": true, "wallets": list}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    pub fn wallet_status(&self) -> Value {
        match self.open.lock().unwrap().as_ref() {
            Some(w) => json!({"ok": true, "open": true, "name": w.meta.name, "network": w.network.name(),
                              "accountUuid": w.meta.account_uuid, "birthdayHeight": w.meta.birthday_height}),
            None => json!({"ok": true, "open": false}),
        }
    }

    pub fn sync_status(&self) -> Value {
        match self.open.lock().unwrap().as_ref() {
            Some(w) => json!({"ok": true, "sync": *w.progress.lock().unwrap()}),
            None => json!({"ok": false, "error": "no wallet is open"}),
        }
    }

    fn with_open<T>(&self, f: impl FnOnce(&OpenWallet) -> Result<T, String>) -> Result<T, String> {
        let guard = self.open.lock().unwrap();
        let w = guard.as_ref().ok_or("no wallet is open")?;
        f(w)
    }

    pub fn balances(&self) -> Value {
        let r = self.with_open(|w| {
            let conn = w.reader.lock().unwrap();
            balances_json(&borrow_db(&conn, w.network), w.account)
        });
        r.unwrap_or_else(|e| json!({"ok": false, "error": e}))
    }

    pub fn addresses(&self) -> Value {
        let r = self.with_open(|w| {
            let conn = w.reader.lock().unwrap();
            let db = borrow_db(&conn, w.network);
            let ua = db
                .get_last_generated_address_matching(w.account, UnifiedAddressRequest::SHIELDED)
                .map_err(|e| e.to_string())?;
            let transparent = current_transparent(&conn, w.account)?;
            Ok((ua.map(|a| a.encode(&w.network)), transparent))
        });
        match r {
            // The account's first address may carry a transparent receiver; the
            // shielded-only one is made on first use.
            Ok((None, transparent)) => {
                let made = self.new_address();
                json!({"ok": made["ok"], "unified": made["unified"], "transparent": transparent, "error": made.get("error")})
            }
            Ok((unified, transparent)) => json!({"ok": true, "unified": unified, "transparent": transparent}),
            Err(e) => json!({"ok": false, "error": e}),
        }
    }

    pub fn new_address(&self) -> Value {
        let rx = self.with_open(|w| {
            let (tx, rx) = channel();
            w.cmd.send(WalletCmd::NewAddress(tx)).map_err(|_| "wallet is closing".to_string())?;
            Ok(rx)
        });
        match rx {
            Ok(rx) => rx
                .recv_timeout(Duration::from_secs(15))
                .map_err(|_| "the wallet did not answer".to_string())
                .and_then(|r| r)
                .unwrap_or_else(|e| json!({"ok": false, "error": e})),
            Err(e) => json!({"ok": false, "error": e}),
        }
    }

    /// Newest first. Each row: txid, kind, height or pending, delta, fee, pools,
    /// memos, the amount that crossed pools publicly, and expiry for unmined sends.
    pub fn history(&self, page: u32) -> Value {
        let r = self.with_open(|w| {
            let conn = w.reader.lock().unwrap();
            crate::history::page(&conn, w.network, w.account, page)
        });
        r.unwrap_or_else(|e| json!({"ok": false, "error": e}))
    }

    /// What kind of address `text` is on `network`: unified (with its receivers),
    /// sapling, transparent or tex; or why it is not one.
    pub fn address_valid(text: &str, network: &str) -> Value {
        use zcash_keys::address::Address;
        let Some(net) = ZNetwork::parse(network) else { return json!({"ok": false, "error": "unknown network"}) };
        let t = text.trim();
        match Address::decode(&net, t) {
            Some(Address::Unified(ua)) => json!({"ok": true, "valid": true, "kind": "unified", "shielded": true,
                "receivers": {"orchard": ua.has_orchard(), "sapling": ua.has_sapling(), "transparent": ua.has_transparent()}}),
            Some(Address::Sapling(_)) => json!({"ok": true, "valid": true, "kind": "sapling", "shielded": true}),
            Some(Address::Transparent(_)) => json!({"ok": true, "valid": true, "kind": "transparent", "shielded": false}),
            Some(Address::Tex(_)) => json!({"ok": true, "valid": true, "kind": "tex", "shielded": false}),
            None => {
                let other = ZNetwork::parse(if net == ZNetwork::Main { "testnet" } else { "mainnet" }).expect("known");
                let why = if Address::decode(&other, t).is_some() { "this address is for another network" } else { "not a Zcash address" };
                json!({"ok": true, "valid": false, "reason": why})
            }
        }
    }

    pub fn reveal_seed(&self, password: &str) -> Value {
        let r = self.with_open(|w| {
            let phrase = w.dir.unseal_phrase(password).map_err(|e| e.to_string())?;
            Ok(json!({"ok": true, "phrase": phrase.as_str()}))
        });
        r.unwrap_or_else(|e| json!({"ok": false, "error": e}))
    }

    pub fn export_viewing_key(&self, password: &str) -> Value {
        let r = self.with_open(|w| {
            w.dir.unlock_db_key(password).map_err(|e| e.to_string())?;
            let conn = w.reader.lock().unwrap();
            let db = borrow_db(&conn, w.network);
            let account = db.get_account(w.account).map_err(|e| e.to_string())?.ok_or("account missing")?;
            let ufvk = account.ufvk().ok_or("this account has no full viewing key")?;
            let encoded = ufvk.encode(&w.network).map_err(|e| format!("{e:?}"))?;
            Ok(json!({"ok": true, "ufvk": encoded}))
        });
        r.unwrap_or_else(|e| json!({"ok": false, "error": e}))
    }
}

/// A txid's internal byte order from its display form.
fn txid_bytes(display: &str) -> Vec<u8> {
    let mut b = hex::decode(display).unwrap_or_default();
    b.reverse();
    b
}

fn zat(v: zcash_protocol::value::Zatoshis) -> u64 {
    v.into_u64()
}

fn pool_json(b: &zcash_client_backend::data_api::Balance) -> Value {
    json!({
        "spendable": zat(b.spendable_value()),
        "pendingChange": zat(b.change_pending_confirmation()),
        "pendingSpendability": zat(b.value_pending_spendability()),
        "total": zat(b.total()),
        // Outputs too small to be worth spending, left out of every other figure.
        "uneconomic": zat(b.uneconomic_value()),
    })
}

fn balances_json<C: std::borrow::Borrow<rusqlite::Connection>>(db: &wallet::WalletDbOf<C>, account: AccountUuid) -> Result<Value, String> {
    let Some(summary) = db.get_wallet_summary(ConfirmationsPolicy::default()).map_err(|e| e.to_string())? else {
        return Ok(json!({"ok": true, "ready": false}));
    };
    let Some(b) = summary.account_balances().get(&account) else {
        return Ok(json!({"ok": true, "ready": false}));
    };
    // Orchard is spend-only after NU6.3, so it is reported apart, as funds to migrate.
    let shielded_spendable = zat(b.sapling_balance().spendable_value()) + zat(b.ironwood_balance().spendable_value());
    let shielded_total = zat(b.sapling_balance().total()) + zat(b.ironwood_balance().total());
    Ok(json!({
        "ok": true,
        "ready": true,
        "chainTip": u32::from(summary.chain_tip_height()),
        "fullyScanned": u32::from(summary.fully_scanned_height()),
        "pools": {
            "ironwood": pool_json(b.ironwood_balance()),
            "sapling": pool_json(b.sapling_balance()),
            "orchard": pool_json(b.orchard_balance()),
            "transparent": pool_json(&b.unshielded_balance()),
        },
        "shielded": {"spendable": shielded_spendable, "total": shielded_total},
        "orchardToMigrate": {"spendable": zat(b.orchard_balance().spendable_value()), "total": zat(b.orchard_balance().total())},
        "transparentAddresses": transparent_funds(db, account, summary.chain_tip_height())?,
        "shieldingThreshold": crate::send::SHIELDING_THRESHOLD,
        "total": zat(b.total()),
    }))
}

/// Transparent funds per address, for a Shield action each (ZIP 315: never linked).
fn transparent_funds<C: std::borrow::Borrow<rusqlite::Connection>>(db: &wallet::WalletDbOf<C>, account: AccountUuid, tip: zcash_protocol::consensus::BlockHeight) -> Result<Value, String> {
    use zcash_keys::encoding::AddressCodec;
    let balances = db
        .get_transparent_balances(account, (tip + 1).into(), ConfirmationsPolicy::default())
        .map_err(|e| e.to_string())?;
    let mut rows: Vec<Value> = balances
        .into_iter()
        .filter(|(_, (_, b))| b.total().into_u64() > 0 || b.uneconomic_value().into_u64() > 0)
        .filter_map(|(addr, (_, b))| Some((addr.legacy()?.encode(db.params()), b)))
        .map(|(address, b)| {
            json!({"address": address, "spendable": zat(b.spendable_value()), "total": zat(b.total()),
                   "uneconomic": zat(b.uneconomic_value())})
        })
        .collect();
    rows.sort_by(|a, b| a["address"].as_str().cmp(&b["address"].as_str()));
    Ok(json!(rows))
}

/// The current transparent receive address: the lowest-index external address that has
/// never been paid. Once it receives, the next one takes its place; the wallet keeps a
/// gap limit of unused addresses ahead, so the next is always there.
fn current_transparent(conn: &rusqlite::Connection, account: AccountUuid) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT a.cached_transparent_receiver_address FROM addresses a JOIN accounts acc ON acc.id = a.account_id
         WHERE acc.uuid = ?1 AND a.key_scope = 0 AND a.transparent_child_index IS NOT NULL
           AND a.cached_transparent_receiver_address IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM transparent_received_outputs t WHERE t.address_id = a.id)
         ORDER BY a.transparent_child_index LIMIT 1",
        [account.expose_uuid()],
        |r| r.get::<_, String>(0),
    )
    .map(Some)
    .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e.to_string()) })
}

/// Files a proposal under a new id and returns its preview.
fn keep(
    prepared: &mut std::collections::HashMap<String, crate::send::Prepared>,
    next: &mut u64,
    params: &ZNetwork,
    proposals: Vec<crate::send::AnyProposal>,
) -> Result<Value, String> {
    let mut items = vec![];
    let mut previews = vec![];
    for p in proposals {
        let expiry = crate::send::expiry_for(params, p.min_target_height())?;
        previews.push(p.preview(params, expiry));
        items.push((p, expiry));
    }
    let preview = if previews.len() == 1 {
        previews.pop().expect("one")
    } else {
        let fee: u64 = previews.iter().filter_map(|v| v["fee"].as_u64()).sum();
        json!({"shielding": true, "batch": previews, "fee": fee, "transactions": items.len(),
               "spacing": "each transaction goes out on its own circuit, 2 to 10 minutes after the previous one",
               "ttlSecs": crate::send::PREVIEW_TTL_SECS})
    };
    *next += 1;
    let id = format!("p{next}");
    prepared.insert(id.clone(), crate::send::Prepared { created: Instant::now(), items, preview: preview.clone() });
    Ok(json!({"proposalId": id, "preview": preview}))
}

#[allow(clippy::too_many_arguments)]
fn wallet_loop(
    mut db: Db,
    mut syncer: Syncer,
    cmd_rx: Receiver<WalletCmd>,
    stop: Arc<AtomicBool>,
    progress: Arc<Mutex<Progress>>,
    sink: Sink,
    account: AccountUuid,
    mut mig_conn: rusqlite::Connection,
    net: (tokio::runtime::Handle, SyncConfig),
    paused_flag: PathBuf,
) {
    let mut plans: std::collections::HashMap<String, (zcash_pool_migration::engine::MigrationPlan, Value, Instant)> = Default::default();
    let mut last_drive = Instant::now() - Duration::from_secs(60);
    let mut blocker: Option<&'static str> = None;
    let mut backoff = Duration::from_millis(500);
    let mut last_emit = Instant::now() - Duration::from_secs(60);
    let mut last_balance: Option<Value> = None;
    let mut last_balance_check = Instant::now() - Duration::from_secs(60);
    let mut prepared: std::collections::HashMap<String, crate::send::Prepared> = Default::default();
    let mut next_proposal = 0u64;
    let params = *db.params();
    // A regtest chain is mined on demand, so its migration is driven faster.
    let drive_every = Duration::from_secs(if params == ZNetwork::Regtest { 3 } else { 30 });
    let mut waiting: Vec<(Instant, WalletCmd)> = vec![];
    while !stop.load(Ordering::SeqCst) {
        prepared.retain(|_, p| p.created.elapsed().as_secs() <= crate::send::PREVIEW_TTL_SECS);
        // A new block makes every pool report nothing to spend until it is scanned, so a
        // proposal waits for that scan, up to SCAN_WAIT, rather than fail on the timing.
        let mut cmds = std::mem::take(&mut waiting);
        cmds.extend(std::iter::from_fn(|| cmd_rx.try_recv().ok()).map(|c| (Instant::now(), c)));
        let behind = cmds.iter().any(|(_, c)| c.selects_notes()) && behind_tip(&db);
        for (since, cmd) in cmds {
            if behind && cmd.selects_notes() && since.elapsed() < SCAN_WAIT {
                waiting.push((since, cmd));
                continue;
            }
            match cmd {
                WalletCmd::NewAddress(reply) => {
                    let r = db
                        .get_next_available_address(account, UnifiedAddressRequest::SHIELDED)
                        .map_err(|e| e.to_string())
                        .and_then(|o| o.ok_or_else(|| "account missing".to_string()))
                        .map(|(ua, _)| json!({"ok": true, "unified": ua.encode(db.params())}));
                    let _ = reply.send(r);
                }
                WalletCmd::Propose(input, reply) => {
                    let r = crate::send::propose(&mut db, params, account, &input)
                        .map(crate::send::AnyProposal::Send)
                        .and_then(|p| keep(&mut prepared, &mut next_proposal, &params, vec![p]));
                    let _ = reply.send(r);
                }
                WalletCmd::ProposeShielding(address, reply) => {
                    // An empty address shields every address above the threshold, one transaction each.
                    let r = if address.trim().is_empty() {
                        crate::send::propose_shield_all(&mut db, params, account)
                    } else {
                        crate::send::propose_shield(&mut db, params, account, &address).map(|p| vec![p])
                    }
                    .and_then(|ps| keep(&mut prepared, &mut next_proposal, &params, ps));
                    let _ = reply.send(r);
                }
                WalletCmd::ProposeMigrateNow(reply) => {
                    let r = crate::send::propose_migrate_now(&mut db, params, account)
                        .map(crate::send::AnyProposal::MigrateNow)
                        .and_then(|p| keep(&mut prepared, &mut next_proposal, &params, vec![p]));
                    let _ = reply.send(r);
                }
                WalletCmd::PlanMigration(reply) => {
                    let tip = db.chain_height().ok().flatten().map_or(0, u32::from);
                    let r = crate::migration::plan(&db, &mut mig_conn, params, account).map(|plan| {
                        let preview = crate::migration::preview(&params, &plan, tip);
                        let id = format!("m{}", plans.len() + 1);
                        plans.insert(id.clone(), (plan, preview.clone(), Instant::now()));
                        json!({"planId": id, "preview": preview})
                    });
                    let _ = reply.send(r);
                }
                WalletCmd::SignMigration(id, digest, phrase, reply) => {
                    let r = match plans.remove(&id) {
                        None => Err("unknown or expired plan".to_string()),
                        Some((_, preview, _)) if preview["digest"].as_str() != Some(digest.as_str()) => {
                            Err("the plan changed since it was reviewed".to_string())
                        }
                        Some((plan, preview, _)) => crate::migration::commit(&db, &mut mig_conn, params, account, &plan, &preview, &phrase),
                    };
                    drop(phrase);
                    if r.is_ok() {
                        sink(Event::MigrationChanged(crate::migration::status(&mut mig_conn, params, account).unwrap_or_default()));
                    }
                    let _ = reply.send(r);
                }
                WalletCmd::MigrationControl(what, reply) => {
                    let r = match what {
                        "pause" => std::fs::write(&paused_flag, b"paused").map(|_| json!({"paused": true})).map_err(|e| e.to_string()),
                        "resume" => {
                            let _ = std::fs::remove_file(&paused_flag);
                            blocker = None;
                            Ok(json!({"paused": false}))
                        }
                        _ => crate::migration::cancel(&mut mig_conn, params, account),
                    };
                    sink(Event::MigrationChanged(crate::migration::status(&mut mig_conn, params, account).unwrap_or_default()));
                    let _ = reply.send(r);
                }
                WalletCmd::MigrationStatus(reply) => {
                    let r = crate::migration::status(&mut mig_conn, params, account).map(|mut v| {
                        v["paused"] = json!(paused_flag.exists());
                        v["needsApproval"] = json!(blocker);
                        v
                    });
                    let _ = reply.send(r);
                }
                WalletCmd::Sign(id, phrase, prover, reply) => {
                    let r = match prepared.remove(&id) {
                        None => Err("unknown or expired proposal".to_string()),
                        Some(p) => crate::send::sign(&mut db, params, account, &p, &phrase, &prover)
                            .map(|v| (v.into_iter().map(|(txid, raw)| (txid.to_string(), raw)).collect(), p.spaced())),
                    };
                    drop(phrase);
                    let _ = reply.send(r);
                }
            }
        }
        let stepped = match syncer.step(&mut db) {
            Ok(Step::Worked) => {
                backoff = Duration::from_millis(500);
                Ok(())
            }
            Ok(Step::Waiting | Step::Synced) => syncer.wait(&mut db, Duration::from_millis(500)),
            Err(e) => Err(e),
        };
        if let Err(e) = stepped {
            syncer.fail(ErrorSource::Step, e);
            let until = Instant::now() + backoff;
            while Instant::now() < until && !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        } else {
            syncer.succeed(ErrorSource::Step);
        }
        *progress.lock().unwrap() = syncer.progress.clone();
        if last_emit.elapsed() >= Duration::from_secs(1) {
            sink(Event::SyncProgress(json!(syncer.progress)));
            last_emit = Instant::now();
        }
        // Plans expire with their anchor bucket: 144 blocks is about an hour after NU7.
        plans.retain(|_, (_, _, t)| t.elapsed() < Duration::from_secs(3600));
        // The migration moves only on a synced wallet, at most every 30 s (3 s on regtest), between sync steps.
        if syncer.progress.state == "synced" && !paused_flag.exists() && last_drive.elapsed() >= drive_every {
            last_drive = Instant::now();
            let (rt, cfg) = (&net.0, &net.1);
            // Broadcast through the routes' broadcast servers, else one other than the one syncing.
            let server = if cfg.broadcast != cfg.servers {
                cfg.broadcast.first().cloned().unwrap_or_default()
            } else {
                cfg.servers.get(1).unwrap_or(&cfg.servers[0]).clone()
            };
            let mut send = |raw: Vec<u8>| -> Result<(bool, String), String> {
                if server.is_empty() {
                    return Err("no server is usable to broadcast through".into());
                }
                rt.block_on(fetch::send_transaction(&server, &cfg.proxy, raw))
                    .map(|(code, msg)| (code == 0, msg))
                    .map_err(|e| e.to_string())
            };
            let driven = crate::migration::drive(&mut db, &mut mig_conn, params, account, &mut send);
            if driven.is_ok() {
                syncer.succeed(ErrorSource::Migration);
            }
            match driven {
                Ok(crate::migration::Drive::None) | Ok(crate::migration::Drive::Waiting(_)) => {}
                Ok(crate::migration::Drive::NeedsApproval(why)) => {
                    if blocker != Some(why) {
                        blocker = Some(why);
                        sink(Event::MigrationChanged(json!({"needsApproval": why})));
                    }
                }
                Ok(other) => {
                    blocker = None;
                    let mut v = crate::migration::status(&mut mig_conn, params, account).unwrap_or_default();
                    v["lastStep"] = json!(format!("{other:?}"));
                    sink(Event::MigrationChanged(v));
                }
                Err(e) => {
                    let e = format!("migration: {e}");
                    if syncer.error(ErrorSource::Migration) != Some(e.as_str()) {
                        tracing::warn!(target: "zcash", "{e}");
                    }
                    syncer.fail(ErrorSource::Migration, e);
                }
            }
        }
        if last_balance_check.elapsed() >= Duration::from_secs(2) {
            last_balance_check = Instant::now();
            if let Ok(b) = balances_json(&db, account) {
                if last_balance.as_ref() != Some(&b) {
                    sink(Event::BalanceChanged(b.clone()));
                    last_balance = Some(b);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes(proxy: &str, servers: &[&str], broadcast: &[&str]) -> Routes {
        Routes {
            proxy: proxy.into(),
            servers: servers.iter().map(|s| s.to_string()).collect(),
            broadcast: (!broadcast.is_empty()).then(|| broadcast.iter().map(|s| s.to_string()).collect()),
            direct: vec![],
            direct_for: vec![],
            details: None,
            taddr: None,
            operators: BTreeMap::new(),
            local_pruned: false,
            lowest_retained_height: None,
            fallback_sync: vec![],
            fallback_details: vec![],
            fallback_taddr: vec![],
        }
    }

    /// The node module's identifying routes for two operators, as the backend passes them.
    fn identifying(proxy: &str) -> Routes {
        serde_json::from_value(json!({
            "proxy": proxy,
            "servers": ["https://zec.rocks:443", "https://us.zec.stardust.rest:443"],
            "broadcast": ["https://zec.rocks:443", "https://us.zec.stardust.rest:443"],
            "details": ["https://zec.rocks:443", "https://na.zec.rocks:443", "https://us.zec.stardust.rest:443"],
            "taddr": ["https://zec.rocks:443", "https://us.zec.stardust.rest:443"],
            "directFor": ["sync", "tip"],
            "operators": {"https://zec.rocks:443": "zec.rocks", "https://na.zec.rocks:443": "zec.rocks",
                          "https://us.zec.stardust.rest:443": "Stardust"},
        }))
        .unwrap()
    }

    #[test]
    fn identifying_syncs_from_one_operator_and_looks_up_at_the_other() {
        use crate::net::client::{path, Path};
        let cfg = identifying("tor").config().unwrap();
        let (rocks, stardust) = ("https://zec.rocks:443", "https://us.zec.stardust.rest:443");
        assert_eq!((cfg.servers.clone(), cfg.details.clone(), cfg.taddr.clone()), (vec![rocks.to_string()], vec![stardust.to_string()], vec![stardust.to_string()]));
        assert_eq!(cfg.broadcast, [stardust, rocks]);
        assert_eq!((path(rocks, &cfg.proxy, CallClass::Sync), path(rocks, &cfg.proxy, CallClass::Tip)), (Path::Direct, Path::Direct));
        for class in [CallClass::Details, CallClass::Taddr, CallClass::Broadcast] {
            assert_eq!(path(stardust, &cfg.proxy, class), Path::Tor, "{class:?}");
            assert_eq!(path(rocks, &cfg.proxy, class), Path::Tor, "{class:?}");
        }
        // The other operator checks the sync operator's chain through Tor. Tips and subtree roots
        // fail over only within `servers`, so no fallback dials it directly.
        assert_eq!(cfg.checkers, [stardust]);
        assert_eq!(path(stardust, &cfg.proxy, CallClass::Check), Path::Tor);
        assert!(!cfg.servers.contains(&stardust.to_string()));
        // One operator: nothing to split, and the copy says that server sees both sides.
        let mut one = identifying("tor");
        one.servers.truncate(1);
        one.operators.insert("https://us.zec.stardust.rest:443".into(), "zec.rocks".into());
        let cfg = one.config().unwrap();
        assert_eq!((cfg.servers.len(), cfg.details.len(), cfg.broadcast.len()), (1, 3, 2));
        assert!(cfg.checkers.is_empty(), "no other operator to check it");
        // Without operators each url is its own, so lookups still avoid the sync server.
        let mut bare = identifying("tor");
        bare.operators.clear();
        assert!(!bare.config().unwrap().details.contains(&rocks.to_string()));
        // A sync from the user's own server, or the local node, keeps every lookup there.
        let mut own = identifying("tor");
        own.servers.insert(0, "http://192.168.1.20:9067".into());
        own.details.as_mut().unwrap().insert(0, "http://192.168.1.20:9067".into());
        assert_eq!(own.config().unwrap().details.len(), 4);
        let mut local = identifying("tor");
        (local.servers, local.details, local.taddr) = (vec![LOCAL_NODE_URL.into()], Some(vec![LOCAL_NODE_URL.into()]), Some(vec![LOCAL_NODE_URL.into()]));
        let cfg = local.config().unwrap();
        assert_eq!((cfg.servers[0].as_str(), cfg.details[0].as_str(), cfg.taddr[0].as_str()), (LOCAL_NODE_URL, LOCAL_NODE_URL, LOCAL_NODE_URL));
        assert_eq!(cfg.checkers, [rocks, stardust], "the servers that send check the node");
        assert_eq!(path(rocks, &cfg.proxy, CallClass::Check), Path::Tor, "the cross-check");
        // Identifying calls still need a Tor, and never go direct by directFor.
        assert!(identifying("direct").config().is_err());
        let mut wrong = identifying("tor");
        wrong.direct_for.push(CallClass::Broadcast);
        assert!(wrong.config().unwrap_err().contains("never go direct"));
        // The old shape still means everything through Tor.
        let cfg = routes("tor", &[rocks, stardust], &[]).config().unwrap();
        assert!(!cfg.proxy.splits() && cfg.servers.len() == 2 && cfg.details == cfg.servers);
        assert!(cfg.checkers.is_empty(), "chunks from each operator in turn must fit together instead");
        assert_eq!(path(rocks, &cfg.proxy, CallClass::Sync), Path::Tor);
    }

    #[test]
    fn local_node_routes() {
        let tor = "socks5h://127.0.0.1:9050";
        // Sync from the local node, broadcast over Tor.
        let cfg = routes(tor, &[LOCAL_NODE_URL], &["https://zec.rocks:443"]).config().unwrap();
        assert_eq!((cfg.servers[0].as_str(), cfg.broadcast[0].as_str()), (LOCAL_NODE_URL, "https://zec.rocks:443"));
        assert!(cfg.tip_poll <= Duration::from_secs(5));
        assert_eq!(cfg.checkers, ["https://zec.rocks:443"]);
        // Only the local node: no proxy needed, and broadcasts go to it too.
        let cfg = routes("", &[LOCAL_NODE_URL], &[]).config().unwrap();
        assert!(cfg.proxy.is_direct() && cfg.broadcast == vec![LOCAL_NODE_URL.to_string()]);
        assert!(cfg.checkers.is_empty());
        // Anything remote still needs Tor; plain http and other modules are refused.
        assert!(routes("", &[LOCAL_NODE_URL], &["https://zec.rocks:443"]).config().is_err());
        assert!(routes(tor, &[LOCAL_NODE_URL], &["http://zec.rocks:80"]).config().is_err());
        // An onion service needs no TLS, but always Tor.
        let onion = format!("http://{}.onion:9067", "a2".repeat(28));
        assert!(routes(tor, &[onion.as_str()], &[]).config().is_ok());
        assert!(routes("", &[onion.as_str()], &[]).config().is_err());
        assert!(routes(tor, &["logos://other_module"], &[]).config().is_err());
        // A server on the user's own network is reached directly, without a proxy.
        let lan = "http://192.168.1.10:9067";
        let cfg = routes("", &[lan], &[]).config().unwrap();
        assert!(cfg.proxy.is_direct() && cfg.tip_poll <= Duration::from_secs(5));
        assert!(!routes(tor, &[lan, "https://zec.rocks:443"], &[]).config().unwrap().proxy.is_direct());
        // A server the user chose to reach without Tor goes around the proxy; the others do not.
        let (rocks, na) = ("https://zec.rocks:443", "https://na.zec.rocks:443");
        let mut r = routes(tor, &[rocks, na], &[]);
        r.direct = vec![rocks.into()];
        let cfg = r.config().unwrap();
        assert!(!cfg.proxy.is_direct() && cfg.proxy.bypasses(rocks) && !cfg.proxy.bypasses(na));
        // With every server direct, no proxy is needed.
        let mut r = routes("", &[rocks], &[]);
        r.direct = vec![rocks.into()];
        assert!(r.config().unwrap().proxy.is_direct());
        // An onion service is reached through Tor only, and "direct" is no proxy at all.
        let mut r = routes(tor, &[onion.as_str()], &[]);
        r.direct = vec![onion.clone()];
        assert!(r.config().is_err());
        assert!(routes("direct", &[rocks], &[]).config().is_err());
        // The built-in Tor, which the node module names `tor`, is reached over IPC.
        let mut r = routes("tor", &[rocks, onion.as_str()], &[]);
        r.direct = vec![rocks.into()];
        let cfg = r.config().unwrap();
        assert!(cfg.proxy.is_tor() && cfg.proxy.bypasses(rocks));
        // An empty broadcast list syncs but leaves nothing to send through.
        let mut r = routes(tor, &[LOCAL_NODE_URL], &[]);
        r.broadcast = Some(vec![]);
        assert!(r.config().unwrap().broadcast.is_empty());

        // Zakura local node + hybrid pruned fallback routes validate over Tor.
        let zakura = crate::net::ipc::ZAKURA_NODE_URL;
        let mut zp = routes(tor, &[zakura], &["https://zec.rocks:443"]);
        zp.local_pruned = true;
        zp.lowest_retained_height = Some(440_000);
        zp.fallback_sync = vec!["https://zec.rocks:443".into()];
        zp.fallback_details = vec!["https://us.zec.stardust.rest:443".into()];
        zp.fallback_taddr = vec!["https://zec.rocks:443".into()];
        let cfg = zp.config().unwrap();
        assert_eq!(cfg.servers[0], zakura);
        assert!(cfg.local_pruned);
        assert_eq!(cfg.lowest_retained_height, Some(440_000));
        assert_eq!(cfg.fallback_sync, vec!["https://zec.rocks:443"]);
        assert_eq!(cfg.checkers, vec!["https://zec.rocks:443"]);
        // Remote fallback without Tor proxy is refused cleanly.
        let mut zp_no_proxy = routes("", &[zakura], &[]);
        zp_no_proxy.local_pruned = true;
        zp_no_proxy.fallback_sync = vec!["https://zec.rocks:443".into()];
        assert!(zp_no_proxy.config().is_err());
    }

    #[test]
    fn the_relay_check_asks_the_local_node_and_never_sends_through_it() {
        let (tor, rocks, stardust) = ("socks5h://127.0.0.1:9050", "https://zec.rocks:443", "https://us.zec.stardust.rest:443");
        // One broadcast server: the node is asked, and a re-send goes back to that server.
        let cfg = routes(tor, &[LOCAL_NODE_URL], &[rocks]).config().unwrap();
        assert_eq!(relay_check(&cfg, rocks), Some((LOCAL_NODE_URL.to_string(), rocks.to_string())));
        // Two: the other is asked, and sent to.
        let cfg = routes(tor, &[LOCAL_NODE_URL], &[rocks, stardust]).config().unwrap();
        assert_eq!(relay_check(&cfg, rocks), Some((stardust.to_string(), stardust.to_string())));
        // Sends through the node itself: it has no one else to ask.
        let cfg = routes("", &[LOCAL_NODE_URL], &[]).config().unwrap();
        assert_eq!(relay_check(&cfg, LOCAL_NODE_URL), None);
        // Identifying: the sync operator is asked over Tor after the other accepted it.
        let cfg = identifying("tor").config().unwrap();
        assert_eq!(relay_check(&cfg, stardust), Some((rocks.to_string(), rocks.to_string())));
    }

    /// Runs a job to its end and panics unless it succeeded.
    fn run(engine: &Engine, kind: &str, params: &Value) {
        let job = engine.start_job(kind, params.to_string());
        let (id, receipt) = (job["jobId"].as_str().unwrap(), job["receipt"].as_str().unwrap());
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let st = engine.jobs().status(id, receipt);
            match st["state"].as_str() {
                Some("done") => return,
                Some("queued" | "running") if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
                _ => panic!("{kind}: {st}"),
            }
        }
    }

    /// A restore starts from a bundled checkpoint, so nothing is fetched; sync only tries.
    fn restore_params() -> Value {
        json!({"network": "mainnet", "name": "r", "password": "pw", "phrase": Phrase::generate().as_str(),
               "birthdayHeight": 3_000_000, "routes": {"proxy": "socks5h://127.0.0.1:9", "servers": ["https://zec.rocks:443"]}})
    }

    #[test]
    fn a_restored_wallet_is_open() {
        let root = tempfile::tempdir().unwrap();
        let engine = Engine::new(root.path().to_path_buf(), Arc::new(|_| {}), Some(10), None);
        run(&engine, "restore_wallet", &restore_params());
        let st = engine.wallet_status();
        assert_eq!((&st["open"], &st["name"]), (&json!(true), &json!("r")), "{st}");
        engine.shutdown();
    }

    #[test]
    fn open_applies_missing_migrations() {
        let root = tempfile::tempdir().unwrap();
        let engine = Engine::new(root.path().to_path_buf(), Arc::new(|_| {}), Some(10), None);
        let params = restore_params();
        run(&engine, "restore_wallet", &params);
        engine.close();
        // A wallet made under 0.23.0-pre.1 lacks 0.23.0's data-only restore_ua_transparent_receivers.
        let dir = WalletDir::new(root.path(), ZNetwork::Main, "r");
        let conn = dir.open_conn(&dir.unlock_db_key("pw").unwrap()).unwrap();
        let id = uuid::Uuid::parse_str("3eb2409c-6b54-476e-aebc-8f769aa8950f").unwrap();
        let id = &id.as_bytes()[..];
        let applied = || conn.query_row("SELECT count(*) FROM schemer_migrations WHERE id = ?1", [id], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(conn.execute("DELETE FROM schemer_migrations WHERE id = ?1", [id]).unwrap(), 1);
        assert_eq!(applied(), 0);

        // data_version moves when another connection commits.
        let data_version = || conn.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0)).unwrap();
        let open = json!({"network": "mainnet", "name": "r", "password": "pw", "routes": params["routes"]});
        let before = data_version();
        run(&engine, "open_wallet", &open);
        engine.close();
        assert_eq!(applied(), 1);
        assert_ne!(data_version(), before);

        // A second open has nothing to apply, and commits nothing.
        let before = data_version();
        run(&engine, "open_wallet", &open);
        engine.close();
        assert_eq!(data_version(), before);
        engine.shutdown();
    }

    #[test]
    fn address_kinds() {
        let t = Engine::address_valid("tmFW7wTNyz1p12KFJizXKM4MRh243MYEj11", "testnet");
        assert_eq!(t["kind"], "transparent");
        let u = Engine::address_valid("utest1n5slzdpnu2pphjvqxwcnyjzmsf87de6z48tkpjz9dsmltzw0wpxkc5h4f55ws3xjna2emxenkq38rt3mtyztr65gmas36zh385hrw59a", "testnet");
        assert_eq!(u["kind"], "unified");
        assert_eq!(u["receivers"]["transparent"], false);
        let other = Engine::address_valid("tmFW7wTNyz1p12KFJizXKM4MRh243MYEj11", "mainnet");
        assert_eq!(other["valid"], false);
        assert_eq!(other["reason"], "this address is for another network");
        assert_eq!(Engine::address_valid("hello", "testnet")["reason"], "not a Zcash address");
    }
}
