//! Logos glue for `zcash_wallet_core_module` (rust-first, `concurrency: "multi"`).
//!
//! Only `zcash_wallet_backend` may call. Structured values cross as JSON strings:
//! `{ ok, ... }` or `{ ok: false, error }`. Secrets arrive as call arguments and
//! leave as return values, never as events.

use std::sync::{Arc, OnceLock};

use logos_rust_sdk::{AboutToUnload, LogosCaller, Shutdown};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::engine::{Engine, Event, Sink};
use crate::gate::{Caller, Callers};

pub trait ZcashWalletCoreModule: Send + Sync + 'static {
    /// `{ ok, version, crates }`.
    fn version(&self) -> String;
    /// Starts `create_wallet`, `restore_wallet`, `open_wallet`, `close_wallet`,
    /// `change_password`, `propose` (`{ send }`), `propose_shielding` (`{ address }`),
    /// `propose_migrate_now`, `sign_and_send` (`{ proposalId, password }`), `plan_migration`,
    /// `sign_migration` (`{ planId, digest, password }`), `pause_migration`,
    /// `resume_migration` or `cancel_migration`. `params` is a JSON object. `{ ok, jobId, receipt }`.
    fn start_job(&self, kind: String, params: String) -> String;
    /// `{ ok, jobId, kind, state: queued|running|done|failed|cancelled, error }`.
    fn job_status(&self, job_id: String, receipt: String) -> String;
    /// `{ ok, result }` once done.
    fn job_result(&self, job_id: String, receipt: String) -> String;
    fn ack_job(&self, job_id: String, receipt: String) -> bool;
    fn cancel_job(&self, job_id: String, receipt: String) -> bool;
    /// `{ ok, wallets: [{ name, network, accountUuid, birthdayHeight, createdAt }] }`.
    fn list_wallets(&self, network: String) -> String;
    /// `{ ok, open, name?, network?, accountUuid?, birthdayHeight? }`.
    fn wallet_status(&self) -> String;
    /// `{ ok, sync: { state, tip, fullyScanned, blocksFetched, blocksScanned, ... } }`.
    fn sync_status(&self) -> String;
    /// Spendable, pending and total per pool, in zatoshis. `shielded` is Ironwood plus
    /// Sapling; Orchard, spend-only after NU6.3, is `orchardToMigrate`.
    fn balances(&self, account: String) -> String;
    /// `{ ok, unified, transparent }`: the current shielded-only Unified Address and
    /// the current transparent address.
    fn addresses(&self, account: String) -> String;
    /// A new diversified shielded address.
    fn new_address(&self, account: String) -> String;
    /// `{ ok, valid, kind: unified|sapling|transparent|tex, shielded, receivers? }` or
    /// `{ ok, valid: false, reason }`.
    fn address_valid(&self, text: String, network: String) -> String;
    /// `{ ok, page, pageSize, rows: [{ txid, kind: received|sent|shielded|migration, height,
    /// pending, expired, expiryHeight, time, delta, fee, pools, memos, to, amountMadePublic }] }`.
    fn history(&self, account: String, page: i64) -> String;
    /// The Orchard-to-Ironwood run, if any: status, counts, ZEC migrated, paused, and
    /// whether it needs approval again.
    fn migration_status(&self) -> String;
    /// The recovery phrase, once, after checking the password.
    fn reveal_seed(&self, password: String) -> String;
    /// The account's Unified Full Viewing Key, after checking the password.
    fn export_viewing_key(&self, account: String, password: String) -> String;

    fn on_context_ready(&self, _ctx: &RustModuleContext) {}
}

pub trait ZcashWalletCoreModuleEvents {
    /// Opened or closed; payload is wallet_status()'s shape.
    fn wallet_state_changed(&self, payload: String);
    /// sync_status()'s `sync` object, at most once a second.
    fn sync_progress(&self, payload: String);
    /// balances()'s shape, when it changes.
    fn balance_changed(&self, payload: String);
    /// migration_status()'s shape, or `{ needsApproval }`, when the run moves.
    fn migration_changed(&self, payload: String);
    fn job_finished(&self, job_id: String, state: String);
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/provider_gen.rs"));

#[derive(Default)]
pub struct ZcashWalletCoreModuleImpl {
    engine: OnceLock<Arc<Engine>>,
    callers: Mutex<Callers>,
}

fn refused() -> String {
    json!({"ok": false, "error": "not authorized"}).to_string()
}

fn not_ready() -> String {
    json!({"ok": false, "error": "starting"}).to_string()
}

impl ZcashWalletCoreModuleImpl {
    fn admitted(&self) -> bool {
        let caller = match logos_rust_sdk::current_caller() {
            LogosCaller::Module { name, .. } => Caller::Module(name),
            LogosCaller::HostAnchor => Caller::Host,
            LogosCaller::Unknown => Caller::Unknown,
            _ => Caller::Other,
        };
        self.callers.lock().unwrap().admits(&caller)
    }

    /// Runs `f` for an admitted caller once the engine exists.
    fn gated(&self, f: impl FnOnce(&Engine) -> Value) -> String {
        if !self.admitted() {
            return refused();
        }
        match self.engine.get() {
            Some(e) => f(e).to_string(),
            None => not_ready(),
        }
    }
}

impl ZcashWalletCoreModule for ZcashWalletCoreModuleImpl {
    fn version(&self) -> String {
        json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "crates": {"zcash_client_backend": "0.25.0", "zcash_client_sqlite": "0.23.0", "zcash_protocol": "0.11.0"},
        })
        .to_string()
    }

    fn start_job(&self, kind: String, params: String) -> String {
        let params = Zeroizing::new(params);
        self.gated(|e| e.start_job(&kind, params.to_string()))
    }

    fn job_status(&self, job_id: String, receipt: String) -> String {
        self.gated(|e| e.jobs().status(&job_id, &receipt))
    }

    fn job_result(&self, job_id: String, receipt: String) -> String {
        self.gated(|e| e.jobs().result(&job_id, &receipt))
    }

    fn ack_job(&self, job_id: String, receipt: String) -> bool {
        self.admitted() && self.engine.get().is_some_and(|e| e.jobs().ack(&job_id, &receipt))
    }

    fn cancel_job(&self, job_id: String, receipt: String) -> bool {
        self.admitted() && self.engine.get().is_some_and(|e| e.jobs().cancel(&job_id, &receipt))
    }

    fn list_wallets(&self, network: String) -> String {
        self.gated(|e| e.list_wallets(&network))
    }

    fn wallet_status(&self) -> String {
        self.gated(|e| e.wallet_status())
    }

    fn sync_status(&self) -> String {
        self.gated(|e| e.sync_status())
    }

    fn balances(&self, _account: String) -> String {
        self.gated(|e| e.balances())
    }

    fn addresses(&self, _account: String) -> String {
        self.gated(|e| e.addresses())
    }

    fn new_address(&self, _account: String) -> String {
        self.gated(|e| e.new_address())
    }

    fn migration_status(&self) -> String {
        self.gated(|e| e.migration_status())
    }

    fn address_valid(&self, text: String, network: String) -> String {
        self.gated(|_| Engine::address_valid(&text, &network))
    }

    fn history(&self, _account: String, page: i64) -> String {
        self.gated(|e| e.history(page.clamp(0, u32::MAX as i64) as u32))
    }

    fn reveal_seed(&self, password: String) -> String {
        let password = Zeroizing::new(password);
        self.gated(|e| e.reveal_seed(&password))
    }

    fn export_viewing_key(&self, _account: String, password: String) -> String {
        let password = Zeroizing::new(password);
        self.gated(|e| e.export_viewing_key(&password))
    }

    fn on_context_ready(&self, ctx: &RustModuleContext) {
        let dir = std::path::PathBuf::from(&ctx.instance_persistence_path);
        crate::storage::init_log(&dir);
        let callers = std::fs::read_to_string(dir.join("callers.json")).ok();
        // A local test chain's upgrade heights, for test harnesses only.
        if let Some(h) = std::fs::read_to_string(dir.join("regtest.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<crate::network::RegtestHeights>(&t).ok())
        {
            crate::network::configure_regtest(&h);
        }
        *self.callers.lock().unwrap() = Callers::from_file(callers.as_deref());
        let sink: Sink = Arc::new(|ev| match ev {
            Event::WalletState(v) => emit_wallet_state_changed(&v.to_string()),
            Event::SyncProgress(v) => emit_sync_progress(&v.to_string()),
            Event::BalanceChanged(v) => emit_balance_changed(&v.to_string()),
            Event::MigrationChanged(v) => emit_migration_changed(&v.to_string()),
            Event::JobFinished { id, state } => emit_job_finished(&id, state),
        });
        // Sapling parameters ship beside the plugin; ZCASH_PARAMS_DIR overrides for development.
        let params = std::env::var_os("ZCASH_PARAMS_DIR").map(std::path::PathBuf::from).or_else(|| {
            let m = std::path::PathBuf::from(&ctx.module_path);
            let parent = m.parent().map(|p| p.to_path_buf());
            [Some(m.clone()), Some(m.join("lib")), parent.clone(), parent.map(|p| p.join("lib"))]
                .into_iter()
                .flatten()
                .find(|d| d.join("sapling-spend.params").is_file())
        });
        crate::net::ipc::register_local_node(crate::net::ipc::ZEBRAD_MODULE, Arc::new(ZebradIpc::default()));
        crate::net::ipc::register_local_node(crate::net::ipc::ZAKURAD_MODULE, Arc::new(ZakuradIpc::default()));
        crate::net::tor::set_tor(Arc::new(TorIpc::default()));
        let _ = self.engine.set(Engine::new(dir.join("wallets"), sink, None, params));
    }
}

/// The built-in Tor over IPC: tor_module's requests, asked after until each answer is in.
/// The client is made on first use and kept: each new one opens its own connection.
#[derive(Default)]
struct TorIpc(std::sync::OnceLock<tor_module::TorModuleClient>);

/// One call to tor_module, which answers each at once.
const TOR_CALL: std::time::Duration = std::time::Duration::from_secs(5);
/// How often a request in flight is asked after.
const TOR_POLL: std::time::Duration = std::time::Duration::from_millis(50);
/// A gRPC call's whole budget at tor_module when it sets none. A call with a grpc-timeout of
/// its own, as a tip poll's or a block range's, gets that, up to tor_module's limit.
const TOR_REQUEST_MS: u64 = 300_000;
const TOR_LIMIT_MS: u64 = 600_000;

type Reply = std::sync::mpsc::SyncSender<Result<String, String>>;

impl TorIpc {
    /// Async, then waited for here: a blocking call waits in a nested event loop on the main
    /// thread, and concurrent ones nest there and return only innermost first.
    fn call(&self, send: impl FnOnce(&tor_module::TorModuleClient, Reply)) -> Result<Value, String> {
        let client = self.0.get_or_init(tor_module::TorModuleClient::new);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        send(client, tx);
        let reply = rx
            .recv_timeout(TOR_CALL + std::time::Duration::from_millis(500))
            .map_err(|_| "tor_module did not answer".to_string())??;
        serde_json::from_str(&reply).map_err(|e| format!("tor_module: {e}"))
    }
}

fn answer(tx: Reply) -> impl FnOnce(Result<String, logos_rust_sdk::LogosError>) + Send + 'static {
    move |r| {
        let _ = tx.send(r.map_err(|e| e.to_string()));
    }
}

impl crate::net::tor::TorRequests for TorIpc {
    fn grpc(&self, url: &str, body: &[u8], key: &str, budget: Option<std::time::Duration>) -> (i32, String, Vec<u8>) {
        use crate::net::tor::{closed, grpc_answer, UNAVAILABLE};
        let unavailable = |e: String| (UNAVAILABLE, e, Vec::new());
        let refused = |v: &Value| unavailable(format!("tor_module: {}", v["error"].as_str().unwrap_or("refused")));
        // tor_module takes 1 s to 10 min.
        let timeout_ms = budget.map_or(TOR_REQUEST_MS, |b| b.as_millis().clamp(1_000, TOR_LIMIT_MS.into()) as u64);
        let spec = serde_json::json!({
            "method": "POST", "url": url, "http2": true, "isolation": key, "timeoutMs": timeout_ms,
            "headers": [["content-type", "application/grpc"], ["te", "trailers"]],
        })
        .to_string();
        let id = match self.call(|c, tx| c.request_async_with_timeout(&spec, body, TOR_CALL, answer(tx))) {
            Ok(v) if v["ok"] == true => v["request"].as_str().unwrap_or_default().to_string(),
            Ok(v) => return refused(&v),
            Err(e) => return unavailable(e),
        };
        loop {
            // Unloading: tor_module drops the request once its timeout passes.
            if closed() {
                return unavailable("the wallet is unloading".into());
            }
            std::thread::sleep(TOR_POLL);
            match self.call(|c, tx| c.response_async_with_timeout(&id, TOR_CALL, answer(tx))) {
                Ok(v) if v["ok"] == true && v["state"] == "pending" => continue,
                Ok(v) if v["ok"] == true => return grpc_answer(&v),
                Ok(v) => return refused(&v),
                Err(e) => return unavailable(e),
            }
        }
    }
}

/// zebrad_module and zakurad_module, OPTIONAL dependencies: local nodes reached over Logos IPC.
/// Failures to reach either answer as UNAVAILABLE, which the sync loop backs off from.
const LOCAL_NODE_BUDGET: std::time::Duration = std::time::Duration::from_secs(150);

type IpcReply = std::sync::mpsc::SyncSender<Result<String, logos_rust_sdk::LogosError>>;

fn ipc_grpc_call(module: &str, send: impl FnOnce(IpcReply)) -> (i32, String, Vec<u8>) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let unavailable = |e: String| (14, e, Vec::new());
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    send(tx);
    let reply = match rx.recv_timeout(LOCAL_NODE_BUDGET + std::time::Duration::from_secs(5)) {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return unavailable(format!("{module}: {e}")),
        Err(_) => return unavailable(format!("{module} did not answer")),
    };
    let v: Value = match serde_json::from_str(&reply) {
        Ok(v) => v,
        Err(e) => return unavailable(format!("{module}: {e}")),
    };
    if v["ok"] != true {
        return unavailable(v["error"].as_str().unwrap_or(&format!("{module} refused the call")).to_string());
    }
    let out = v["body"].as_str().and_then(|s| b64.decode(s).ok()).unwrap_or_default();
    (v["status"].as_i64().unwrap_or(2) as i32, v["message"].as_str().unwrap_or("").to_string(), out)
}

#[derive(Default)]
struct ZebradIpc(std::sync::OnceLock<zebrad_module::ZebradModuleClient>);

impl crate::net::ipc::GrpcCall for ZebradIpc {
    fn call(&self, path: &str, body: &[u8]) -> (i32, String, Vec<u8>) {
        use base64::Engine;
        let payload = base64::engine::general_purpose::STANDARD.encode(body);
        let client = self.0.get_or_init(zebrad_module::ZebradModuleClient::new);
        ipc_grpc_call(crate::net::ipc::ZEBRAD_MODULE, |tx| {
            client.grpc_async_with_timeout(path, &payload, LOCAL_NODE_BUDGET, move |r| {
                let _ = tx.send(r);
            });
        })
    }
}

#[derive(Default)]
struct ZakuradIpc(std::sync::OnceLock<zakurad_module::ZakuradModuleClient>);

impl crate::net::ipc::GrpcCall for ZakuradIpc {
    fn call(&self, path: &str, body: &[u8]) -> (i32, String, Vec<u8>) {
        use base64::Engine;
        let payload = base64::engine::general_purpose::STANDARD.encode(body);
        let client = self.0.get_or_init(zakurad_module::ZakuradModuleClient::new);
        ipc_grpc_call(crate::net::ipc::ZAKURAD_MODULE, |tx| {
            client.grpc_async_with_timeout(path, &payload, LOCAL_NODE_BUDGET, move |r| {
                let _ = tx.send(r);
            });
        })
    }
}

impl AboutToUnload for ZcashWalletCoreModuleImpl {
    /// Stops sync between bounded steps and joins the threads, well inside the
    /// host's grace period. Local-node calls are answered first: they run on this thread.
    /// Calls to tor_module in flight end within 0.3 s, and none starts after.
    fn about_to_unload(&self) -> Shutdown {
        crate::net::ipc::close();
        crate::net::tor::close(std::time::Duration::from_millis(300));
        if let Some(e) = self.engine.get() {
            e.shutdown();
        }
        Shutdown::Synchronous
    }
}

#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    logos_install!(ZcashWalletCoreModuleImpl);
}
