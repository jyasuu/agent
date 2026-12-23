use crate::audit::{AuditEntry, AuditLog};
use crate::config::Config;
use crate::gate::Gate;
use crate::plugin::PluginHost;
use crate::router;
use crate::schedule::{self, Cron};
use crate::store::Fire;
use crate::watchdog;
use crate::provider::ModelProvider;
use crate::runner::{Approver, Outcome, Runner};
use crate::source::EventSourceHost;
use crate::store::Store;
use anyhow::{bail, Result};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Sessions in these states are done as far as the daemon is concerned.
/// A paused session goes back to "queued", so it is not counted here.
const FINISHED: [&str; 4] = ["completed", "suspended", "failed", "interrupted"];

/// After a Router step ends in a stop (a model error, a cap), wait this long before trying it again.
const ROUTER_RETRY: Duration = Duration::from_secs(30);

/// After a delivery round leaves notices unacknowledged, wait this long before the sink is tried again.
const NOTIFY_RETRY: Duration = Duration::from_secs(10);

pub struct DaemonOpts {
    /// How often the daemon looks for new events and free workers.
    pub tick: Duration,
    /// Return once this many sessions have finished and nothing is running.
    /// None means run until shutdown. Mostly for tests and one-off batch runs.
    pub stop_after_finished: Option<u64>,
    /// Print one line per session start and finish to stderr.
    pub verbose: bool,
}

impl Default for DaemonOpts {
    fn default() -> Self {
        Self { tick: Duration::from_millis(500), stop_after_finished: None, verbose: false }
    }
}

pub struct Daemon {
    pub cfg: Arc<Config>,
    pub store: Arc<Store>,
    pub audit: Arc<AuditLog>,
    pub provider: Arc<dyn ModelProvider>,
    pub approver: Arc<dyn Approver>,
    pub home: PathBuf,
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Daemon {
    /// The daemon loop. Each event becomes its own session with its own plugin
    /// processes, so one runaway task cannot touch another. At most
    /// `max_concurrent_sessions` run at once.
    pub fn run(&self, shutdown: Arc<AtomicBool>, opts: DaemonOpts) -> Result<()> {
        let stop_file = self.home.join("stop");
        let _ = std::fs::remove_file(&stop_file);

        // Sessions still marked running were left by a process that died. Their
        // unfinished tool calls are repaired (never re-run) when they resume.
        let recovered = self.store.recover_running()?;
        if recovered > 0 && opts.verbose {
            eprintln!("recovered {recovered} session(s) left running by a crash");
        }

        // The config file is watched while running. When you edit it, new sessions use the new
        // settings (plugins, MCP servers, grants, budgets), and event sources are started, stopped or
        // restarted to match, with no daemon restart. Sessions already running keep the settings they
        // began with, apart from installed plugins, which they pick up between turns.
        let mut cfg = Arc::clone(&self.cfg);
        let config_path = self.home.join("config.json");
        let mut stamp = config_stamp(&config_path);
        let mut sources = EventSourceHost::start(&cfg.sources, &cfg.workspace)?;
        sources.set_filters(cfg.filters.clone());
        sources.set_routed(cfg.router.enabled);
        let active = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        // The Router has its own slot: it never counts against `max_concurrent_sessions`, so coordination
        // cannot starve real work, and a stuck Router cannot hold a Worker slot.
        let mut router_handle: Option<std::thread::JoinHandle<()>> = None;
        let mut router_retry_at = Instant::now();
        // The Watchdog has a slot of its own too, and so does the notifier: neither takes a Worker slot.
        let mut watchdog_handle: Option<std::thread::JoinHandle<()>> = None;
        let mut notify_handle: Option<std::thread::JoinHandle<bool>> = None;
        let mut notify_retry_at = Instant::now();
        let mut printed_notice = self.store.max_notice_id()?;

        loop {
            if stop_file.exists() {
                let _ = std::fs::remove_file(&stop_file);
                shutdown.store(true, Ordering::SeqCst);
            }
            if shutdown.load(Ordering::SeqCst) {
                break;
            }

            let now_stamp = config_stamp(&config_path);
            if now_stamp != stamp {
                stamp = now_stamp;
                match Config::load(&config_path) {
                    Ok(new) => {
                        sources.set_filters(new.filters.clone());
                        sources.set_routed(new.router.enabled);
                        for note in sources.reload(&new.sources, &new.workspace) {
                            if opts.verbose {
                                eprintln!("config reloaded: {note}");
                            }
                        }
                        if opts.verbose {
                            eprintln!("config reloaded: new sessions will use it");
                        }
                        cfg = Arc::new(new);
                    }
                    // A half-written or invalid file must not stop the daemon: keep what works.
                    Err(e) => {
                        if opts.verbose {
                            eprintln!("config changed but cannot be used, keeping the previous one: {e:#}");
                        }
                    }
                }
            }
            let cap = cfg.max_concurrent_sessions.max(1);

            sources.drain(&self.store, &self.audit, 32)?;
            for (id, fire) in self.fire_schedules(&cfg, crate::store::now())? {
                if opts.verbose {
                    match fire {
                        Fire::Fired(sid) => eprintln!("schedule {id}: started session {sid}"),
                        Fire::Skipped(why) => eprintln!("schedule {id}: skipped, {why}"),
                        Fire::Already => {}
                    }
                }
            }
            handles.retain(|h: &std::thread::JoinHandle<()>| !h.is_finished());

            while active.load(Ordering::SeqCst) < cap {
                let Some(sid) = self.store.claim_next()? else { break };
                active.fetch_add(1, Ordering::SeqCst);
                handles.push(self.spawn_worker(sid, Arc::clone(&cfg), Arc::clone(&active), Arc::clone(&shutdown), opts.verbose));
            }

            // The Router's step. One at a time, in its own thread.
            if router_handle.as_ref().map(|h| h.is_finished()).unwrap_or(false) {
                let _ = router_handle.take().map(|h| h.join());
                if let Ok(rsid) = self.store.ensure_router_session() {
                    if self.store.status(rsid).map(|s| s == "suspended").unwrap_or(false) {
                        router_retry_at = Instant::now() + ROUTER_RETRY;
                    }
                }
            }
            if cfg.router.enabled && router_handle.is_none() {
                router_handle = self.start_router_step(&cfg, &shutdown, opts.verbose, router_retry_at)?;
            }

            // The Watchdog's run, one at a time, in its own thread.
            if watchdog_handle.as_ref().map(|h| h.is_finished()).unwrap_or(false) {
                let _ = watchdog_handle.take().map(|h| h.join());
            }
            if watchdog_handle.is_none() {
                watchdog_handle = self.start_watchdog_run(&cfg, &shutdown, opts.verbose)?;
            }

            // The notifier: unacknowledged notices go to the sink, one round at a time, off the daemon's thread.
            if notify_handle.as_ref().map(|h| h.is_finished()).unwrap_or(false) {
                if let Some(h) = notify_handle.take() {
                    if !h.join().unwrap_or(false) {
                        notify_retry_at = Instant::now() + NOTIFY_RETRY;
                    }
                }
            }
            if let Some(sink) = cfg.notify.sink.clone() {
                if notify_handle.is_none() && Instant::now() >= notify_retry_at && !self.store.pending_notices(1)?.is_empty() {
                    let (store, workspace, timeout) = (Arc::clone(&self.store), cfg.workspace.clone(), Duration::from_secs(cfg.notify.timeout_secs));
                    let verbose = opts.verbose;
                    notify_handle = Some(std::thread::spawn(move || match crate::notify::deliver(&store, &sink, &workspace, timeout) {
                        Ok(_) => store.pending_notices(1).map(|p| p.is_empty()).unwrap_or(false),
                        Err(e) => {
                            if verbose {
                                eprintln!("notifier: {e:#}");
                            }
                            false
                        }
                    }));
                }
            }
            // The terminal route: with -v the daemon prints notices as they appear.
            if opts.verbose {
                for n in self.store.notices_after(printed_notice, 20)? {
                    eprintln!("notice {} [{}/{}] {}", n.id, n.kind, n.severity, n.text.replace('\n', " "));
                    printed_notice = n.id;
                }
            }

            if let Some(n) = opts.stop_after_finished {
                let helpers_quiet = watchdog_handle.is_none()
                    && self.store.watchdog_queued()? == 0
                    && notify_handle.is_none()
                    && (cfg.notify.sink.is_none() || self.store.pending_notices(1)?.is_empty() || Instant::now() < notify_retry_at);
                let router_quiet = !cfg.router.enabled || (router_handle.is_none() && self.store.router_inbox_len()? == 0 && !self.store.router_needs_resume(self.store.ensure_router_session()?)?);
                if active.load(Ordering::SeqCst) == 0 && router_quiet && helpers_quiet && self.store.count_sessions(&FINISHED)? >= n {
                    break;
                }
            }
            std::thread::sleep(opts.tick);
        }

        // Tell running sessions to pause, then wait for them. They go back to
        // the queue and pick up where they left off on the next start.
        shutdown.store(true, Ordering::SeqCst);
        for h in handles {
            let _ = h.join();
        }
        if let Some(h) = router_handle {
            let _ = h.join();
        }
        if let Some(h) = watchdog_handle {
            let _ = h.join();
        }
        if let Some(h) = notify_handle {
            let _ = h.join();
        }
        Ok(())
    }

    /// Start the sessions whose minute has come. Called every tick with the real time; a test calls it with a time of
    /// its own. A schedule fires for its minute and never again for it (the slot is stored, so a restart cannot repeat
    /// it), is skipped while its previous run is going, and is not made up after downtime. Each decision is audited.
    pub fn fire_schedules(&self, cfg: &Config, now: i64) -> Result<Vec<(String, Fire)>> {
        let slot = schedule::slot_of(now);
        let mut out = Vec::new();
        for s in &cfg.schedules {
            let Ok(cron) = Cron::parse(&s.cron) else { continue };
            if !cron.matches(slot) {
                continue;
            }
            let (role, payload) = if s.template == cfg.watchdog.template {
                ("watchdog", format!("Scheduled check '{}' at {}. Look over the system with inspect and report real problems with notify.", s.id, schedule::utc_label(slot)))
            } else {
                ("worker", format!("Scheduled run of '{}' (schedule '{}') at {}.", s.template, s.id, schedule::utc_label(slot)))
            };
            let fire = self.store.schedule_fire(&s.id, slot, role, &s.template, &payload)?;
            let (sid, decision, reason) = match &fire {
                Fire::Already => continue,
                Fire::Fired(sid) => (*sid, "fired", format!("slot {} ({})", slot, schedule::utc_label(slot))),
                Fire::Skipped(why) => (0, "skipped", format!("slot {}: {why}", slot)),
            };
            self.audit.append(&AuditEntry {
                session_id: sid,
                plugin: "core".into(),
                tool: "schedule".into(),
                capability: "schedule:fire".into(),
                tier: "reversible".into(),
                decision: decision.into(),
                reason,
                args: json!({ "schedule": s.id, "template": s.template, "slot": slot }).to_string(),
            })?;
            out.push((s.id.clone(), fire));
        }
        Ok(out)
    }

    /// Start the Watchdog's next queued run, if there is one and its own cap and the global caps allow. A run that
    /// cannot start is closed at once and says why, so it never holds its schedule's "previous run is going" open.
    fn start_watchdog_run(&self, cfg: &Arc<Config>, shutdown: &Arc<AtomicBool>, verbose: bool) -> Result<Option<std::thread::JoinHandle<()>>> {
        if self.store.watchdog_queued()? == 0 {
            return Ok(None);
        }
        let Some(sid) = self.store.claim_next_watchdog()? else { return Ok(None) };
        let spent = self.store.watchdog_spend_today()?;
        let (gt, gc) = self.store.global_spend()?;
        let refused = if spent >= cfg.watchdog.daily_cost_cap {
            // A silent Watchdog is itself a fault the owner should hear about, once a day.
            let _ = self.store.add_notice(
                "watchdog",
                "watchdog-capped",
                "warning",
                &format!("The Watchdog did not run: its daily cost cap (${:.2}) is reached, so nothing is watching until the next UTC day or until you raise watchdog.daily_cost_cap.", cfg.watchdog.daily_cost_cap),
                Some(sid),
                Some(86_400),
            );
            Some(format!("Watchdog daily cost cap reached (${spent:.4}/${:.2})", cfg.watchdog.daily_cost_cap))
        } else if gt >= cfg.global_budget.max_tokens || gc >= cfg.global_budget.max_cost_usd {
            Some("global budget reached".to_string())
        } else {
            None
        };
        if let Some(why) = refused {
            self.store.append_log(sid, "note", json!({ "text": format!("not run: {why}") }))?;
            self.store.set_status(sid, "suspended")?;
            if verbose {
                eprintln!("watchdog {sid}: not run, {why}");
            }
            return Ok(None);
        }
        // Lean, like the Router: it holds nothing that needs a plugin process.
        let mut lean = (**cfg).clone();
        lean.plugins.clear();
        lean.extra_plugins.clear();
        lean.home = PathBuf::new();
        let (store, audit, provider, approver) = (Arc::clone(&self.store), Arc::clone(&self.audit), Arc::clone(&self.provider), Arc::clone(&self.approver));
        let (home, shutdown) = (self.home.clone(), Arc::clone(shutdown));
        Ok(Some(std::thread::spawn(move || {
            let outcome: Result<Outcome> = (|| {
                let mut host = PluginHost::start_for(&lean)?;
                let gate = Gate::new(&lean.workspace, &watchdog::watchdog_grants(&lean), &[home.clone()]);
                let mut runner = Runner {
                    cfg: &lean,
                    store: &store,
                    audit: &audit,
                    provider: provider.as_ref(),
                    approver: approver.as_ref(),
                    host: &mut host,
                    gate: &gate,
                    shutdown: Some(&shutdown), stream_sink: None,
                };
                runner.run_session(sid)
            })();
            let problem = match &outcome {
                Ok(Outcome::Suspended { reason, .. }) => Some(reason.clone()),
                Err(e) => {
                    let _ = store.append_log(sid, "note", json!({ "text": format!("watchdog error: {e:#}") }));
                    let _ = store.set_status(sid, "failed");
                    Some(format!("{e:#}"))
                }
                _ => None,
            };
            // A Watchdog that cannot run leaves the owner unwatched without knowing it.
            if let Some(why) = problem {
                let _ = store.add_notice(
                    "watchdog",
                    "watchdog-run-failed",
                    "warning",
                    &format!("A Watchdog run did not finish: {}", crate::compact::clip(&why, 400)),
                    Some(sid),
                    Some(lean.watchdog.repeat_after_secs as i64),
                );
            }
            if verbose {
                match &outcome {
                    Ok(o) => eprintln!("watchdog {sid}: {}", describe(o)),
                    Err(e) => eprintln!("watchdog {sid}: failed: {e:#}"),
                }
            }
        })))
    }

    /// Start one Router step if there is something for it to do: events waiting in its inbox, or an
    /// earlier step that was cut off (a crash, a shutdown) and can be resumed from its log. Events stay in
    /// the inbox while the Router is capped, backing off after a failure, or down, so an outage delays
    /// work and loses nothing. Returns the running step's thread.
    fn start_router_step(&self, cfg: &Arc<Config>, shutdown: &Arc<AtomicBool>, verbose: bool, retry_at: Instant) -> Result<Option<std::thread::JoinHandle<()>>> {
        let rsid = self.store.ensure_router_session()?;
        // Its own cap, and the global ones. Neither stops anything but the Router here.
        if self.store.router_spend_today()? >= cfg.router.daily_cost_cap {
            return Ok(None);
        }
        let (gt, gc) = self.store.global_spend()?;
        if gt >= cfg.global_budget.max_tokens || gc >= cfg.global_budget.max_cost_usd {
            return Ok(None);
        }
        let stopped = self.store.status(rsid)? == "suspended";
        if stopped && Instant::now() < retry_at {
            return Ok(None);
        }
        let pending = self.store.router_inbox_len()? > 0;
        // A Router that was just rolled over holds a note nobody has answered: it carries on even with nothing new.
        let resume = self.store.router_needs_resume(rsid)?;
        if !pending && !stopped && !resume {
            return Ok(None);
        }
        self.store.clear_interrupt(rsid)?;
        if pending {
            let n = self.store.take_router_batch(rsid, cfg.router.max_batch.max(1), &router::format_batch)?.len();
            if verbose {
                eprintln!("router: {n} event(s) shown");
            }
        }
        // The step is claimed: from here a crash leaves the Router "running", which recovery turns into a step to resume.
        self.store.set_status(rsid, "running")?;
        // A lean view of the config for the Router: no plugin tools and no installed plugins. It holds no
        // file or execution capability, so starting those processes would only widen what it can be hurt by.
        let mut lean = (**cfg).clone();
        lean.plugins.clear();
        lean.extra_plugins.clear();
        lean.home = PathBuf::new();
        let (store, audit, provider, approver) = (Arc::clone(&self.store), Arc::clone(&self.audit), Arc::clone(&self.provider), Arc::clone(&self.approver));
        let (home, shutdown) = (self.home.clone(), Arc::clone(shutdown));
        Ok(Some(std::thread::spawn(move || {
            let outcome: Result<Outcome> = (|| {
                let mut host = PluginHost::start_for(&lean)?;
                let gate = Gate::new(&lean.workspace, &router::router_grants(&lean), &[home.clone()]);
                let mut runner = Runner {
                    cfg: &lean,
                    store: &store,
                    audit: &audit,
                    provider: provider.as_ref(),
                    approver: approver.as_ref(),
                    host: &mut host,
                    gate: &gate,
                    shutdown: Some(&shutdown), stream_sink: None,
                };
                runner.run_session(rsid)
            })();
            match outcome {
                Ok(o) => {
                    if verbose {
                        eprintln!("router: {}", describe(&o));
                    }
                }
                Err(e) => {
                    let _ = store.append_log(rsid, "note", json!({ "text": format!("router step error: {e:#}") }));
                    let _ = store.set_status(rsid, "suspended");
                    if verbose {
                        eprintln!("router: step failed: {e:#}");
                    }
                }
            }
        })))
    }

    fn spawn_worker(
        &self,
        sid: i64,
        cfg: Arc<Config>,
        active: Arc<AtomicUsize>,
        shutdown: Arc<AtomicBool>,
        verbose: bool,
    ) -> std::thread::JoinHandle<()> {
        let store = Arc::clone(&self.store);
        let audit = Arc::clone(&self.audit);
        let provider = Arc::clone(&self.provider);
        let approver = Arc::clone(&self.approver);
        let home = self.home.clone();
        std::thread::spawn(move || {
            let _guard = ActiveGuard(active);
            if verbose {
                eprintln!("session {sid}: started");
            }
            let outcome: Result<Outcome> = (|| {
                let mut host = PluginHost::start_for(&cfg)?;
                // The owner's grants, or for a Worker the Router dispatched, its template's cut down to them.
                let grants = router::session_grants(&cfg, &store, sid)?;
                let gate = Gate::new(&cfg.workspace, &grants, &[home.clone()]);
                let mut runner = Runner {
                    cfg: &cfg,
                    store: &store,
                    audit: &audit,
                    provider: provider.as_ref(),
                    approver: approver.as_ref(),
                    host: &mut host,
                    gate: &gate,
                    shutdown: Some(&shutdown), stream_sink: None,
                };
                runner.run_session(sid)
            })();
            // The owner hears about the ways a Worker ends that need them, through the notifier and not through any agent.
            match &outcome {
                Ok(Outcome::Completed { .. }) if store.flagged_unverified(sid) => {
                    let _ = store.add_notice("unverified", &format!("unverified-{sid}"), "warning", &format!("Session {sid} finished but the verifier could not confirm the result [unverified]. `agent log {sid}` shows what it did."), Some(sid), None);
                }
                Ok(Outcome::Suspended { reason, .. }) => {
                    let _ = store.add_notice("worker_ended", &format!("worker-{sid}"), "warning", &format!("Session {sid} suspended: {}. `agent resume {sid}` or `agent requeue {sid}` continues it.", crate::compact::clip(reason, 400)), Some(sid), None);
                }
                Err(e) => {
                    let _ = store.add_notice("worker_ended", &format!("worker-{sid}"), "critical", &format!("Session {sid} failed: {}", crate::compact::clip(&format!("{e:#}"), 400)), Some(sid), None);
                }
                _ => {}
            }
            // A Worker the Router dispatched tells the Router how it ended; the Router, not the Worker, tells the owner.
            let dispatched = cfg.router.enabled && store.session_info(sid).ok().flatten().map(|i| i.template.is_some()).unwrap_or(false);
            match outcome {
                Ok(o) => {
                    if dispatched {
                        let note = match &o {
                            Outcome::Completed { summary } => {
                                let flag = store
                                    .load_log(sid)
                                    .ok()
                                    .and_then(|l| l.iter().rev().find(|e| e.kind == "final").and_then(|e| e.payload["verification"].as_str().map(str::to_string)))
                                    .filter(|v| v != "pass")
                                    .map(|_| " [unverified]")
                                    .unwrap_or("");
                                Some(format!("Worker agent-{sid} completed{flag}. Result: {}", crate::compact::clip(summary, 1500)))
                            }
                            Outcome::Suspended { reason, .. } => Some(format!("Worker agent-{sid} suspended: {}", crate::compact::clip(reason, 500))),
                            Outcome::Interrupted => Some(format!("Worker agent-{sid} was interrupted")),
                            // Back in the queue; it resumes on the next start and reports then.
                            Outcome::Paused => None,
                            // Only the Router rolls over.
                            Outcome::RolledOver { .. } => None,
                        };
                        if let Some(t) = note {
                            let _ = store.add_worker_report(sid, "worker_result", &t);
                        }
                    }
                    if verbose {
                        eprintln!("session {sid}: {}", describe(&o));
                    }
                }
                Err(e) => {
                    let _ = store.append_log(sid, "note", json!({ "text": format!("worker error: {e:#}") }));
                    let _ = store.set_status(sid, "failed");
                    if dispatched {
                        let _ = store.add_worker_report(sid, "worker_result", &format!("Worker agent-{sid} failed: {}", crate::compact::clip(&format!("{e:#}"), 500)));
                    }
                    if verbose {
                        eprintln!("session {sid}: failed: {e:#}");
                    }
                }
            }
        })
    }
}

fn describe(o: &Outcome) -> String {
    match o {
        Outcome::Completed { .. } => "completed".into(),
        Outcome::Suspended { reason, .. } => format!("suspended ({reason})"),
        Outcome::Interrupted => "interrupted".into(),
        Outcome::Paused => "paused for shutdown".into(),
        Outcome::RolledOver { new_session } => format!("rolled over to session {new_session}"),
    }
}

/// Only one daemon may run per home directory, because crash recovery assumes any
/// session marked running belongs to a dead process. The lock is a pid file that
/// is ignored when its process is gone (Linux: checks /proc).
pub struct DaemonLock {
    path: PathBuf,
}

impl DaemonLock {
    pub fn acquire(home: &Path) -> Result<Self> {
        let path = home.join("daemon.pid");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                if Path::new(&format!("/proc/{pid}")).exists() {
                    bail!("a daemon is already running (pid {pid})");
                }
            }
            let _ = std::fs::remove_file(&path);
        }
        std::fs::write(&path, std::process::id().to_string())?;
        Ok(Self { path })
    }
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Size and modification time of the config file, to notice an edit cheaply.
fn config_stamp(path: &Path) -> Option<(std::time::SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}
