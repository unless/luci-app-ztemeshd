//! Tiny Unix-domain-socket RPC bridge for the LuCI rpcd shim.
//!
//! No TCP port is opened.  `ztemeshd --rpcd` sends
//! `{"method": "...", "body": {...}}` to `/run/ztemeshd/rpcd.sock` and reads
//! back one JSON value.  The standalone Web UI and all `/api/*` routes are gone.

use crate::engine::Engine;
use crate::json::{self, Value};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Bound the local RPC bridge: one thread and at most 64 KiB per request.
const MAX_CLIENTS: usize = 16;
const MAX_REQUEST: u64 = 64 * 1024;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

fn dispatch(engine: &Arc<Engine>, method: &str, body: &Value) -> Value {
    match method {
        "status" => engine.status_wrapper(),
        "devices" => {
            let s = engine.state.read().unwrap_or_else(|e| e.into_inner());
            crate::obj! {
                "epoch" => s.epoch,
                "devices" => s.devices.iter().map(|d| d.to_json()).collect::<Vec<_>>()
            }
        }
        "restart" => {
            let (r, note) = engine.restart_controller();
            crate::obj! { "result" => r, "note" => note }
        }
        "reboot_node" => {
            let mac = body.str_of("mac");
            let (r, note) = engine.reboot_node(&mac);
            engine.record_action("reboot", &mac, r, &note);
            crate::obj! { "result" => r, "note" => note }
        }
        "light_node" => {
            let mac = body.str_of("mac");
            let on = body.bool_of("on").unwrap_or(false);
            let (r, note) = engine.light_node(&mac, on);
            engine.record_action("light", &mac, r, &note);
            crate::obj! { "result" => r, "note" => note }
        }
        "forget_node" => {
            let mac = body.str_of("mac");
            let (r, note) = engine.forget_node(&mac);
            engine.record_action("forget", &mac, r, &note);
            crate::obj! { "result" => r, "note" => note }
        }
        // Instant ban/kick from the per-station buttons in LuCI -- no UCI write,
        // no "save & apply" required.
        "client_action" => {
            let mac = body.str_of("mac");
            let action = body.str_of("action");
            let (r, note) = engine.client_action_now(&mac, &action);
            if r == 0 { engine.record_action(&action, &mac, r, &note); }
            crate::obj! { "result" => r, "note" => note }
        }
        _ => crate::obj! { "error" => "method not found" },
    }
}

fn handle(stream: UnixStream, engine: Arc<Engine>) {
    ACTIVE.fetch_add(1, Ordering::SeqCst);
    handle_inner(stream, engine);
    ACTIVE.fetch_sub(1, Ordering::SeqCst);
}

fn handle_inner(mut stream: UnixStream, engine: Arc<Engine>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let mut raw = Vec::new();
    if (&mut stream).take(MAX_REQUEST + 1).read_to_end(&mut raw).is_err() { return; }
    if raw.len() as u64 > MAX_REQUEST {
        let _ = stream.write_all(b"{\"error\":\"request too large\"}");
        return;
    }
    let text = String::from_utf8_lossy(&raw);
    let out = match json::parse(&text) {
        Ok(req) => {
            let method = req.str_of("method");
            let body = req.get("body").cloned().unwrap_or_else(|| crate::obj! {});
            dispatch(&engine, &method, &body)
        }
        Err(_) => crate::obj! { "error" => "bad request" },
    };
    let reply = json::stringify(&out);
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

pub fn serve(engine: Arc<Engine>, run_dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(run_dir)?;
    let path = run_dir.join("rpcd.sock");
    // Never steal a socket a live controller is still serving.  The old code
    // unlinked and rebound unconditionally: a second instance (e.g. an
    // accidental bare `ztemeshd --help`) left the first one bound to an
    // unlinked inode, and once the second instance exited the path pointed at
    // a dead socket -- `ubus call luci.ztemeshd status` then failed with
    // "Connection refused" and the whole LuCI page went dead until the daemon
    // was restarted.  The instance lock in main.rs already prevents this; this
    // is the second line of defence for anything that reaches serve() anyway.
    if std::os::unix::net::UnixStream::connect(&path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("{} is already served by a live ztemeshd", path.display()),
        ));
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    eprintln!("ztemeshd rpcd bridge listening on unix socket {} (no TCP port)", path.display());
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                if ACTIVE.load(Ordering::SeqCst) >= MAX_CLIENTS {
                    eprintln!("rpcd bridge: too many concurrent clients");
                    continue; // dropping the stream closes the connection
                }
                let e = engine.clone();
                std::thread::spawn(move || handle(stream, e));
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
    Ok(())
}
