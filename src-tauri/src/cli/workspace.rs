// SPDX-License-Identifier: Apache-2.0
//! In-process desktop commands for local automation. There is no external IPC listener.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsString,
    io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _},
    path::Path,
    sync::{Arc, Mutex, OnceLock, mpsc},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tauri::{
    AppHandle, Listener as _, Manager as _,
    http::{HeaderMap, HeaderValue},
    ipc::{CallbackFn, InvokeBody, InvokeResponse, InvokeResponseBody},
    webview::InvokeRequest,
};
use tauri_specta::{BuilderConfiguration, LanguageExt};
use zeroize::Zeroizing;

use super::Failure;
use crate::profile_context::{NativeProfiles, PROFILE_HEADER};

const LIMIT: u64 = 8 * 1024 * 1024;
const PREFERENCES: &str = "interface_preferences";
const HELP: &str = r#"Usage:
  sssh workspace list
  sssh workspace describe <operation>
  sssh workspace run <operation>    Read one JSON argument object from stdin
  sssh workspace shell              Read one JSON request per line until EOF

Use native command names and camelCase argument keys. List and describe do
not open local data. Keep passwords out of command lines and shell history.
Use a protected input stream for credentials and protect all command output.
Use shell to keep reviews, account selection, sessions and transfers alive.
Each request needs a positive integer id and an op. For example:
  {"id":1,"op":"account_profiles_snapshot"}
  {"id":2,"op":"subscribe","args":{"events":["store-changed"]}}
  {"id":3,"op":"inventory_hosts","args":{"source":{"kind":"all"},"query":""}}
  {"id":4,"op":"interface_preferences","args":{"language":"zh-Hans"}}

Replies carry id, ok and result or error. An optional generation string pins
a request to one profile opening. Send background:true to leave a request
running while sending other commands. Resolve all pending work before EOF.
session_connect runs in the background in shell. Omit its messages argument.
Channel records contain channel (the request id), index and message. Decode
message.base64 and check the first 16 bytes against the active transport UUID
before using the remaining terminal output. Subscription records contain
event and payload. A shell supports 64 terminals and 32 other background
calls. Foreground commands remain available when both limits are reached.
"#;

#[derive(Default)]
struct Registry {
    commands: BTreeMap<String, Operation>,
    events: BTreeSet<String>,
}

#[derive(Serialize)]
struct Operation {
    description: String,
    arguments: Vec<String>,
}

// Read the registry used to build Tauri's handler, not a second command list.
// Only the registered application operations are eligible. Plugins are not.
struct Inspect<'a>(&'a mut Registry);

impl LanguageExt for Inspect<'_> {
    type Error = io::Error;
    fn export(self, config: &BuilderConfiguration, _: &Path) -> io::Result<()> {
        for command in &config.commands {
            self.0.commands.insert(
                command.name().to_owned(),
                Operation {
                    description: command.docs.trim().to_owned(),
                    arguments: command.args().iter().map(|(name, _)| camel(name)).collect(),
                },
            );
        }
        self.0.events.extend(config.events.keys().map(|name| (*name).to_owned()));
        Ok(())
    }
}

fn camel(name: &str) -> String {
    let mut output = String::new();
    let mut upper = false;
    for c in name.trim_start_matches('_').chars() {
        if c == '_' {
            upper = !output.is_empty();
        } else {
            output.push(if upper { c.to_ascii_uppercase() } else { c });
            upper = false;
        }
    }
    output
}

fn registry() -> Result<&'static Registry, Failure> {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    if let Some(registry) = REGISTRY.get() {
        return Ok(registry);
    }
    let mut registry = Registry::default();
    crate::ipc().export(Inspect(&mut registry), Path::new(""))?;
    Ok(REGISTRY.get_or_init(|| registry))
}

// The generated desktop contract supplies the exact tagged unions and nested
// JSON field names. It is documentation only and never grants dispatch rights.
fn describe(name: &str, command: &Operation) -> Value {
    let bindings = include_str!("../../../web/app/src/ipc/bindings.ts").replace("\r\n", "\n");
    let marker = format!("\t{}: (", camel(name));
    let signature = bindings
        .split_once(&marker)
        .and_then(|(_, text)| text.split_once(") => "))
        .map(|(args, _)| args)
        .unwrap_or_default();
    let definitions = bindings
        .split_once("/* Types */")
        .and_then(|(_, rest)| rest.split_once("/* Tauri Specta runtime */"))
        .map(|(types, _)| types)
        .unwrap_or_default();
    let available: BTreeMap<_, _> = definitions
        .split("export type ")
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(" =")?;
            Some((key, value.rsplit_once(";\n").map_or(value, |(body, _)| body).trim()))
        })
        .collect();
    let mut needed = vec![signature];
    let mut types = BTreeMap::new();
    while let Some(body) = needed.pop() {
        for word in body.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if let Some(&definition) = available.get(word)
                && types.insert(word, definition).is_none()
            {
                needed.push(definition);
            }
        }
    }
    json!({ "op":name, "description":command.description, "arguments":command.arguments,
        "signature":signature, "types":types, "channel":name == "session_connect" })
}

enum Mode {
    Run(String),
    Shell,
}

static MODE: OnceLock<Mode> = OnceLock::new();

pub(super) fn dispatch(args: VecDeque<OsString>) -> Result<u8, Failure> {
    let words: Vec<_> = args.iter().map(|w| w.to_str().unwrap_or_default()).collect();
    let mode = match words.as_slice() {
        [] | ["--help" | "-h"] => {
            io::stdout().lock().write_all(HELP.as_bytes())?;
            return Ok(0);
        }
        ["list"] => {
            let registry = registry()?;
            let mut operations: BTreeSet<_> =
                registry.commands.keys().map(String::as_str).collect();
            operations.insert(PREFERENCES);
            output(&json!({"operations": operations,
                "events":registry.events}))?;
            return Ok(0);
        }
        ["describe", PREFERENCES] => {
            output(&json!({"op": PREFERENCES,
                "description":"Read the desktop preferences and choices, or set one field per call. Custom selects the supplied terminal palette.",
                "arguments":["language","theme","scheme","terminalScheme","custom"],
                "signature":"language?: string, theme?: string, scheme?: string, terminalScheme?: string, custom?: { background: string, foreground: string, cursor: string, selection: string, ansi: string[16] }"}))?;
            return Ok(0);
        }
        ["run", PREFERENCES] => Mode::Run(PREFERENCES.to_owned()),
        ["describe" | "run", name] => {
            let command = registry()?.commands.get(*name).ok_or_else(|| {
                Failure::usage("Unknown workspace operation. Use sssh workspace list.")
            })?;
            if words[0] == "describe" {
                output(&describe(name, command))?;
                return Ok(0);
            }
            if io::stdin().is_terminal() && !command.arguments.is_empty() {
                return Err(Failure::usage(
                    "Supply the JSON argument object over stdin. Do not type secrets at the prompt.",
                ));
            }
            Mode::Run((*name).to_owned())
        }
        ["shell"] if !io::stdin().is_terminal() => Mode::Shell,
        ["shell"] => {
            return Err(Failure::usage(
                "Pipe JSON lines to workspace shell to avoid echoing secrets.",
            ));
        }
        _ => {
            return Err(Failure::usage(
                "Use sssh workspace --help. Arguments belong in JSON on stdin.",
            ));
        }
    };
    MODE.set(mode).map_err(|_| Failure::operation("A workspace is already running."))?;
    crate::run_workspace()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u32,
    op: String,
    #[serde(default)]
    args: Map<String, Value>,
    #[serde(default)]
    generation: Option<String>,
    #[serde(default)]
    background: bool,
}

fn output(value: &Value) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, value)?;
    stdout.write_all(b"\n")?;
    stdout.flush()
}

fn failure(id: u32, error: &str) -> io::Result<()> {
    output(&json!({"id":id, "ok":false, "error":error}))
}

fn body_value(body: &InvokeResponseBody) -> Option<Value> {
    match body {
        InvokeResponseBody::Json(text) => serde_json::from_str(text).ok(),
        InvokeResponseBody::Raw(bytes) => Some(json!({"base64":STANDARD.encode(bytes)})),
    }
}

pub(crate) fn channel(
    _: &tauri::Webview,
    callback: CallbackFn,
    index: usize,
    body: &InvokeResponseBody,
) -> bool {
    if let Some(message) = body_value(body) {
        let _ = output(&json!({"channel":callback.0, "index":index, "message":message}));
    }
    true
}

fn respond(id: u32, response: InvokeResponse) -> io::Result<bool> {
    match response {
        InvokeResponse::Ok(body) => {
            let Some(value) = body_value(&body) else {
                failure(id, "invalidResponse")?;
                return Ok(false);
            };
            output(&json!({"id":id,"ok":true,"result":value}))?;
            Ok(true)
        }
        InvokeResponse::Err(error) => {
            // Tauri deserialization diagnostics can repeat the caller's input.
            let error = match error.0 {
                Value::String(text)
                    if text.starts_with("invalid args ")
                        || text.starts_with("invalid channel ") =>
                {
                    json!("invalidArguments")
                }
                error => error,
            };
            output(&json!({"id":id,"ok":false,"error":error}))?;
            Ok(false)
        }
    }
}

fn preferences(app: &AppHandle, request: Request) -> io::Result<bool> {
    use std::time::{Duration, Instant};

    let id = request.id;
    let reject = |reason| failure(id, reason).map(|()| false);
    let args = serde_json::to_vec(&request.args)?;
    if args.len() > 1024 || !args.is_ascii() || request.generation.is_some() || request.background {
        return reject("invalidArguments");
    }
    let Some(window) = crate::window_state::main_window(app) else {
        return reject("workspaceUnavailable");
    };
    // Only ASCII data in a fixed call. No caller-provided code or storage keys.
    let script = format!(
        "typeof window.scoplenPreferences === 'function' ? window.scoplenPreferences(JSON.parse(atob('{}'))) : false",
        STANDARD.encode(args)
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (send, receive) = mpsc::channel();
        if window
            .eval_with_callback(&script, move |reply| {
                let _ = send.send(reply);
            })
            .is_err()
        {
            return reject("workspaceUnavailable");
        }
        let Ok(reply) = receive.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        else {
            return reject("outcomeUnknown");
        };
        let Ok(value) = serde_json::from_str::<Value>(&reply) else {
            return reject("invalidResponse");
        };
        // The native runtime starts before the private page is ready. Only
        // retry the explicit not-loaded signal, never an uncertain write.
        if value == false && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        if let Some(result) = value.get("result") {
            output(&json!({"id": id, "ok": true, "result":result}))?;
            return Ok(true);
        }
        return reject(
            value.get("error").and_then(Value::as_str).unwrap_or("workspaceUnavailable"),
        );
    }
}

#[derive(Default)]
struct InFlight {
    terminals: BTreeSet<u32>,
    tasks: BTreeSet<u32>,
}

impl InFlight {
    fn contains(&self, id: u32) -> bool {
        self.terminals.contains(&id) || self.tasks.contains(&id)
    }

    fn reserve(&mut self, request: &Request) -> bool {
        // The reader waits for a foreground reply before accepting another
        // request. Keep that path free to close a terminal or cancel a task.
        if !request.background {
            return true;
        }
        let (ids, limit) = if request.op == "session_connect" {
            (&mut self.terminals, 64)
        } else {
            (&mut self.tasks, 32)
        };
        ids.len() < limit && ids.insert(request.id)
    }

    fn release(&mut self, id: u32) {
        self.terminals.remove(&id);
        self.tasks.remove(&id);
    }
}

#[derive(Default)]
struct Session {
    subscriptions: Vec<tauri::EventId>,
    running: Arc<Mutex<InFlight>>,
}

impl Session {
    fn subscribe(
        &mut self,
        app: &AppHandle,
        registry: &Registry,
        request: Request,
    ) -> io::Result<bool> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Subscribe {
            events: BTreeSet<String>,
        }
        let Ok(Subscribe { events }) = serde_json::from_value(Value::Object(request.args)) else {
            failure(request.id, "invalidArguments")?;
            return Ok(false);
        };
        if !events.is_subset(&registry.events) {
            failure(request.id, "unknownEvent")?;
            return Ok(false);
        }
        for old in self.subscriptions.drain(..) {
            app.unlisten(old);
        }
        for event in &events {
            let name = event.clone();
            self.subscriptions.push(app.listen_any(event.clone(), move |message| {
                if let Ok(payload) = serde_json::from_str::<Value>(message.payload()) {
                    let _ = output(&json!({"event":name, "payload":payload}));
                }
            }));
        }
        output(&json!({"id":request.id,"ok":true,"result":events}))?;
        Ok(true)
    }

    fn invoke(
        &mut self,
        app: &AppHandle,
        registry: &Registry,
        mut request: Request,
        shell: bool,
    ) -> io::Result<bool> {
        let id = request.id;
        if id == 0 || self.running.lock().unwrap_or_else(|e| e.into_inner()).contains(id) {
            failure(id, "invalidRequestId")?;
            return Ok(false);
        }
        if shell && request.op == "subscribe" {
            return self.subscribe(app, registry, request);
        }
        if request.op == PREFERENCES {
            return preferences(app, request);
        }
        let Some(command) = registry.commands.get(&request.op) else {
            failure(id, "unknownOperation")?;
            return Ok(false);
        };
        if request.args.keys().any(|key| !command.arguments.contains(key)) {
            failure(id, "invalidArguments")?;
            return Ok(false);
        }
        if request.op == "session_connect" {
            request.args.insert("messages".into(), json!(format!("__CHANNEL__:{id}")));
            request.background = shell;
        }
        let Some(window) = crate::window_state::main_window(app) else {
            failure(id, "workspaceUnavailable")?;
            return Ok(false);
        };
        // Capture the opening before scheduling. An operation racing with a
        // selection change cannot silently target the new Account.
        let generation =
            app.state::<Arc<NativeProfiles>>().snapshot(app).ok().map(|state| state.generation);
        if request.generation.is_some() && request.generation != generation {
            failure(id, "profileChanged")?;
            return Ok(false);
        }
        let mut headers = HeaderMap::new();
        if let Some(generation) = generation {
            let Ok(value) = HeaderValue::from_str(&generation) else {
                failure(id, "profileChanged")?;
                return Ok(false);
            };
            headers.insert(PROFILE_HEADER, value);
        }
        // This is an internal invocation on the dedicated local window. No
        // caller may set the origin, invocation key, headers or plugin target.
        if !self.running.lock().unwrap_or_else(|e| e.into_inner()).reserve(&request) {
            failure(id, "busy")?;
            return Ok(false);
        }
        let url = if cfg!(windows) { "http://tauri.localhost/" } else { "tauri://localhost/" };
        let invoke = InvokeRequest {
            cmd: request.op,
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: tauri::Url::parse(url).expect("static local URL"),
            body: InvokeBody::Json(Value::Object(request.args)),
            headers,
            invoke_key: app.invoke_key().to_owned(),
        };
        let running = self.running.clone();
        let (sent, received) = mpsc::channel();
        window.on_message(
            invoke,
            Box::new(move |_, _, response, _, _| {
                let result = respond(id, response);
                running.lock().unwrap_or_else(|e| e.into_inner()).release(id);
                let _ = sent.send(result);
            }),
        );
        if request.background {
            return Ok(true);
        }
        received.recv().unwrap_or_else(|_| {
            failure(id, "outcomeUnknown")?;
            Ok(false)
        })
    }
}

fn process(app: &AppHandle) -> Result<u8, Failure> {
    let registry = registry()?;
    let mut session = Session::default();
    let mut input = io::stdin().lock();
    match MODE.get() {
        Some(Mode::Run(op)) => {
            let mut bytes = Zeroizing::new(Vec::new());
            if !input.is_terminal() {
                input.by_ref().take(LIMIT + 1).read_to_end(&mut bytes)?;
            }
            if bytes.len() as u64 > LIMIT {
                return Err(Failure::usage("Workspace input exceeds 8 MiB."));
            }
            let args = if bytes.iter().all(u8::is_ascii_whitespace) {
                Map::new()
            } else {
                serde_json::from_slice(&bytes)
                    .map_err(|_| Failure::usage("Expected a JSON argument object on stdin."))?
            };
            let request =
                Request { id: 1, op: op.clone(), args, generation: None, background: false };
            let ok = session.invoke(app, registry, request, false)?;
            Ok(u8::from(!ok))
        }
        Some(Mode::Shell) => {
            loop {
                let mut bytes = Zeroizing::new(Vec::new());
                if input.by_ref().take(LIMIT + 1).read_until(b'\n', &mut bytes)? == 0 {
                    break;
                }
                if bytes.len() as u64 > LIMIT {
                    failure(0, "requestTooLarge")?;
                    return Ok(2);
                }
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let Ok(request) = serde_json::from_slice(&bytes) else {
                    failure(0, "invalidRequest")?;
                    continue;
                };
                session.invoke(app, registry, request, true)?;
            }
            Ok(0)
        }
        None => Err(Failure::operation("Workspace launch mode not set.")),
    }
}

pub(crate) fn serve(app: AppHandle) {
    let code = match process(&app) {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}", error.message);
            error.code
        }
    };
    app.exit(i32::from(code));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_workspace_still_accepts_foreground_input_and_closure() {
        let request = |id, op: &str, background| Request {
            id,
            op: op.into(),
            args: Map::new(),
            generation: None,
            background,
        };
        let mut running = InFlight::default();
        for id in 1..=64 {
            assert!(running.reserve(&request(id, "session_connect", true)));
        }
        for id in 65..=96 {
            assert!(running.reserve(&request(id, "inventory_hosts", true)));
        }
        assert!((1..=96).all(|id| running.contains(id)));
        assert!(!running.reserve(&request(97, "session_connect", true)));
        assert!(!running.reserve(&request(98, "inventory_hosts", true)));
        for op in ["session_input", "session_respond", "session_close_transport"] {
            assert!(running.reserve(&request(99, op, false)));
            assert!(!running.contains(99));
        }
        running.release(1);
        running.release(96);
        assert!(running.reserve(&request(1, "inventory_hosts", true)));
        assert!(running.reserve(&request(96, "session_connect", true)));
    }

    #[test]
    fn workspace_registry_matches_desktop_bindings_without_plugin_commands() {
        let registry = registry().unwrap();
        let bindings = include_str!("../../../web/app/src/ipc/bindings.ts");
        assert!(registry.commands.contains_key("inventory_hosts"));
        assert!(registry.commands.contains_key("session_connect"));
        assert!(!registry.commands.contains_key(PREFERENCES));
        assert!(registry.events.contains("profile-changed"));
        assert_eq!(
            registry.commands.len(),
            bindings.matches("__TAURI_INVOKE(").count()
                + bindings.matches("__TAURI_INVOKE<").count()
        );
        for (name, command) in &registry.commands {
            assert!(!name.starts_with("plugin:"));
            let marker = format!("\t{}: (", camel(name));
            let (_, rest) =
                bindings.split_once(&marker).unwrap_or_else(|| panic!("missing {name}"));
            let (params, _) = rest.split_once(") => ").unwrap();
            for argument in &command.arguments {
                assert!(params.contains(&format!("{argument}: ")), "{name} has no {argument}");
            }
        }
        let info = describe("inventory_hosts", &registry.commands["inventory_hosts"]);
        assert!(info["types"]["HostSource"].as_str().unwrap().contains("group"));
        assert_eq!(registry.commands["session_connect"].arguments.last().unwrap(), "messages");
    }

    #[test]
    fn workspace_request_has_no_caller_supplied_invoke_or_header_overrides() {
        let request: Request = serde_json::from_str(r#"{"id":1,"op":"app_info"}"#).unwrap();
        assert!(request.args.is_empty());
        for key in ["invokeKey", "headers", "url", "callback"] {
            assert!(
                serde_json::from_value::<Request>(
                    json!({"id":1,"op":"app_info", (key):"unexpected"})
                )
                .is_err()
            );
        }
        assert_eq!(
            body_value(&InvokeResponseBody::Raw(vec![1, 2, 3])),
            Some(json!({"base64":"AQID"}))
        );
    }
}
