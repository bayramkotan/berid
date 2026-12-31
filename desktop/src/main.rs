//! The desktop window of berid. All cryptography, storage and networking is in
//! `berid-core`; this file passes requests from the interface to it.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use berid_core::{
    parse_relay, verify::Facts, Address, Chat, ChatProof, Contact, Error, Event, Message, Messenger,
    Settings, DEFAULT_RELAY,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_opener::OpenerExt;

/// An error the interface can translate.
#[derive(Clone, Serialize, Debug)]
struct Failure {
    code: String,
    message: String,
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure { code: e.code().into(), message: e.to_string() }
    }
}

fn other(code: &str, e: impl std::fmt::Display) -> Failure {
    Failure { code: code.into(), message: e.to_string() }
}

type Answer<T> = Result<T, Failure>;

/// Choices that are needed before the vault is open. Nothing private belongs here.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
struct Prefs {
    language: Option<String>,
    theme: String,
    /// Lock after this many minutes without use; 0 is never.
    lock_after: u32,
    /// Show the text of messages in notifications of the system.
    preview: bool,
    notify: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs { language: None, theme: "auto".into(), lock_after: 0, preview: false, notify: true }
    }
}

struct App {
    home: PathBuf,
    me: RwLock<Option<Arc<Messenger>>>,
    /// Counts openings and lockings, so that threads of an earlier one stop.
    round: AtomicU64,
    focused: AtomicBool,
    prefs: Mutex<Prefs>,
    /// Files dropped on the window that wait for the interface to say where to.
    dropped: Mutex<Vec<PathBuf>>,
}

impl App {
    fn me(&self) -> Answer<Arc<Messenger>> {
        let me = self.me.read().ok().and_then(|m| m.clone());
        me.ok_or_else(|| other("locked", "berid is locked"))
    }

    fn prefs(&self) -> Prefs {
        self.prefs.lock().map(|p| p.clone()).unwrap_or_default()
    }
}

/// Runs something slow away from the thread of the window.
async fn away<T: Send + 'static>(f: impl FnOnce() -> Answer<T> + Send + 'static) -> Answer<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| other("data", e))?
}

/// The same with the open messenger. Afterwards the outbox is delivered in the
/// background, so that the interface does not wait for the network.
async fn with<T: Send + 'static>(
    app: AppHandle,
    f: impl FnOnce(&Messenger) -> Result<T, Error> + Send + 'static,
) -> Answer<T> {
    let me = app.state::<App>().me()?;
    away(move || {
        let out = f(&me)?;
        std::thread::spawn(move || deliver(&app, &me));
        Ok(out)
    })
    .await
}

fn deliver(app: &AppHandle, me: &Messenger) {
    match me.flush() {
        Ok(0) => {}
        Ok(_) => drop(app.emit("news", "sent")),
        Err(e) => drop(app.emit("trouble", Failure::from(e))),
    }
}

// ---- opening and locking -----------------------------------------------------

#[derive(Serialize)]
struct Boot {
    exists: bool,
    open: bool,
    version: &'static str,
    relay: &'static str,
    prefs: Prefs,
}

#[tauri::command]
fn boot(app: State<App>) -> Boot {
    Boot {
        exists: Messenger::exists(&app.home),
        open: app.me().is_ok(),
        version: env!("CARGO_PKG_VERSION"),
        relay: DEFAULT_RELAY,
        prefs: app.prefs(),
    }
}

#[derive(Serialize)]
struct Me {
    address: Address,
    settings: Settings,
    relay: String,
}

fn about(me: &Messenger) -> Result<Me, Error> {
    Ok(Me { address: me.address().clone(), settings: me.settings()?, relay: me.relay_url()? })
}

fn opened(app: &AppHandle, me: Messenger) -> Answer<Me> {
    let state = app.state::<App>();
    let me = Arc::new(me);
    let out = about(&me)?;
    let round = state.round.fetch_add(1, Ordering::SeqCst) + 1;
    *state.me.write().map_err(|e| other("data", e))? = Some(me.clone());
    let (a, m) = (app.clone(), me.clone());
    std::thread::spawn(move || receive(&a, &m, round));
    let a = app.clone();
    std::thread::spawn(move || watch(&a, &me, round));
    Ok(out)
}

#[tauri::command]
async fn create(app: AppHandle, passphrase: String, nickname: String, relay: String) -> Answer<Me> {
    away(move || {
        let home = app.state::<App>().home.clone();
        let me = Messenger::create(&home, &passphrase, &relay)?;
        if !nickname.trim().is_empty() {
            me.set_settings(Settings { nickname: Some(nickname), ..me.settings()? })?;
        }
        opened(&app, me)
    })
    .await
}

#[tauri::command]
async fn unlock(app: AppHandle, passphrase: String) -> Answer<Me> {
    away(move || {
        let home = app.state::<App>().home.clone();
        opened(&app, Messenger::open(&home, &passphrase)?)
    })
    .await
}

/// Lets the person choose a backup and brings it to life. `None` if they chose nothing.
#[tauri::command]
async fn restore(app: AppHandle, old: String, passphrase: String) -> Answer<Option<Me>> {
    away(move || {
        let Some(path) = app.dialog().file().add_filter("berid", &["berid"]).blocking_pick_file() else {
            return Ok(None);
        };
        let path = path.into_path().map_err(|e| other("io", e))?;
        let raw = std::fs::read(path).map_err(Error::from)?;
        let home = app.state::<App>().home.clone();
        opened(&app, Messenger::restore(&home, &passphrase, &raw, &old)?).map(Some)
    })
    .await
}

#[tauri::command]
fn lock(app: State<App>) {
    app.round.fetch_add(1, Ordering::SeqCst);
    if let Ok(mut me) = app.me.write() {
        *me = None;
    }
}

// ---- background --------------------------------------------------------------

/// Collects messages until berid is locked.
fn receive(app: &AppHandle, me: &Messenger, round: u64) {
    let state = app.state::<App>();
    let current = || state.round.load(Ordering::SeqCst) == round;
    let mut online = true;
    while current() {
        let start = Instant::now();
        let _ = me.flush();
        let pause = match me.receive(25) {
            Ok(events) => {
                if !online {
                    let _ = app.emit("online", true);
                    online = true;
                }
                if events.is_empty() {
                    // Relays on shared hosting answer at once. Ask them often while
                    // somebody is looking, and seldom otherwise.
                    let looking = state.focused.load(Ordering::Relaxed);
                    let waited = start.elapsed() > Duration::from_secs(2);
                    if waited { 0 } else if looking { 2 } else { 8 }
                } else {
                    if current() {
                        announce(app, me, &events);
                    }
                    0
                }
            }
            Err(e) => {
                if online {
                    let _ = app.emit("online", false);
                    let _ = app.emit("trouble", Failure::from(e));
                    online = false;
                }
                8
            }
        };
        for _ in 0..pause * 4 {
            if !current() {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

fn announce(app: &AppHandle, me: &Messenger, events: &[Event]) {
    let state = app.state::<App>();
    let prefs = state.prefs();
    let _ = app.emit("news", "received");
    for e in events {
        if let Event::Unreadable(why) = e {
            let _ = app.emit("trouble", other("unreadable", why));
        }
    }
    if state.focused.load(Ordering::Relaxed) || !prefs.notify {
        return;
    }
    let messages: Vec<&Message> =
        events.iter().filter_map(|e| if let Event::Message(m) = e { Some(&**m) } else { None }).collect();
    let Some(last) = messages.last() else { return };
    // Strangers do not get to put words on the screen.
    let chats = me.chats().unwrap_or_default();
    let Some(chat) = chats.iter().find(|c| c.id == last.chat) else { return };
    if chat.status != berid_core::Status::Accepted {
        return;
    }
    let title = chat.name.clone().or(chat.says.clone()).unwrap_or_else(|| "berid".into());
    let body = if prefs.preview && !last.text.is_empty() {
        last.text.chars().take(200).collect()
    } else {
        "\u{2709}".repeat(messages.len().min(3))
    };
    let _ = app.notification().builder().title(title).body(body).show();
}

/// Checks the program and the route every minute and tells the interface.
fn watch(app: &AppHandle, me: &Messenger, round: u64) {
    let state = app.state::<App>();
    while state.round.load(Ordering::SeqCst) == round {
        if let Ok(relay) = me.relay_url() {
            let _ = app.emit("facts", Facts::collect(&relay));
        }
        for _ in 0..240 {
            if state.round.load(Ordering::SeqCst) != round {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

// ---- reading -----------------------------------------------------------------

#[derive(Serialize)]
struct Overview {
    chats: Vec<Chat>,
    contacts: Vec<Contact>,
    names: BTreeMap<Address, String>,
}

#[tauri::command]
async fn overview(app: AppHandle) -> Answer<Overview> {
    let me = app.state::<App>().me()?;
    away(move || Ok(Overview { chats: me.chats()?, contacts: me.contacts()?, names: me.names()? })).await
}

#[derive(Serialize)]
struct Conversation {
    messages: Vec<Message>,
    progress: BTreeMap<String, (u32, u32)>,
}

#[tauri::command]
async fn conversation(app: AppHandle, chat: String) -> Answer<Conversation> {
    let me = app.state::<App>().me()?;
    away(move || Ok(Conversation { messages: me.history(&chat)?, progress: me.progress(&chat)? })).await
}

#[tauri::command]
async fn proof(app: AppHandle, chat: String) -> Answer<Option<ChatProof>> {
    let me = app.state::<App>().me()?;
    away(move || Ok(me.chat_proof(&chat)?)).await
}

/// A fresh check of the program and the route.
#[tauri::command]
async fn facts(app: AppHandle) -> Answer<Facts> {
    let me = app.state::<App>().me()?;
    away(move || Ok(Facts::collect(&me.relay_url()?))).await
}

/// An image to show inside the chat. Only kinds that a picture can have are answered.
#[tauri::command]
async fn picture(app: AppHandle, chat: String, message: String) -> Answer<String> {
    let me = app.state::<App>().me()?;
    away(move || {
        let bytes = me.file(&chat, &message)?;
        let kind = match &bytes[..] {
            [0x89, b'P', b'N', b'G', ..] => "png",
            [0xff, 0xd8, 0xff, ..] => "jpeg",
            [b'G', b'I', b'F', b'8', ..] => "gif",
            [b'R', b'I', b'F', b'F', ..] => "webp",
            _ => return Err(other("file_missing", "not a picture")),
        };
        Ok(format!("data:image/{kind};base64,{}", STANDARD.encode(&*bytes)))
    })
    .await
}

/// The squares of a QR code, row by row.
#[tauri::command]
fn qr(text: String) -> Answer<Vec<Vec<bool>>> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| other("data", e))?;
    let dark: Vec<bool> = code.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect();
    Ok(dark.chunks(code.width()).map(<[bool]>::to_vec).collect())
}

/// Takes an address, or an invitation link that ends in one.
#[tauri::command]
fn address(text: String) -> Answer<Address> {
    let text = text.trim();
    let part = text.rsplit_once('#').map_or(text, |(_, a)| a);
    Ok(part.parse::<Address>()?)
}

// ---- writing -----------------------------------------------------------------

#[tauri::command]
async fn send(app: AppHandle, chat: String, text: String, reply: Option<String>) -> Answer<Message> {
    with(app, move |me| me.reply(&chat, &text, reply)).await
}

fn send_paths(app: AppHandle, chat: String, reply: Option<String>, paths: &[PathBuf]) -> Answer<usize> {
    let me = app.state::<App>().me()?;
    for path in paths {
        let size = std::fs::metadata(path).map_err(Error::from)?.len();
        if size > (berid_core::MAX_FILE_MB as u64) << 20 {
            return Err(Error::FileSize(berid_core::MAX_FILE_MB).into());
        }
        let bytes = std::fs::read(path).map_err(Error::from)?;
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        me.send_file(&chat, &name, &bytes, "", reply.clone())?;
        let _ = app.emit("news", "queued");
    }
    if !paths.is_empty() {
        std::thread::spawn(move || {
            // The outbox moves in batches; show how far it is.
            let busy = Arc::new(AtomicBool::new(true));
            let (b, a) = (busy.clone(), app.clone());
            std::thread::spawn(move || {
                while b.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(700));
                    let _ = a.emit("news", "progress");
                }
            });
            deliver(&app, &me);
            busy.store(false, Ordering::Relaxed);
        });
    }
    Ok(paths.len())
}

#[tauri::command]
async fn attach(app: AppHandle, chat: String, reply: Option<String>) -> Answer<usize> {
    away(move || {
        let picked = app.dialog().file().blocking_pick_files().unwrap_or_default();
        let paths: Vec<PathBuf> = picked.into_iter().filter_map(|p| p.into_path().ok()).collect();
        send_paths(app, chat, reply, &paths)
    })
    .await
}

/// Sends what was dropped on the window. The interface never names files itself.
#[tauri::command]
async fn send_dropped(app: AppHandle, chat: String, reply: Option<String>) -> Answer<usize> {
    let paths = app.state::<App>().dropped.lock().map(|mut d| std::mem::take(&mut *d)).unwrap_or_default();
    away(move || send_paths(app, chat, reply, &paths)).await
}

/// Sends a picture from the clipboard.
#[tauri::command]
async fn send_pasted(app: AppHandle, chat: String, data: String, reply: Option<String>) -> Answer<Message> {
    with(app, move |me| {
        let bytes = STANDARD.decode(data).map_err(|e| Error::Data(e.to_string()))?;
        me.send_file(&chat, "image.png", &bytes, "", reply)
    })
    .await
}

/// Asks where to, and writes a file there. Returns the path.
#[tauri::command]
async fn save_file(app: AppHandle, chat: String, message: String, name: String) -> Answer<Option<String>> {
    let me = app.state::<App>().me()?;
    away(move || {
        let bytes = me.file(&chat, &message)?;
        let Some(path) = app.dialog().file().set_file_name(name).blocking_save_file() else { return Ok(None) };
        let path = path.into_path().map_err(|e| other("io", e))?;
        std::fs::write(&path, &*bytes).map_err(Error::from)?;
        Ok(Some(path.display().to_string()))
    })
    .await
}

#[tauri::command]
async fn react(app: AppHandle, chat: String, message: String, emoji: String) -> Answer<()> {
    with(app, move |me| me.react(&chat, &message, &emoji)).await
}

#[tauri::command]
async fn delete(app: AppHandle, chat: String, message: String) -> Answer<()> {
    with(app, move |me| me.delete(&chat, &message)).await
}

#[tauri::command]
async fn mark_read(app: AppHandle, chat: String) -> Answer<()> {
    with(app, move |me| me.mark_read(&chat)).await
}

#[tauri::command]
async fn accept(app: AppHandle, chat: String) -> Answer<()> {
    with(app, move |me| me.accept(&chat)).await
}

#[tauri::command]
async fn block(app: AppHandle, chat: String) -> Answer<()> {
    with(app, move |me| me.block(&chat)).await
}

#[tauri::command]
async fn forget(app: AppHandle, chat: String) -> Answer<()> {
    with(app, move |me| me.forget(&chat)).await
}

#[tauri::command]
async fn add_contact(app: AppHandle, name: String, address: Address) -> Answer<()> {
    with(app, move |me| me.add_contact(&name, &address)).await
}

#[tauri::command]
async fn set_verified(app: AppHandle, address: Address, verified: bool) -> Answer<()> {
    with(app, move |me| me.set_verified(&address, verified)).await
}

#[tauri::command]
async fn restart_chat(app: AppHandle, address: Address) -> Answer<()> {
    with(app, move |me| me.restart_chat(&address)).await
}

#[tauri::command]
async fn create_room(app: AppHandle, name: String, people: Vec<Address>) -> Answer<String> {
    with(app, move |me| me.create_room(&name, &people)).await
}

#[tauri::command]
async fn add_to_room(app: AppHandle, chat: String, people: Vec<Address>) -> Answer<()> {
    with(app, move |me| me.add_to_room(&chat, &people)).await
}

#[tauri::command]
async fn remove_from_room(app: AppHandle, chat: String, who: Address) -> Answer<()> {
    with(app, move |me| me.remove_from_room(&chat, &who)).await
}

#[tauri::command]
async fn rename_room(app: AppHandle, chat: String, name: String) -> Answer<()> {
    with(app, move |me| me.rename_room(&chat, &name)).await
}

#[tauri::command]
async fn leave_room(app: AppHandle, chat: String) -> Answer<()> {
    with(app, move |me| me.leave_room(&chat)).await
}

// ---- settings ----------------------------------------------------------------

#[tauri::command]
async fn set_settings(app: AppHandle, settings: Settings) -> Answer<Me> {
    with(app, move |me| {
        me.set_settings(settings)?;
        about(me)
    })
    .await
}

#[tauri::command]
async fn set_relay(app: AppHandle, url: String) -> Answer<Me> {
    with(app, move |me| {
        parse_relay(&url)?;
        me.set_relay(&url)?;
        about(me)
    })
    .await
}

#[tauri::command]
async fn change_passphrase(app: AppHandle, old: String, new: String) -> Answer<()> {
    with(app, move |me| me.change_passphrase(&old, &new)).await
}

#[tauri::command]
async fn backup(app: AppHandle, passphrase: String) -> Answer<Option<String>> {
    let me = app.state::<App>().me()?;
    away(move || {
        let raw = me.backup(&passphrase)?;
        let dialog = app.dialog().file().add_filter("berid", &["berid"]).set_file_name("backup.berid");
        let Some(path) = dialog.blocking_save_file() else { return Ok(None) };
        let path = path.into_path().map_err(|e| other("io", e))?;
        std::fs::write(&path, raw).map_err(Error::from)?;
        Ok(Some(path.display().to_string()))
    })
    .await
}

#[tauri::command]
fn set_prefs(app: State<App>, prefs: Prefs) -> Answer<()> {
    std::fs::create_dir_all(&app.home).map_err(Error::from)?;
    let raw = serde_json::to_vec_pretty(&prefs).map_err(|e| other("data", e))?;
    std::fs::write(app.home.join("app.json"), raw).map_err(Error::from)?;
    if let Ok(mut p) = app.prefs.lock() {
        *p = prefs;
    }
    Ok(())
}

/// Opens a web address in the browser, and nothing else.
#[tauri::command]
fn open_link(app: AppHandle, link: String) -> Answer<()> {
    let u = url::Url::parse(&link).map_err(|e| other("data", e))?;
    if !matches!(u.scheme(), "https" | "http") || !u.username().is_empty() || u.password().is_some() {
        return Err(other("data", "this kind of link is not opened"));
    }
    app.opener().open_url(u.as_str(), None::<&str>).map_err(|e| other("io", e))
}

fn load_prefs(home: &Path) -> Prefs {
    let raw = std::fs::read(home.join("app.json")).unwrap_or_default();
    serde_json::from_slice(&raw).unwrap_or_default()
}

fn main() {
    // Several graphics drivers on Linux show an empty window without this.
    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
    let home = berid_core::default_home().unwrap_or_else(|| "berid-data".into());
    let prefs = load_prefs(&home);
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .manage(App {
            home,
            me: RwLock::new(None),
            round: AtomicU64::new(0),
            focused: AtomicBool::new(true),
            prefs: Mutex::new(prefs),
            dropped: Mutex::new(vec![]),
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Focused(f) => {
                window.state::<App>().focused.store(*f, Ordering::Relaxed);
                let _ = window.emit("focus", *f);
            }
            WindowEvent::DragDrop(DragDropEvent::Enter { .. }) => drop(window.emit("drag", true)),
            WindowEvent::DragDrop(DragDropEvent::Leave) => drop(window.emit("drag", false)),
            WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
                if let Ok(mut d) = window.state::<App>().dropped.lock() {
                    *d = paths.iter().filter(|p| p.is_file()).cloned().collect();
                }
                let _ = window.emit("drag", false);
                let _ = window.emit("dropped", ());
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            boot, create, unlock, restore, lock, overview, conversation, proof, facts, picture, qr, address,
            send, attach, send_dropped, send_pasted, save_file, react, delete, mark_read, accept, block, forget,
            add_contact, set_verified, restart_chat, create_room, add_to_room, remove_from_room, rename_room,
            leave_room, set_settings, set_relay, change_passphrase, backup, set_prefs, open_link
        ])
        .run(tauri::generate_context!())
        .expect("the window could not be opened");
}
