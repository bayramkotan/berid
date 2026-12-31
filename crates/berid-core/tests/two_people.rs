//! Real chats over a real relay. Set BERID_TEST_RELAY to run them; `tests/run.sh`
//! does so for the Go server and for the PHP relay.

use berid_core::{Address, ChatProof, Delivery, Error, Event, Message, Messenger, Note, Settings, Status};
use tempfile::TempDir;

struct Person {
    m: Messenger,
    dir: TempDir,
}

fn relay() -> Option<String> {
    let r = std::env::var("BERID_TEST_RELAY").ok();
    if r.is_none() {
        eprintln!("BERID_TEST_RELAY is not set, skipping");
    }
    r
}

fn person(relay: &str) -> Person {
    let dir = tempfile::tempdir().unwrap();
    let m = Messenger::create(dir.path(), "pass", relay).unwrap();
    m.register().unwrap();
    Person { m, dir }
}

/// Two people who accepted each other.
fn friends(relay: &str) -> (Person, Person) {
    let (a, b) = (person(relay), person(relay));
    a.m.add_contact("B", b.m.address()).unwrap();
    b.m.add_contact("A", a.m.address()).unwrap();
    (a, b)
}

impl Person {
    fn id(&self) -> &str {
        self.m.address().as_str()
    }

    fn say(&self, to: &Person, text: &str) -> Message {
        self.tell(to.id(), text)
    }

    fn tell(&self, chat: &str, text: &str) -> Message {
        let m = self.m.send(chat, text).unwrap();
        self.m.flush().unwrap();
        m
    }

    fn proof(&self, other: &Person) -> ChatProof {
        self.m.chat_proof(other.id()).unwrap().unwrap()
    }

    /// Collects everything that waits, and returns the texts. Nothing may be unreadable.
    fn hear(&self) -> Vec<String> {
        let mut all = vec![];
        loop {
            let batch = self.m.receive(0).unwrap();
            if batch.is_empty() {
                return all;
            }
            for e in batch {
                match e {
                    Event::Message(m) => all.push(m.text),
                    Event::Changed(_) => {}
                    Event::Unreadable(why) => panic!("unreadable: {why}"),
                }
            }
        }
    }

    fn last(&self, chat: &str) -> Message {
        self.m.history(chat).unwrap().pop().unwrap()
    }

    fn members(&self, chat: &str) -> usize {
        self.m.chat_proof(chat).unwrap().unwrap().members.len()
    }

    fn notes(&self, chat: &str) -> Vec<Note> {
        self.m.history(chat).unwrap().into_iter().filter_map(|m| m.note).collect()
    }
}

fn everybody_hears(all: &[&Person]) {
    for _ in 0..3 {
        all.iter().for_each(|p| drop(p.hear()));
    }
}

#[test]
fn a_conversation() {
    let Some(r) = relay() else { return };
    let (a, b) = (person(&r), person(&r));
    b.m.add_contact("Ayşe", a.m.address()).unwrap();

    a.say(&b, "merhaba 👋");
    a.say(&b, "nasılsın?");
    assert_eq!(b.hear(), ["merhaba 👋", "nasılsın?"]);
    assert!(b.hear().is_empty());
    b.say(&a, "iyiyim");
    assert_eq!(a.hear(), ["iyiyim"]);

    // Everything survives closing and opening again.
    let b2 = Messenger::open(b.dir.path(), "pass").unwrap();
    a.say(&b, "hâlâ orada mısın?");
    assert!(b2.receive(0).unwrap().iter().any(|e| matches!(e, Event::Message(_))));
    let h = b2.history(&b2.resolve("ayşe").unwrap()).unwrap();
    assert_eq!(h.len(), 4);
    assert_eq!(h[3].delivery, Delivery::Received);
    assert_eq!(h[3].from.as_ref(), Some(a.m.address()));
}

#[test]
fn receipts() {
    let Some(r) = relay() else { return };
    let (a, b) = friends(&r);
    let state = |i: usize| a.m.history(b.id()).unwrap()[i].delivery;
    a.m.send(b.id(), "1").unwrap();
    assert_eq!(state(0), Delivery::Queued);
    a.m.flush().unwrap();
    assert_eq!(state(0), Delivery::Sent);
    b.hear();
    a.hear();
    assert_eq!(state(0), Delivery::Delivered);
    assert_eq!(b.m.chats().unwrap()[0].unread, 1);
    b.m.mark_read(a.id()).unwrap();
    b.m.flush().unwrap();
    assert_eq!(b.m.chats().unwrap()[0].unread, 0);
    a.hear();
    assert_eq!(state(0), Delivery::Read);

    // Without read receipts the other side only learns that it arrived.
    b.m.set_settings(Settings { nickname: None, read_receipts: false }).unwrap();
    a.say(&b, "2");
    b.hear();
    b.m.mark_read(a.id()).unwrap();
    b.m.flush().unwrap();
    a.hear();
    assert_eq!(state(1), Delivery::Delivered);
}

#[test]
fn a_stranger_has_to_ask() {
    let Some(r) = relay() else { return };
    let (a, b) = (person(&r), person(&r));
    a.m.set_settings(Settings { nickname: Some("Zeynep".into()), read_receipts: true }).unwrap();
    a.say(&b, "hello, it is me");
    a.m.send_file(b.id(), "x.bin", b"abc", "", None).unwrap();
    a.m.flush().unwrap();
    b.hear();
    let c = &b.m.chats().unwrap()[0];
    assert_eq!((c.status, c.says.as_deref(), c.name.as_deref()), (Status::Request, Some("Zeynep"), None));
    b.m.mark_read(a.id()).unwrap();
    a.hear();
    // No sign of life, and no files on the disk of somebody who did not agree.
    assert_eq!(a.m.history(b.id()).unwrap()[0].delivery, Delivery::Sent);
    assert!(!b.last(a.id()).file.unwrap().ready);

    b.m.accept(a.id()).unwrap();
    a.say(&b, "thanks");
    assert_eq!(b.hear(), ["thanks"]);
    a.hear();
    assert_eq!(a.last(b.id()).delivery, Delivery::Delivered);

    b.m.block(a.id()).unwrap();
    a.say(&b, "can you hear me?");
    assert!(b.hear().is_empty());
    assert_eq!(b.last(a.id()).text, "thanks");
}

#[test]
fn files_replies_reactions_and_deleting() {
    let Some(r) = relay() else { return };
    let (a, b) = friends(&r);
    let bytes: Vec<u8> =
        [0x89, b'P', b'N', b'G'].into_iter().chain((0..300_000u32).map(|i| (i % 251) as u8)).collect();
    let sent = a.m.send_file(b.id(), "../tatil\u{202e}gnp.exe", &bytes, "bak", None).unwrap();
    assert_eq!(a.m.progress(b.id()).unwrap()[&sent.id], (0, 4));
    a.m.flush().unwrap();
    assert!(a.m.progress(b.id()).unwrap().is_empty());
    assert_eq!(b.hear(), ["bak"]);
    let got = b.last(a.id());
    let f = got.file.clone().unwrap();
    assert_eq!((f.name.as_str(), f.mime.as_str(), f.ready), ("tatilgnp.exe", "image/png", true));
    assert_eq!(*b.m.file(a.id(), &got.id).unwrap(), bytes);
    assert_eq!(got.id, sent.id);
    // On disk it is encrypted, and the parts are gone.
    let files: Vec<_> =
        std::fs::read_dir(b.dir.path().join("files")).unwrap().map(|f| f.unwrap().path()).collect();
    assert_eq!(files.len(), 1);
    assert!(!std::fs::read(&files[0]).unwrap().windows(4).any(|w| w == b"\x89PNG"));

    let answer = b.m.reply(a.id(), "güzel", Some(got.id.clone())).unwrap();
    b.m.react(a.id(), &got.id, "❤️").unwrap();
    b.m.flush().unwrap();
    a.hear();
    assert_eq!(a.last(b.id()).reply.as_ref(), Some(&sent.id));
    assert_eq!(a.m.history(b.id()).unwrap()[0].reactions[b.m.address()], "❤️");

    // Only the writer can delete a message for both.
    a.m.delete(b.id(), &answer.id).unwrap();
    a.m.delete(b.id(), &sent.id).unwrap();
    a.m.flush().unwrap();
    b.hear();
    let h = b.m.history(a.id()).unwrap();
    assert_eq!((h[0].deleted, h[0].file.is_none(), h[1].deleted), (true, true, false));
    assert!(std::fs::read_dir(b.dir.path().join("files")).unwrap().next().is_none());

    assert!(matches!(
        a.m.send_file(b.id(), "x", &vec![0; 10 * 1024 * 1024 + 1], "", None),
        Err(Error::FileSize(_))
    ));
}

#[test]
fn the_largest_file() {
    let Some(r) = relay() else { return };
    let (a, b) = friends(&r);
    let bytes: Vec<u8> = (0..10 * 1024 * 1024u32).map(|i| (i ^ (i >> 7)) as u8).collect();
    a.m.send_file(b.id(), "big.bin", &bytes, "", None).unwrap();
    a.m.flush().unwrap();
    b.hear();
    assert_eq!(*b.m.file(a.id(), &b.last(a.id()).id).unwrap(), bytes);
}

#[test]
fn a_group() {
    let Some(r) = relay() else { return };
    let (a, b, c, d) = (person(&r), person(&r), person(&r), person(&r));
    for p in [&b, &c, &d] {
        p.m.add_contact("A", a.m.address()).unwrap();
    }
    a.m.set_settings(Settings { nickname: Some("Ali".into()), read_receipts: true }).unwrap();
    let g = a.m.create_room("Aile", &[b.m.address().clone(), c.m.address().clone()]).unwrap();
    a.tell(&g, "hoş geldiniz");
    assert_eq!(b.hear(), ["hoş geldiniz"]);
    assert_eq!(c.hear(), ["hoş geldiniz"]);
    assert_eq!(b.m.resolve("aile").unwrap(), g);
    assert_eq!(c.m.names().unwrap()[a.m.address()], "A");
    b.tell(&g, "selam");
    assert_eq!(a.hear(), ["selam"]);
    assert_eq!(c.hear(), ["selam"]);
    assert_eq!(c.last(&g).from.as_ref(), Some(b.m.address()));

    // Everybody sees the same members and the same code.
    let (pa, pc) = (a.m.chat_proof(&g).unwrap().unwrap(), c.m.chat_proof(&g).unwrap().unwrap());
    assert_eq!((pa.members.len(), &pa.code), (3, &pc.code));

    // Only the maker changes the members.
    assert!(matches!(b.m.add_to_room(&g, &[d.m.address().clone()]), Err(Error::NotAdmin)));
    assert!(matches!(b.m.rename_room(&g, "x"), Err(Error::NotAdmin)));
    a.m.add_to_room(&g, &[d.m.address().clone()]).unwrap();
    a.m.rename_room(&g, "Büyük aile").unwrap();
    // Somebody writes before they know about the change, and still gets through.
    b.tell(&g, "yazıyorum");
    a.m.flush().unwrap();
    everybody_hears(&[&a, &b, &c, &d]);
    assert_eq!(a.last(&g).text, "yazıyorum");
    assert_eq!(d.members(&g), 4);
    assert_eq!(d.m.chats().unwrap().iter().find(|x| x.id == g).unwrap().name.as_deref(), Some("Büyük aile"));
    d.tell(&g, "ben de geldim");
    assert_eq!(b.hear(), ["ben de geldim"]);

    // Removed people read nothing any more.
    a.m.remove_from_room(&g, c.m.address()).unwrap();
    a.tell(&g, "gizli");
    everybody_hears(&[&b, &c, &d]);
    assert_eq!(b.last(&g).text, "gizli");
    assert!(c.m.history(&g).unwrap().iter().all(|m| m.text != "gizli"));
    assert!(matches!(c.m.send(&g, "hey"), Err(Error::Left)));
    assert!(c.notes(&g).contains(&Note::Removed { who: c.m.address().clone() }));

    // And they can come back.
    a.m.add_to_room(&g, &[c.m.address().clone()]).unwrap();
    a.tell(&g, "tekrar hoş geldin");
    assert_eq!(c.hear(), ["tekrar hoş geldin"]);

    // Leaving tells the maker, who takes the keys away.
    b.m.leave_room(&g).unwrap();
    b.m.flush().unwrap();
    everybody_hears(&[&a, &c, &d, &b]);
    assert_eq!((a.members(&g), d.members(&g)), (3, 3));

    a.m.leave_room(&g).unwrap();
    a.m.flush().unwrap();
    d.hear();
    assert!(matches!(d.m.send(&g, "hey"), Err(Error::Left)));
}

#[test]
fn a_file_in_a_group_and_an_invitation_from_a_stranger() {
    let Some(r) = relay() else { return };
    let (a, b, c) = (person(&r), person(&r), person(&r));
    b.m.add_contact("A", a.m.address()).unwrap();
    let g = a.m.create_room("Proje", &[b.m.address().clone(), c.m.address().clone()]).unwrap();
    a.m.flush().unwrap();
    b.hear();
    c.hear();
    let status = |p: &Person| p.m.chats().unwrap().into_iter().find(|x| x.id == g).unwrap().status;
    assert_eq!((status(&b), status(&c)), (Status::Accepted, Status::Request));
    c.m.accept(&g).unwrap();
    b.m.send_file(&g, "plan.pdf", &[7; 200_000], "", None).unwrap();
    b.m.flush().unwrap();
    for p in [&a, &c] {
        p.hear();
        assert_eq!(p.m.file(&g, &p.last(&g).id).unwrap().len(), 200_000);
    }
}

#[test]
fn keys_are_replaced_while_both_talk() {
    let Some(r) = relay() else { return };
    let (a, b) = friends(&r);
    a.say(&b, "x");
    b.hear();
    b.say(&a, "x");
    a.hear();
    let before = a.proof(&b);
    // Both write a lot without reading, so their messages cross every change of keys.
    for round in 0..5 {
        for i in 0..30 {
            a.m.send(b.id(), &format!("a{round}.{i}")).unwrap();
            b.m.send(a.id(), &format!("b{round}.{i}")).unwrap();
        }
        a.m.flush().unwrap();
        b.m.flush().unwrap();
        assert_eq!(a.hear().len(), 30, "round {round}");
        assert_eq!(b.hear().len(), 30, "round {round}");
    }
    everybody_hears(&[&a, &b]);
    let (pa, pb) = (a.proof(&b), b.proof(&a));
    assert!(pa.epoch >= before.epoch + 2, "{} {}", pa.epoch, before.epoch);
    assert_eq!((pa.epoch, &pa.code), (pb.epoch, &pb.code));
    assert_eq!(pa.code, before.code); // the code to compare stays
}

#[test]
fn a_backup_brings_everything_back() {
    let Some(r) = relay() else { return };
    let (a, b) = friends(&r);
    a.say(&b, "before");
    b.hear();
    b.say(&a, "answer");
    a.hear();
    let backup = a.m.backup("other pass").unwrap();
    assert!(!backup.windows(6).any(|w| w == b"before"));

    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(Messenger::restore(dir.path(), "new", &backup, "wrong"), Err(Error::Unlock)));
    assert!(matches!(
        Messenger::restore(dir.path(), "new", b"rubbish, not a backup at all", "x"),
        Err(Error::BadBackup)
    ));
    let m = Messenger::restore(dir.path(), "new", &backup, "other pass").unwrap();
    let a = Person { m, dir };
    assert_eq!(a.m.history(b.id()).unwrap().len(), 2);
    a.m.register().unwrap();
    a.hear(); // greets with fresh keys
    a.m.flush().unwrap();
    b.hear();
    assert_eq!(b.notes(a.id()), [Note::Restarted]);
    b.say(&a, "welcome back");
    assert_eq!(a.hear(), ["welcome back"]);
    a.say(&b, "thanks");
    assert_eq!(b.hear(), ["thanks"]);
    assert_eq!(a.proof(&b).code, b.proof(&a).code);
}

#[test]
fn a_new_passphrase() {
    let Some(r) = relay() else { return };
    let (a, b) = friends(&r);
    a.say(&b, "x");
    assert!(matches!(a.m.change_passphrase("wrong", "new"), Err(Error::Unlock)));
    a.m.change_passphrase("pass", "new").unwrap();
    a.say(&b, "y"); // the open one goes on
    assert!(matches!(Messenger::open(a.dir.path(), "pass"), Err(Error::Unlock)));
    assert_eq!(Messenger::open(a.dir.path(), "new").unwrap().history(b.id()).unwrap().len(), 2);
}

#[test]
fn both_start_at_the_same_time() {
    let Some(r) = relay() else { return };
    let (a, b) = friends(&r);
    a.say(&b, "from a");
    b.say(&a, "from b");
    assert_eq!(a.hear(), ["from b"]);
    assert_eq!(b.hear(), ["from a"]);
    for i in 0..5 {
        a.say(&b, &format!("a{i}"));
        b.say(&a, &format!("b{i}"));
        assert_eq!(a.hear(), [format!("b{i}")]);
        assert_eq!(b.hear(), [format!("a{i}")]);
    }
    assert_eq!(a.proof(&b).code, b.proof(&a).code);
}

#[test]
fn proof_of_a_chat() {
    let Some(r) = relay() else { return };
    let (a, b, c) = (person(&r), person(&r), person(&r));
    assert!(a.m.chat_proof(b.id()).unwrap().is_none());
    a.say(&b, "secret words");
    b.hear();
    c.say(&a, "hello");
    a.hear();
    let (pa, pb) = (a.proof(&b), b.proof(&a));
    assert_eq!(pa.members.len(), 2);
    assert_eq!(pa.code, pb.code); // both sides can compare it
    assert_ne!(pa.code, a.proof(&c).code);
    // The same bytes left one side and reached the other, and they are not the text.
    let (sent, got) = (pa.last_sent.unwrap(), pb.last_received.unwrap());
    assert_eq!((&sent.sha256, sent.bytes), (&got.sha256, got.bytes));
    assert!(!sent.head.contains("secret"));
}

#[test]
fn the_route_to_the_relay() {
    let Some(r) = relay() else { return };
    let t = berid_core::verify::trace(&r).unwrap();
    assert_eq!((t.ip.as_str(), t.tls.is_none()), ("127.0.0.1", true));
    assert_eq!(berid_core::relay_info(&r).unwrap().protocol, 1);
}

#[test]
fn queued_messages_arrive_in_order() {
    let Some(r) = relay() else { return };
    let (a, b) = (person(&r), person(&r));
    for i in 0..20 {
        a.m.send(b.id(), &format!("{i}")).unwrap();
    }
    assert!(b.hear().is_empty());
    assert_eq!(a.m.flush().unwrap(), 21); // the invitation goes first
    assert_eq!(b.hear(), (0..20).map(|i| i.to_string()).collect::<Vec<_>>());
}

#[test]
fn chats_still_start_when_the_keys_run_out() {
    let Some(r) = relay() else { return };
    let (b, eater) = (person(&r), person(&r));
    // Use up all 50 keys without b being online; the last-resort key takes over.
    for i in 0..52 {
        let dir = tempfile::tempdir().unwrap();
        let m = Messenger::create(dir.path(), "p", &r).unwrap();
        m.send(b.id(), &format!("{i}")).unwrap();
        m.flush().unwrap();
    }
    eater.say(&b, "last");
    let heard = b.hear();
    assert_eq!((heard.len(), heard.last().unwrap().as_str()), (53, "last"));
}

#[test]
fn two_processes_share_one_identity() {
    let Some(r) = relay() else { return };
    let (a, b) = (person(&r), person(&r));
    a.say(&b, "start");
    std::thread::scope(|s| {
        for t in 0..3 {
            let a = Messenger::open(a.dir.path(), "pass").unwrap();
            let to = b.id().to_string();
            s.spawn(move || {
                for i in 0..5 {
                    a.send(&to, &format!("{t}.{i}")).unwrap();
                    a.flush().unwrap();
                }
            });
        }
    });
    assert_eq!(b.hear().len(), 16);
}

#[test]
fn strangers_and_mistakes() {
    let Some(r) = relay() else { return };
    let a = person(&r);
    let nobody: Address = "a".repeat(32).parse().unwrap();
    assert!(matches!(a.m.send(nobody.as_str(), "hi"), Err(Error::NotRegistered)));
    assert!(matches!(a.m.send(a.id(), "hi"), Err(Error::SelfMessage)));
    let b = person(&r);
    assert!(matches!(a.m.send(b.id(), "  "), Err(Error::MessageSize(_))));
    assert!(matches!(a.m.send(b.id(), &"x".repeat(16385)), Err(Error::MessageSize(_))));
    a.say(&b, &"\u{1}".repeat(16384)); // six bytes each in JSON: the worst case
    assert_eq!(b.hear()[0].len(), 16384);
    a.m.add_contact("B", b.m.address()).unwrap();
    assert!(matches!(a.m.add_contact("b", &nobody), Err(Error::NameTaken(_))));
    assert!(matches!(a.m.create_room("x", &[]), Err(Error::RoomSize(_))));
    assert!(matches!(Messenger::create(a.dir.path(), "x", &r), Err(Error::IdentityExists)));
}
