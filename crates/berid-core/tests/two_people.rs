//! Real chats over a real relay. Set BERID_TEST_RELAY to run them; `tests/run.sh`
//! does so for the Go server and for the PHP relay.

use berid_core::{Delivery, Error, Event, Messenger};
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

impl Person {
    fn say(&self, to: &Person, text: &str) {
        self.m.send(to.m.address(), text).unwrap();
        self.m.flush().unwrap();
    }

    fn hear(&self) -> Vec<String> {
        let read = |e| match e {
            Event::Message(m) => m.text,
            Event::Unreadable(why) => panic!("unreadable: {why}"),
        };
        let mut all = vec![];
        loop {
            let batch = self.m.receive(0).unwrap();
            if batch.is_empty() {
                return all;
            }
            all.extend(batch.into_iter().map(read));
        }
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
    assert_eq!(b2.receive(0).unwrap().len(), 1);
    let h = b2.history(&b2.resolve("ayşe").unwrap()).unwrap();
    assert_eq!(h.len(), 4);
    assert_eq!(h[2].delivery, Delivery::Sent);
    assert_eq!(h[3].delivery, Delivery::Received);
}

#[test]
fn both_start_at_the_same_time() {
    let Some(r) = relay() else { return };
    let (a, b) = (person(&r), person(&r));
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
}

#[test]
fn queued_messages_arrive_in_order() {
    let Some(r) = relay() else { return };
    let (a, b) = (person(&r), person(&r));
    for i in 0..20 {
        a.m.send(b.m.address(), &format!("{i}")).unwrap();
    }
    assert!(b.hear().is_empty());
    assert_eq!(a.m.flush().unwrap(), 20);
    assert_eq!(b.hear(), (0..20).map(|i| i.to_string()).collect::<Vec<_>>());
}

#[test]
fn many_people_write_to_one() {
    let Some(r) = relay() else { return };
    let b = person(&r);
    let others: Vec<_> = (0..4).map(|_| person(&r)).collect();
    for (i, o) in others.iter().enumerate() {
        o.say(&b, &format!("{i}"));
    }
    assert_eq!(b.hear(), ["0", "1", "2", "3"]);
    assert_eq!(b.m.contacts().unwrap().len(), 4);
}

#[test]
fn chats_still_start_when_the_keys_run_out() {
    let Some(r) = relay() else { return };
    let b = person(&r);
    let eater = person(&r);
    // Use up all 50 keys without b being online; the last-resort key takes over.
    for i in 0..52 {
        let dir = tempfile::tempdir().unwrap();
        let m = Messenger::create(dir.path(), "p", &r).unwrap();
        m.send(b.m.address(), &format!("{i}")).unwrap();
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
            let to = b.m.address().clone();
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
    let nobody = "a".repeat(32).parse().unwrap();
    assert!(matches!(a.m.send(&nobody, "hi"), Err(Error::NotRegistered)));
    assert!(matches!(a.m.send(a.m.address(), "hi"), Err(Error::SelfMessage)));
    let b = person(&r);
    assert!(matches!(a.m.send(b.m.address(), "  "), Err(Error::MessageSize(_))));
    assert!(matches!(a.m.send(b.m.address(), &"x".repeat(16385)), Err(Error::MessageSize(_))));
    a.say(&b, &"\u{1}".repeat(16384)); // six bytes each in JSON: the worst case
    assert_eq!(b.hear()[0].len(), 16384);
    a.m.add_contact("B", b.m.address()).unwrap();
    assert!(matches!(a.m.add_contact("b", &nobody), Err(Error::NameTaken(_))));
    assert!(matches!(Messenger::create(a.dir.path(), "x", &r), Err(Error::IdentityExists)));
}
