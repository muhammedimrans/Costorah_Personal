use super::*;
use crate::hardlock::parse_request;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let b = l.accept().unwrap().0;
    for s in [&a, &b] {
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    }
    (a, b)
}

/// A ClientHello, with the server name if there is one.
fn hello(names: &[&str], padding: usize) -> Vec<u8> {
    let mut ext = vec![];
    for n in names {
        let n = n.as_bytes();
        let l = n.len() as u16;
        ext.extend([0, 0]);
        ext.extend((l + 5).to_be_bytes());
        ext.extend((l + 3).to_be_bytes());
        ext.push(0);
        ext.extend(l.to_be_bytes());
        ext.extend(n);
    }
    ext.extend([0, 21]);
    ext.extend((padding as u16).to_be_bytes());
    ext.extend(vec![0; padding]);
    let mut m = vec![3, 3];
    m.extend([7; 32]);
    m.extend([0, 0, 2, 0x13, 1, 1, 0]);
    m.extend((ext.len() as u16).to_be_bytes());
    m.extend(ext);
    let mut msg = vec![1, 0];
    msg.extend((m.len() as u16).to_be_bytes());
    msg.extend(m);
    msg
}

fn records(msg: &[u8], size: usize) -> Vec<u8> {
    msg.chunks(size).flat_map(|c| [&[22, 3, 1][..], &(c.len() as u16).to_be_bytes(), c].concat()).collect()
}

fn head_of(req: &str) -> Result<String, String> {
    parse_request(req.as_bytes()).map(|r| String::from_utf8(r.head).unwrap())
}

#[test]
fn the_proxy_writes_the_host_itself() {
    let h = head_of("GET http://allowed.test/x HTTP/1.1\r\nHost: evil.test\r\nhost: evil2.test\r\nAccept: */*\r\n\r\n").unwrap();
    assert_eq!(h, "GET /x HTTP/1.1\r\nHost: allowed.test\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    assert!(head_of("GET http://Allowed.test:443?a=/b HTTP/1.1\r\n\r\n").unwrap().starts_with("GET /?a=/b HTTP/1.1\r\nHost: allowed.test:443\r\n"));
    assert!(head_of("GET HTTP://[2606:4700::1]/ HTTP/1.1\r\n\r\n").unwrap().contains("\r\nHost: [2606:4700::1]\r\n"));
    // what belongs to this hop stays here, also when `Connection` names it
    let h = head_of("GET http://a.test/ HTTP/1.1\r\nConnection: keep-alive, X-Hop\r\nKeep-Alive: 5\r\nX-Hop: 1\r\nUpgrade: h2c\r\nProxy-Authorization: x\r\n\r\n").unwrap();
    assert_eq!(h, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
}

#[test]
fn requests_that_can_be_read_in_two_ways_are_refused() {
    for bad in [
        "GET http://a.test/ HTTP/1.1\r\nX: 1\nHost: evil.test\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nX: 1\rHost: evil.test\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nHost : evil.test\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\n Host: evil.test\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nX: 1\r\n\tHost: evil.test\r\n\r\n",
        "GET http://a.test/\n HTTP/1.1\r\n\r\n",
        "GET\thttp://a.test/ HTTP/1.1\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nno colon\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nX: a\0b\r\n\r\n",
        "GET http://a.test/ HTTP/2.0\r\n\r\n",
        "POST http://a.test/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "POST http://a.test/ HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
        "POST http://a.test/ HTTP/1.1\r\nContent-Length: 1, 1\r\n\r\n",
        "POST http://a.test/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST http://a.test/ HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "POST http://a.test/ HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET http://a.test\\@evil.test/ HTTP/1.1\r\nHost : x\r\n\r\n",
        "GET http://evil.test@a.test/ HTTP/1.1\r\n\r\n",
    ] {
        assert!(parse_request(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

/// What the server receives when the client sends `sent` after its request head.
fn exchange(head: &str, sent: &[u8]) -> (String, String) {
    let req = parse_request(head.as_bytes()).unwrap();
    let ((mut client, c), (up, mut server)) = (pair(), pair());
    let (first, later) = sent.split_at(sent.len() / 2);
    let first = first.to_vec();
    let t = std::thread::spawn(move || one_exchange(c, up, &req.head, req.body, first));
    client.write_all(later).unwrap();
    client.shut_write();
    let mut got = String::new();
    // the server sees the end once the client is done
    server.read_to_string(&mut got).unwrap();
    let _ = server.write_all(b"HTTP/1.1 200 OK\r\n\r\nhi");
    drop(server);
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    t.join().unwrap();
    (got, answer)
}

#[test]
fn a_second_request_on_the_connection_goes_nowhere() {
    let second = "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    let (got, answer) = exchange("GET http://a.test/ HTTP/1.1\r\n\r\n", second.as_bytes());
    assert_eq!(got, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
    assert_eq!(answer, "HTTP/1.1 200 OK\r\n\r\nhi");
    let (got, _) = exchange("POST http://a.test/ HTTP/1.1\r\nContent-Length: 5\r\n\r\n", format!("12345{second}").as_bytes());
    assert!(got.ends_with("\r\n\r\n12345") && !got.contains("evil"), "{got}");
    // a chunked upload arrives whole, written anew, and nothing after it
    let (got, _) = exchange("POST http://a.test/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", format!("005;x=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\n{second}").as_bytes());
    assert!(got.ends_with("\r\n\r\n5\r\nhello\r\na\r\n0123456789\r\n0\r\n\r\n") && !got.contains("evil"), "{got}");
}

#[test]
fn a_broken_chunked_upload_ends_the_connection() {
    for bad in ["zz\r\nhello\r\n0\r\n\r\n", "5\nhello\r\n0\r\n\r\n", "5\r\nhelloX\r\n0\r\n\r\n", "fffffffffffffffff\r\n", "-1\r\n\r\n"] {
        let r = send_body(&mut bad.as_bytes(), &mut vec![], Body::Chunked);
        assert!(r.is_err(), "{bad:?}");
    }
}

#[test]
fn a_tunnel_to_port_80_is_plain_http_for_the_same_host() {
    let ok = |h: &str| inner_request(h.as_bytes(), "a.test", 80).map(|(h, _)| String::from_utf8(h).unwrap());
    assert_eq!(ok("GET /x HTTP/1.1\r\nHost: A.test:80\r\n\r\n").unwrap(), "GET /x HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
    assert!(ok("GET /x HTTP/1.1\r\nHost: evil.test\r\n\r\n").unwrap_err().contains("evil.test"));
    for bad in ["GET http://evil.test/ HTTP/1.1\r\n\r\n", "CONNECT /x HTTP/1.1\r\n\r\n", "PRI * HTTP/2.0\r\n\r\n", "\r\n\r\n"] {
        assert!(ok(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_tls_greeting_names_the_server() {
    let tls = |n: &str| Opening::Tls { name: Some(n.into()) };
    let h = hello(&["a.test"], 1500);
    let one = records(&h, 16384);
    assert_eq!(opening(&one), tls("a.test"));
    assert_eq!(opening(&records(&h, 3)), tls("a.test"), "cut into many records");
    for n in 0..one.len() {
        assert_eq!(opening(&one[..n]), Opening::More, "{n} bytes");
    }
    assert_eq!(opening(&records(&hello(&[], 10), 16384)), Opening::Tls { name: None });
    assert_eq!(opening(&records(&hello(&["a.test", "evil.test"], 10), 16384)), Opening::Other, "two names");
    // lengths that point past the end
    for i in 0..60 {
        let mut bad = one.clone();
        bad[i] ^= 0xff;
        let _ = opening(&bad);
    }
    assert_eq!(opening(b"SSH-2.0-OpenSSH_9.6\r\n"), Opening::Ssh);
    assert_eq!(opening(b"SS"), Opening::More);
    assert_eq!(opening(b"GET / HTTP/1.1\r\n"), Opening::Other);
    let fits = |b: &[u8], host| opening_fits(&opening(b), host).is_ok();
    assert!(fits(&one, "a.test") && fits(&one, "A.test.") && !fits(&one, "b.test") && !fits(&one, "1.2.3.4"));
    let none = records(&hello(&[], 10), 16384);
    assert!(fits(&none, "1.2.3.4") && fits(&none, "2606:4700::1") && !fits(&none, "a.test"));
    assert!(!fits(b"GET / HTTP/1.1\r\n", "a.test"));
}

#[test]
fn a_tunnel_carries_nothing_to_the_server_before_the_name_fits() {
    let run = |greeting: Vec<u8>| {
        let ((mut client, c), (up, mut server)) = (pair(), pair());
        let (tx, rx) = mpsc::channel();
        let t = std::thread::spawn(move || tx.send(checked_tunnel(c, up, "a.test", vec![])).unwrap());
        // in two pieces, as networks do
        let (x, y) = greeting.split_at(greeting.len() / 2);
        client.write_all(x).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        client.write_all(y).unwrap();
        let _ = client.write_all(b"after");
        client.shut_write();
        let mut got = vec![];
        let _ = server.read_to_end(&mut got);
        let _ = server.write_all(b"answer");
        drop(server);
        let mut answer = vec![];
        let _ = client.read_to_end(&mut answer);
        t.join().unwrap();
        (rx.recv().unwrap(), got, answer)
    };
    let good = records(&hello(&["a.test"], 400), 16384);
    let (r, got, answer) = run(good.clone());
    assert!(r.is_ok() && got == [&good[..], b"after"].concat() && answer == b"answer");
    let (r, got, _) = run(records(&hello(&["evil.test"], 400), 16384));
    assert!(r.unwrap_err().contains("evil.test") && got.is_empty());
    let (r, got, _) = run(b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n".to_vec());
    assert!(r.is_err() && got.is_empty());
}
