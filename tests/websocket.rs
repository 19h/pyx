//! WebSocket proxying with a real client and server.
mod common;
use common::*;
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use tokio_tungstenite::tungstenite::{
    self, Error, Message, WebSocket,
    client::IntoClientRequest,
    handshake::server::{Request, Response},
};

fn proxy(upstream: u16) -> (Pyx, u16) {
    let port = free_port();
    let pyx = Pyx::start(
        &format!(
            r#"
proxy.timeout.io: 700
hosts:
  "localhost:{port}":
    listen: {{host: 127.0.0.1, port: {port}}}
    paths: {{"/": {{proxy.reverse.url: "http://127.0.0.1:{upstream}"}}}}
"#
        ),
        &[port],
    );
    (pyx, port)
}

/// WebSocket server that picks the subprotocol "chat" and runs `f` on each connection.
fn server(f: impl Fn(WebSocket<TcpStream>) + Send + Clone + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let f = f.clone();
            std::thread::spawn(move || {
                #[allow(clippy::result_large_err)]
                let pick = |_: &Request, mut response: Response| {
                    let name = "chat".parse().unwrap();
                    response.headers_mut().insert("sec-websocket-protocol", name);
                    Ok(response)
                };
                f(tungstenite::accept_hdr(stream, pick).unwrap());
            });
        }
    });
    port
}

fn connect(port: u16) -> (WebSocket<TcpStream>, tungstenite::handshake::client::Response) {
    let mut request = format!("ws://localhost:{port}/x").into_client_request().unwrap();
    request.headers_mut().insert("sec-websocket-protocol", "other,chat".parse().unwrap());
    let stream = TcpStream::connect(addr(port)).unwrap();
    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    tungstenite::client(request, stream).expect("handshake")
}

fn echo(mut ws: WebSocket<TcpStream>) {
    while let Ok(message) = ws.read() {
        if (message.is_binary() || message.is_text()) && ws.send(message).is_err() {
            return;
        }
    }
}

#[test]
fn subprotocol_large_messages_and_clean_close() {
    let (_p, port) = proxy(server(echo));
    let (mut ws, response) = connect(port);
    assert_eq!(response.headers()["sec-websocket-protocol"], "chat");
    let big = Message::Binary(vec![42; 16 * 1024 * 1024 - 1]);
    ws.send(big.clone()).unwrap();
    assert!(ws.read().unwrap() == big);
    ws.close(None).unwrap();
    loop {
        match ws.read() {
            Ok(_) => {}
            Err(Error::ConnectionClosed) => break,
            Err(e) => panic!("unclean close: {e}"),
        }
    }
}

#[test]
fn quiet_connections_outlive_the_io_timeout() {
    let (_p, port) = proxy(server(echo));
    let (mut ws, _) = connect(port);
    std::thread::sleep(Duration::from_millis(1500));
    ws.send(Message::Text("still here".into())).unwrap();
    assert_eq!(ws.read().unwrap(), Message::Text("still here".into()));
}

#[test]
fn last_message_before_the_server_leaves_is_delivered() {
    let (_p, port) = proxy(server(|mut ws| {
        let _ = ws.send(Message::Text("bye".into()));
    }));
    for _ in 0..50 {
        assert_eq!(connect(port).0.read().unwrap(), Message::Text("bye".into()));
    }
}

#[test]
fn rejected_upgrades_pass_through() {
    let reply = "HTTP/1.1 403 Forbidden\r\nX-Why: policy\r\nKeep-Alive: 5\r\nContent-Length: 2\r\n\r\nno";
    let backend = Backend::new(Script::Respond(reply.into()));
    let (_p, port) = proxy(backend.port);
    let upgrade = format!(
        "GET /x HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    let mut stream = TcpStream::connect(addr(port)).unwrap();
    use std::io::{Read, Write};
    stream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    stream.write_all(upgrade.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let reply = parse_reply(&raw);
    assert_eq!((reply.status, reply.text().as_str()), (403, "no"));
    assert_eq!((reply.header("x-why"), reply.header("keep-alive")), (Some("policy"), None));
}

#[test]
fn abrupt_disconnects_leave_the_server_working() {
    let (_p, port) = proxy(server(echo));
    for _ in 0..150 {
        drop(connect(port));
    }
    // More than the per-IP limit in total: slots must have been released.
    std::thread::sleep(Duration::from_millis(200));
    let (mut ws, _) = connect(port);
    ws.send(Message::Text("ok".into())).unwrap();
    assert_eq!(ws.read().unwrap(), Message::Text("ok".into()));
}
