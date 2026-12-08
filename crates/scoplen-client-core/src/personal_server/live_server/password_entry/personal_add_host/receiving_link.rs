// SPDX-License-Identifier: Apache-2.0
//! Loopback-only TCP forwarding for the receiving Device. TLS stays end to end.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet},
};

pub(super) struct ReceivingLink {
    pub(super) address: SocketAddr,
    pub(super) upstream: SocketAddr,
    online: watch::Sender<bool>,
    relay: JoinHandle<()>,
}

impl ReceivingLink {
    pub(super) async fn start(origin: &str) -> Option<Self> {
        let origin = reqwest::Url::parse(origin).expect("valid disposable origin");
        if origin.host_str() != Some("localhost") {
            return None;
        }
        let port = origin.port_or_known_default().expect("disposable HTTPS port");
        // Use separate loopback addresses so multiple Device relays can share the signed origin.
        let upstream = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let relay_addresses = std::iter::once(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
            .chain((2..=254).map(|last| SocketAddr::from((Ipv4Addr::new(127, 0, 0, last), port))))
            .collect::<Vec<_>>();
        let listener = TcpListener::bind(relay_addresses.as_slice())
            .await
            .expect("bind a test-only address for the receiving Device");
        let address = listener.local_addr().expect("receiving Device address");
        let (online, state) = watch::channel(true);
        let relay = tokio::spawn(forward(listener, upstream, state));
        Some(Self { address, upstream, online, relay })
    }

    pub(super) fn set_online(&self, online: bool) {
        self.online.send(online).expect("the Device's TCP relay is running");
    }
}

impl Drop for ReceivingLink {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

async fn forward(listener: TcpListener, upstream: SocketAddr, mut online: watch::Receiver<bool>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            state = online.changed() => {
                if state.is_err() {
                    return;
                }
                if !*online.borrow_and_update() {
                    connections.shutdown().await;
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            connection = listener.accept() => {
                let (mut device, _) = connection.expect("accept a loopback test connection");
                if *online.borrow() {
                    connections.spawn(async move {
                        if let Ok(mut server) = TcpStream::connect(upstream).await {
                            let _ = copy_bidirectional(&mut device, &mut server).await;
                        }
                    });
                }
            }
        }
    }
}
