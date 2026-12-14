// The test server's certificate is P-256, which the client offers only with `p256`.
#![cfg(feature = "p256")]

use embedded_tls::TlsCipherSuite;
use embedded_tls::TlsError;
use embedded_tls::nonblocking::TlsConnection;
use embedded_tls::nonblocking::Workbuf;
use log::info;
use mio::net::TcpListener;
use std::io;
use std::io::Read as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::net::TcpStream;
use std::sync::OnceLock;

mod common;
mod tlsserver;

static ADDR: OnceLock<SocketAddr> = OnceLock::new();

fn setup() -> SocketAddr {
    *ADDR.get_or_init(|| {
        env_logger::init();

        let addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();

        let listener = TcpListener::bind(addr).expect("cannot listen on port");
        let addr = listener
            .local_addr()
            .expect("error retrieving socket address");

        std::thread::spawn(move || {
            tlsserver::run(listener);
        });

        addr
    })
}

static ADDR_MTLS: OnceLock<SocketAddr> = OnceLock::new();

/// Like [`setup`], but the server requires (and verifies) a client certificate,
/// exercising the `ClientCert`/`ClientCertVerify` states of the non-blocking
/// handshake.
fn setup_mtls() -> SocketAddr {
    *ADDR_MTLS.get_or_init(|| {
        let addr: SocketAddr = "127.0.0.1:12346".parse().unwrap();
        let listener = TcpListener::bind(addr).expect("cannot listen on port");
        let addr = listener
            .local_addr()
            .expect("error retrieving socket address");

        std::thread::spawn(move || {
            use rustls::server::AllowAnyAuthenticatedClient;
            use tlsserver::*;

            let test_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
            let ca = load_certs(&test_dir.join("data").join("ca-cert.pem"));
            let certs = load_certs(&test_dir.join("data").join("server-cert.pem"));
            let privkey = load_private_key(&test_dir.join("data").join("server-key.pem"));

            let mut client_auth_roots = rustls::RootCertStore::empty();
            for root in ca.iter() {
                client_auth_roots.add(root).unwrap();
            }

            let config = rustls::ServerConfig::builder()
                .with_cipher_suites(rustls::ALL_CIPHER_SUITES)
                .with_kx_groups(&rustls::ALL_KX_GROUPS)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(
                    AllowAnyAuthenticatedClient::new(client_auth_roots).boxed(),
                )
                .with_single_cert(certs, privkey)
                .unwrap();

            run_with_config(listener, config);
        });

        addr
    })
}

const BUFFER_SIZE: usize = 16384;

/// A very simple connection buffer.
struct Buffer {
    receive_buffer: [u8; BUFFER_SIZE],
    receive_buffer_rptr: usize,
    receive_buffer_wptr: usize,

    transmit_buffer: [u8; BUFFER_SIZE],
    transmit_buffer_wptr: usize,
    transmit_buffer_rptr: usize,

    rx_limit: usize,
}

impl Buffer {
    /// Create an empty buffer.
    pub fn new() -> Self {
        Self {
            receive_buffer: [0; BUFFER_SIZE],
            receive_buffer_rptr: 0,
            receive_buffer_wptr: 0,
            transmit_buffer: [0; BUFFER_SIZE],
            transmit_buffer_wptr: 0,
            transmit_buffer_rptr: 0,
            rx_limit: usize::MAX,
        }
    }

    /// Creates a TLS workbuf based on the currently valid data, and calls `f`
    /// with it. Finally, the buffer pointers will be adjusted to the consumed
    /// and submitted RX/TX bytes.
    ///
    /// Both RX and TX buffers are re-presented on the next call (if not consumed/submitted) so
    /// in-place encryption and decryption can be used.
    pub fn call_tls<CipherSuite, F, R>(&mut self, tls: &mut TlsConnection<CipherSuite>, f: F) -> R
    where
        CipherSuite: TlsCipherSuite + 'static,
        F: FnOnce(&mut TlsConnection<CipherSuite>, &mut Workbuf) -> R,
    {
        // RX: All received but non-consumed RX bytes
        // TX: All (initially unused) bytes until the end of the buffer.
        let mut workbuf = tls.take_workbuf(
            &mut self.receive_buffer[self.receive_buffer_rptr..self.receive_buffer_wptr],
            &mut self.transmit_buffer[self.transmit_buffer_wptr..],
        );

        // Call the closure.
        let res = f(tls, &mut workbuf);

        // Upon completion, the number of consumed RX bytes will be dropped from
        // the begin of the buffer by adjusting `receive_buf_rptr`, and the number
        // of submitted TX bytes will be marked as pending by adjusting
        // `transmit_buf_wptr`.

        let (rx_used, tx_complete) = tls.put_workbuf(workbuf);

        self.receive_buffer_rptr += rx_used;
        self.transmit_buffer_wptr += tx_complete;

        res
    }

    /// Attempts to transmit submitted TX data to the given TCP stream. The
    /// operation can block.
    pub fn try_transmit(&mut self, stream: &mut TcpStream) {
        let tx = stream
            .write(&self.transmit_buffer[self.transmit_buffer_rptr..self.transmit_buffer_wptr])
            .expect("tcp write failed");
        if tx != 0 {
            info!(">> {tx} TX");
        }
        self.transmit_buffer_rptr += tx;
    }

    /// Attempts to read RX data from the given TCP stream. The operation can be
    /// chosen to be blocking or non-blocking.
    pub fn try_receive(&mut self, stream: &mut TcpStream, blocking: bool) {
        stream
            .set_nonblocking(!blocking)
            .expect("set nonblocking failed");

        // Consider an optional read limit
        let end_rx_buffer =
            (self.receive_buffer_wptr.saturating_add(self.rx_limit)).min(self.receive_buffer.len());

        let rx =
            match stream.read(&mut self.receive_buffer[self.receive_buffer_wptr..end_rx_buffer]) {
                Ok(rx) => rx,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                Err(e) => panic!("TCP read failed {e:?}"),
            };
        if rx != 0 {
            info!(">> {rx} RX");
        }
        self.receive_buffer_wptr += rx;

        // Default back to blocking.
        stream
            .set_nonblocking(false)
            .expect("set nonblocking failed");
    }

    /// Like `call_tls`, but retries after handling TCP data when
    /// `TlsError::WouldBlock` is returned. Other return values are passed
    /// through.
    pub fn retry_blocking<CipherSuite, F, R>(
        &mut self,
        tls: &mut TlsConnection<CipherSuite>,
        stream: &mut TcpStream,
        mut f: F,
    ) -> Result<R, TlsError>
    where
        CipherSuite: TlsCipherSuite + 'static,
        F: FnMut(&mut TlsConnection<CipherSuite>, &mut Workbuf) -> Result<R, TlsError>,
    {
        loop {
            let res = self.call_tls(tls, |tls, workbuf| f(tls, workbuf));
            match res {
                Err(TlsError::WouldBlock) => {
                    self.optimize();
                    self.try_transmit(stream);
                    self.try_receive(stream, true);
                }
                other => return other,
            }
        }
    }

    /// Rotates the buffer to drop unused data. This operation is not efficient.
    pub fn optimize(&mut self) {
        self.receive_buffer.rotate_left(self.receive_buffer_rptr);
        self.receive_buffer_wptr -= self.receive_buffer_rptr;
        self.receive_buffer_rptr = 0;

        self.transmit_buffer.rotate_left(self.transmit_buffer_rptr);
        self.transmit_buffer_wptr -= self.transmit_buffer_rptr;
        self.transmit_buffer_rptr = 0;
    }
}

#[test]
fn test_nonblocking_ping() {
    use embedded_tls::nonblocking::*;
    use std::net::TcpStream;

    let addr = setup();
    let mut stream = TcpStream::connect(addr).expect("error connecting to server");

    log::info!("Connected");

    let mut buf = Buffer::new();

    let config = TlsConfig::new().with_server_name("localhost");

    let mut context = TlsContext::new(&config, InsecureNoVerify);

    let mut tls: TlsConnection<Aes128GcmSha256> = TlsConnection::new();

    while !tls.opened {
        info!("not opened, continue handshake.");
        buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.continue_open(&mut context, workbuf)
        })
        .expect("TLS open failed");
    }

    log::info!("Established");

    let written = buf
        .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.write(b"ping", workbuf)
        })
        .expect("error writing data");

    assert_eq!(written, 4);

    buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| tls.flush(workbuf))
        .expect("error flushing data");

    // Make sure reading into a 0 length buffer doesn't loop
    let mut rx_buf = [0; 0];
    let sz = buf
        .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.read(workbuf, &mut rx_buf)
        })
        .expect("error reading data");

    assert_eq!(sz, 0);

    let mut rx_buf = [0; 4096];
    let sz = buf
        .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.read(workbuf, &mut rx_buf)
        })
        .expect("error reading data");

    assert_eq!(4, sz);
    assert_eq!(b"ping", &rx_buf[..sz]);
    log::info!("Read {} bytes: {:?}", sz, &rx_buf[..sz]);

    // Test that embedded-tls doesn't block if the buffer is empty.
    let mut rx_buf = [0; 0];
    let sz = buf
        .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.read(workbuf, &mut rx_buf)
        })
        .expect("error reading data");

    assert_eq!(sz, 0);

    // Exercise full buffer behavior by keeping to send data.

    let mut total_rx = 0;
    let mut total_tx = 0;
    const BYTES_TO_SEND: usize = 512 * 1024;
    let mut tx_was_blocked = false;

    while total_rx < BYTES_TO_SEND {
        let buffer = [0; 1000];
        let bytes_to_send = (BYTES_TO_SEND - total_tx).min(buffer.len());
        if bytes_to_send != 0 {
            let written = buf
                .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
                    tls.write(&buffer[0..bytes_to_send], workbuf)
                })
                .expect("error writing data");
            total_tx += written;

            assert!(written != 0);

            // Was this a partial write?
            tx_was_blocked |= written != bytes_to_send;

            if total_tx == BYTES_TO_SEND {
                buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| tls.flush(workbuf))
                    .expect("error writing data");
            }
        }

        // Ensure we also exercise all various phases of empty receive buffers
        // by limiting RX to 1 byte per attempt. This is quite slow so only do it for the last 10%.
        if total_rx > BYTES_TO_SEND * 9 / 10 {
            buf.rx_limit = 1;
        }

        buf.optimize();
        buf.try_receive(&mut stream, false);
        buf.try_transmit(&mut stream);

        while {
            let mut rx_buf = [0; 4096];

            let rx = match buf.call_tls(&mut tls, |tls, workbuf| tls.read(workbuf, &mut rx_buf)) {
                Ok(rx) => Ok(rx),
                Err(TlsError::WouldBlock) => Ok(0),
                other => other,
            }
            .expect("error reading data");

            total_rx += rx;

            rx != 0
        } {}
    }

    // Ensure we at least once ran into a TX partial write.
    assert!(tx_was_blocked);

    let mut tx_buf = [0; 1000];
    let mut rx_buf = [0; 1000];

    for pktsize in 0..tx_buf.len() {
        embedded_tls::embassy_crypto::rng_fill_bytes(&mut tx_buf);

        let written = buf
            .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
                tls.write(&tx_buf[0..pktsize], workbuf)
            })
            .expect("error writing data");

        assert_eq!(written, pktsize);
        buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| tls.flush(workbuf))
            .expect("error flushing data");

        let sz = buf
            .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
                tls.read(workbuf, &mut rx_buf[0..pktsize])
            })
            .expect("error reading data");
        assert_eq!(sz, pktsize);
        assert_eq!(tx_buf[0..pktsize], rx_buf[0..pktsize]);
    }

    buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| tls.close(workbuf))
        .expect("error closing session data");

    buf.try_transmit(&mut stream);
}

/// Exercises the mutual-TLS handshake (`ClientCert`/`ClientCertVerify` states)
/// through the non-blocking API, then a minimal round-trip to confirm the
/// session is usable.
#[test]
fn test_nonblocking_client_cert() {
    use embedded_tls::nonblocking::*;

    let addr = setup_mtls();
    let client_cert_der = pem_parser::pem_to_der(include_str!("data/client-cert.pem"));
    let private_key_der = pem_parser::pem_to_der(include_str!("data/client-key.pem"));

    let mut stream = TcpStream::connect(addr).expect("error connecting to server");
    let mut buf = Buffer::new();

    let config = TlsConfig::new().with_server_name("factbird.com");
    let private_key = PrivateKey::from_sec1_der(&private_key_der).expect("invalid private key");
    let mut context = TlsContext::new(&config, InsecureNoVerify)
        .with_client_cert(Certificate::X509(&client_cert_der[..]), &private_key);

    let mut tls: TlsConnection<Aes128GcmSha256> = TlsConnection::new();

    while !tls.opened {
        buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.continue_open(&mut context, workbuf)
        })
        .expect("TLS open failed");
    }

    let written = buf
        .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.write(b"ping", workbuf)
        })
        .expect("error writing data");
    assert_eq!(written, 4);
    buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| tls.flush(workbuf))
        .expect("error flushing data");

    let mut rx_buf = [0; 4096];
    let sz = buf
        .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.read(workbuf, &mut rx_buf)
        })
        .expect("error reading data");
    assert_eq!(b"ping", &rx_buf[..sz]);

    buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| tls.close(workbuf))
        .expect("error closing session data");
    buf.try_transmit(&mut stream);
}

/// The rustls test server does not know `max_fragment_length`, so it does not accept it.
#[test]
fn test_nonblocking_max_fragment_length_not_accepted() {
    use embedded_tls::nonblocking::*;

    let addr = setup();
    let mut stream = TcpStream::connect(addr).expect("error connecting to server");
    let mut buf = Buffer::new();
    let config = TlsConfig::new()
        .with_server_name("localhost")
        .with_max_fragment_length(MaxFragmentLength::Bits12);
    let mut context = TlsContext::new(&config, InsecureNoVerify);
    let mut tls: TlsConnection<Aes128GcmSha256> = TlsConnection::new();
    let result = buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
        tls.continue_open(&mut context, workbuf)
    });
    assert!(
        matches!(result, Err(TlsError::MaxFragmentLengthNotAccepted)),
        "{result:?}"
    );
}

/// Records injected into the TCP stream by someone without the keys are refused, not taken as
/// the server's: a `close_notify`, and a NewSessionTicket after the handshake.
#[test]
fn test_nonblocking_unprotected_records_are_refused() {
    use embedded_tls::nonblocking::*;

    let addr = setup();
    let injected: [&[u8]; 2] = [
        &[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00],
        &[
            0x16, 0x03, 0x03, 0x00, 0x12, 0x04, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x3c, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ],
    ];
    for record in injected {
        let mut stream = TcpStream::connect(addr).expect("error connecting to server");
        let mut buf = Buffer::new();
        let config = TlsConfig::new().with_server_name("localhost");
        let mut context = TlsContext::new(&config, InsecureNoVerify);
        let mut tls: TlsConnection<Aes128GcmSha256> = TlsConnection::new();
        while !tls.opened {
            buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
                tls.continue_open(&mut context, workbuf)
            })
            .expect("TLS open failed");
        }

        // A round trip, so that nothing the server sent is left in the receive buffer.
        buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
            tls.write(b"ping", workbuf)
        })
        .expect("error writing data");
        buf.retry_blocking(&mut tls, &mut stream, |tls, workbuf| tls.flush(workbuf))
            .expect("error flushing data");
        let mut rx_buf = [0; 4096];
        let sz = buf
            .retry_blocking(&mut tls, &mut stream, |tls, workbuf| {
                tls.read(workbuf, &mut rx_buf)
            })
            .expect("error reading data");
        assert_eq!(b"ping", &rx_buf[..sz]);

        let end = buf.receive_buffer_wptr + record.len();
        buf.receive_buffer[buf.receive_buffer_wptr..end].copy_from_slice(record);
        buf.receive_buffer_wptr = end;
        let result = buf.call_tls(&mut tls, |tls, workbuf| tls.decrypt_pending(workbuf));
        assert!(matches!(result, Err(TlsError::InvalidRecord)), "{result:?}");
        assert!(tls.opened);
    }
}
