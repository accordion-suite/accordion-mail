//! A stand-in for the internet: DNS, and mail servers that listen on this
//! computer.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use accordion_module::internet::{
    Answering, AppService, AppVisit, AppsListening, Arrival, Connection, Dane, Encrypt, FetchError,
    Fetched, LookupError, MailServer, Published, Receiving, RecordsError, ServiceRecord,
};
use accordion_module::{BoxFuture, Internet};
use base64ct::{Base64, Encoding};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;

/// Where this server says it is.
pub const HERE: &str = "198.51.100.20";

#[derive(Default)]
pub struct World {
    inside: Mutex<Inside>,
    published: watch::Sender<Published>,
    /// Where connections to port 25 go, while Mail listens.
    arrivals: Mutex<Option<mpsc::Sender<Arrival>>>,
    receiving: watch::Sender<Receiving>,
    /// Where mail apps' connections go, while Mail listens for them.
    visits: Mutex<Option<mpsc::Sender<AppVisit>>>,
    apps: watch::Sender<AppsListening>,
    /// The other names the server answers for.
    answering: watch::Sender<Answering>,
}

#[derive(Default)]
struct Inside {
    /// The domains the DNS host lets Accordion change.
    managed: Vec<String>,
    /// TXT records, by name.
    texts: BTreeMap<String, Vec<String>>,
    /// Whether other servers still see the records from before.
    behind: Option<BTreeMap<String, Vec<String>>>,
    mail_servers: HashMap<String, Vec<MailServer>>,
    /// Whether the domains' name servers still answer with the MX records
    /// from before, as for a few seconds after a change through an API.
    mail_behind: Option<HashMap<String, Vec<MailServer>>>,
    addresses: HashMap<String, Vec<IpAddr>>,
    names: HashMap<IpAddr, String>,
    /// The port on this computer that stands for an address.
    ports: HashMap<IpAddr, u16>,
    /// Names whose lookups fail for now.
    failing: Vec<String>,
    connections: Vec<IpAddr>,
    /// What web addresses hold.
    web: HashMap<String, Vec<u8>>,
    /// Policies at https addresses, with their type.
    policies: HashMap<String, (Option<String>, Vec<u8>)>,
    /// What signed DNS says about each mail server's certificate.
    dane: HashMap<String, Result<Dane, LookupError>>,
    /// The web addresses Accordion fetched, in order.
    fetched: Vec<String>,
    /// SRV records, by name.
    services: BTreeMap<String, Vec<ServiceRecord>>,
    /// CNAME records, by name.
    aliases: BTreeMap<String, String>,
}

impl World {
    pub fn new() -> Arc<Self> {
        accordion_mail::trust_for_tests(authority().der.clone());
        Arc::new(Self::default())
    }

    fn change<T>(&self, change: impl FnOnce(&mut Inside) -> T) -> T {
        change(&mut self.inside.lock().unwrap())
    }

    /// Lets Accordion change `domain`'s records.
    pub fn manage(&self, domain: &str) {
        self.change(|it| it.managed.push(domain.to_owned()));
    }

    pub fn set_texts(&self, name: &str, texts: &[&str]) {
        let texts = texts.iter().map(|&text| text.to_owned()).collect();
        self.change(|it| it.texts.insert(name.to_owned(), texts));
    }

    pub fn services_at(&self, name: &str) -> Vec<ServiceRecord> {
        self.change(|it| it.services.get(name).cloned().unwrap_or_default())
    }

    pub fn set_services(&self, name: &str, records: Vec<ServiceRecord>) {
        self.change(|it| it.services.insert(name.to_owned(), records));
    }

    /// What `name` is an alias for.
    pub fn alias_of(&self, name: &str) -> Option<String> {
        self.change(|it| it.aliases.get(name).cloned())
    }

    pub fn set_alias(&self, name: &str, target: &str) {
        self.change(|it| it.aliases.insert(name.to_owned(), target.to_owned()));
    }

    pub fn texts_at(&self, name: &str) -> Vec<String> {
        self.change(|it| it.texts.get(name).cloned().unwrap_or_default())
    }

    /// Has other servers go on seeing the records as they are now, until
    /// [`Self::catch_up`].
    pub fn fall_behind(&self) {
        self.change(|it| it.behind = Some(it.texts.clone()));
    }

    pub fn catch_up(&self) {
        self.change(|it| it.behind = None);
    }

    /// Has the name servers go on answering with the MX records as they
    /// are now.
    pub fn mail_falls_behind(&self) {
        self.change(|it| it.mail_behind = Some(it.mail_servers.clone()));
    }

    pub fn fail(&self, name: &str, failing: bool) {
        self.change(|it| {
            it.failing.retain(|one| one != name);
            if failing {
                it.failing.push(name.to_owned());
            }
        });
    }

    pub fn set_addresses(&self, host: &str, addresses: &[&str]) {
        let addresses = addresses.iter().map(|ip| ip.parse().unwrap()).collect();
        self.change(|it| it.addresses.insert(host.to_owned(), addresses));
    }

    pub fn set_name(&self, address: &str, name: &str) {
        self.change(|it| it.names.insert(address.parse().unwrap(), name.to_owned()));
    }

    /// Says which servers take `domain`'s mail.
    pub fn mail_goes(&self, domain: &str, servers: &[(u16, &str)]) {
        let servers = servers
            .iter()
            .map(|&(preference, host)| MailServer {
                preference,
                host: host.to_owned(),
            })
            .collect();
        self.change(|it| it.mail_servers.insert(domain.to_owned(), servers));
    }

    /// Starts a mail server at `host`, which is at `address`.
    pub async fn serve(&self, host: &str, address: &str, post: Post) -> Arc<Post> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        self.set_addresses(host, &[address]);
        self.change(|it| it.ports.insert(address.parse().unwrap(), port));
        let post = Arc::new(post);
        let serving = post.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let post = serving.clone();
                tokio::spawn(async move {
                    let _ = post.answer(stream).await;
                });
            }
        });
        post
    }

    /// A listener on this computer that stands for `host` at `address`,
    /// for stand-in servers of other kinds.
    pub async fn bind(&self, host: &str, address: &str) -> TcpListener {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        self.set_addresses(host, &[address]);
        self.change(|it| it.ports.insert(address.parse().unwrap(), port));
        listener
    }

    /// Puts `contents` at a web address.
    pub fn put_web(&self, address: &str, contents: &[u8]) {
        self.change(|it| it.web.insert(address.to_owned(), contents.to_vec()));
    }

    /// Puts a policy at an https address, such as a domain's MTA-STS one.
    pub fn put_policy(&self, address: &str, kind: Option<&str>, contents: &str) {
        let policy = (kind.map(str::to_owned), contents.as_bytes().to_vec());
        self.change(|it| it.policies.insert(address.to_owned(), policy));
    }

    /// Says what signed DNS says about `host`'s certificate.
    pub fn set_dane(&self, host: &str, dane: Result<Dane, LookupError>) {
        self.change(|it| it.dane.insert(host.to_owned(), dane));
    }

    /// The web addresses Accordion fetched, in order.
    pub fn fetched(&self) -> Vec<String> {
        self.change(|it| it.fetched.clone())
    }

    /// Whether Mail listens on port 25.
    pub fn listening(&self) -> bool {
        self.arrivals.lock().unwrap().is_some()
    }

    /// Connects to this server's port 25 from `address`, as another mail
    /// server does, and returns the connection.
    pub async fn arrive(&self, address: &str) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let arrivals = self.arrivals.lock().unwrap().clone();
        let arrival = Arrival {
            stream,
            from: SocketAddr::new(address.parse().unwrap(), 41000),
            encrypt: Some(encrypt()),
        };
        arrivals
            .expect("Mail is listening")
            .send(arrival)
            .await
            .unwrap();
        client
    }

    /// Connects to this server's IMAP port from `address`, as a mail app
    /// does, and returns the connection. It counts as encrypted, as on
    /// port 993, unless `encrypted` is false.
    pub async fn visit(&self, address: &str, encrypted: bool) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let visits = self.visits.lock().unwrap().clone();
        let visit = AppVisit {
            service: AppService::Imap,
            stream: Box::new(stream),
            from: SocketAddr::new(address.parse().unwrap(), 52000),
            encrypted: encrypted.then(|| "TLSv1.3".to_owned()),
            starttls: None,
        };
        visits
            .expect("Mail is listening for mail apps")
            .send(visit)
            .await
            .unwrap();
        client
    }

    /// Connects to this server's port for sending from `address`, as a
    /// mail app does, and returns the connection. With `starttls`, it's
    /// port 587, where encryption starts when the app asks, with
    /// [`certificate`]. Otherwise it counts as encrypted, as on port 465.
    pub async fn submit(&self, address: &str, starttls: bool) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let visits = self.visits.lock().unwrap().clone();
        let visit = AppVisit {
            service: AppService::Submission,
            stream: Box::new(stream),
            from: SocketAddr::new(address.parse().unwrap(), 53000),
            encrypted: (!starttls).then(|| "TLSv1.3".to_owned()),
            starttls: starttls.then(encrypt),
        };
        visits
            .expect("Mail is listening for mail apps")
            .send(visit)
            .await
            .unwrap();
        client
    }

    /// Every address connected to, in order.
    pub fn connections(&self) -> Vec<IpAddr> {
        self.change(|it| it.connections.clone())
    }

    fn look<T: Send + 'static>(
        &self,
        name: &str,
        find: impl FnOnce(&Inside) -> Option<T>,
    ) -> BoxFuture<Result<T, LookupError>> {
        let found = self.change(|it| {
            if it.failing.iter().any(|one| one == name) {
                return Err(LookupError::Failed("timed out".into()));
            }
            find(it).ok_or(LookupError::NoRecord)
        });
        Box::pin(async move { found })
    }
}

/// Whether Accordion can change the records at `name`.
fn is_managed(it: &Inside, name: &str) -> bool {
    it.managed
        .iter()
        .any(|domain| name == domain || name.ends_with(&format!(".{domain}")))
}

impl Internet for World {
    fn dns_host(&self) -> Option<&'static str> {
        Some("Cloudflare")
    }

    fn records(&self, name: &str) -> BoxFuture<Result<Vec<String>, RecordsError>> {
        let found = self.change(|it| {
            let managed = it
                .managed
                .iter()
                .any(|domain| name == domain || name.ends_with(&format!(".{domain}")));
            match managed {
                true => Ok(it.texts.get(name).cloned().unwrap_or_default()),
                false => Err(RecordsError::NotManaged),
            }
        });
        Box::pin(async move { found })
    }

    fn set_records(&self, name: &str, values: Vec<String>) -> BoxFuture<Result<(), RecordsError>> {
        self.change(|it| match values.is_empty() {
            true => it.texts.remove(name),
            false => it.texts.insert(name.to_owned(), values),
        });
        Box::pin(async { Ok(()) })
    }

    fn service_records(&self, name: &str) -> BoxFuture<Result<Vec<ServiceRecord>, RecordsError>> {
        let found = self.change(|it| match is_managed(it, name) {
            true => Ok(it.services.get(name).cloned().unwrap_or_default()),
            false => Err(RecordsError::NotManaged),
        });
        Box::pin(async move { found })
    }

    fn set_service_records(
        &self,
        name: &str,
        records: Vec<ServiceRecord>,
    ) -> BoxFuture<Result<(), RecordsError>> {
        let done = self.change(|it| {
            if !is_managed(it, name) {
                return Err(RecordsError::NotManaged);
            }
            match records.is_empty() {
                true => it.services.remove(name),
                false => it.services.insert(name.to_owned(), records),
            };
            Ok(())
        });
        Box::pin(async move { done })
    }

    fn point_here(&self, name: &str, here: bool) -> BoxFuture<Result<(), RecordsError>> {
        let done = self.change(|it| {
            if !is_managed(it, name) {
                return Err(RecordsError::NotManaged);
            }
            if here {
                it.aliases
                    .insert(name.to_owned(), "home.example.com".to_owned());
            } else if it.aliases.get(name).map(String::as_str) == Some("home.example.com") {
                it.aliases.remove(name);
            }
            Ok(())
        });
        Box::pin(async move { done })
    }

    fn answer_for(&self, names: Vec<String>) {
        self.answering.send_replace(Answering {
            ready: !names.is_empty(),
            names,
            problem: None,
        });
    }

    fn answering(&self) -> watch::Receiver<Answering> {
        self.answering.subscribe()
    }

    fn sign(&self, content: Vec<u8>) -> BoxFuture<Result<Vec<u8>, String>> {
        Box::pin(async move { Ok([b"signed:".as_slice(), &content].concat()) })
    }

    fn publish(&self, label: Option<&'static str>) {
        self.published.send_replace(Published {
            name: label.map(|label| format!("{label}.home.example.com")),
            address: label.map(|_| HERE.parse().unwrap()),
            problem: None,
        });
    }

    fn published(&self) -> watch::Receiver<Published> {
        self.published.subscribe()
    }

    fn texts(&self, name: &str) -> BoxFuture<Result<Vec<String>, LookupError>> {
        self.look(name, |it| {
            it.behind.as_ref().unwrap_or(&it.texts).get(name).cloned()
        })
    }

    fn lookup_texts(&self, name: &str) -> BoxFuture<Result<Vec<String>, LookupError>> {
        self.look(name, |it| it.texts.get(name).cloned())
    }

    fn mail_servers(&self, domain: &str) -> BoxFuture<Result<Vec<MailServer>, LookupError>> {
        self.look(domain, |it| it.mail_servers.get(domain).cloned())
    }

    fn mail_servers_now(&self, domain: &str) -> BoxFuture<Result<Vec<MailServer>, LookupError>> {
        self.look(domain, |it| {
            it.mail_behind
                .as_ref()
                .unwrap_or(&it.mail_servers)
                .get(domain)
                .cloned()
        })
    }

    fn mail_records(&self, domain: &str) -> BoxFuture<Result<Vec<MailServer>, RecordsError>> {
        let found = self.change(|it| match it.managed.iter().any(|one| one == domain) {
            true => Ok(it.mail_servers.get(domain).cloned().unwrap_or_default()),
            false => Err(RecordsError::NotManaged),
        });
        Box::pin(async move { found })
    }

    fn set_mail_records(
        &self,
        domain: &str,
        servers: Vec<MailServer>,
    ) -> BoxFuture<Result<(), RecordsError>> {
        self.change(|it| match servers.is_empty() {
            true => it.mail_servers.remove(domain),
            false => it.mail_servers.insert(domain.to_owned(), servers),
        });
        Box::pin(async { Ok(()) })
    }

    fn receive(&self, arrivals: Option<mpsc::Sender<Arrival>>) {
        let port = arrivals.as_ref().map(|_| 25);
        *self.arrivals.lock().unwrap() = arrivals;
        self.receiving.send_replace(Receiving {
            port,
            forwarded: port.map(|_| true),
            problem: None,
        });
    }

    fn receiving(&self) -> watch::Receiver<Receiving> {
        self.receiving.subscribe()
    }

    fn serve_apps(&self, visits: Option<mpsc::Sender<AppVisit>>) {
        let on = visits.is_some();
        *self.visits.lock().unwrap() = visits;
        self.apps.send_replace(AppsListening {
            imap: on.then_some(993),
            smtps: on.then_some(465),
            submission: on.then_some(587),
            problem: None,
        });
    }

    fn apps(&self) -> watch::Receiver<AppsListening> {
        self.apps.subscribe()
    }

    fn addresses(&self, host: &str) -> BoxFuture<Result<Vec<IpAddr>, LookupError>> {
        self.look(host, |it| it.addresses.get(host).cloned())
    }

    fn names(&self, address: IpAddr) -> BoxFuture<Result<Vec<String>, LookupError>> {
        self.look("", |it| {
            it.names.get(&address).map(|name| vec![name.clone()])
        })
    }

    fn dane(&self, _: &str, host: &str) -> BoxFuture<Result<Dane, LookupError>> {
        let found = self.change(|it| it.dane.get(host).cloned().unwrap_or(Ok(Dane::None)));
        Box::pin(async move { found })
    }

    fn connect(&self, to: SocketAddr) -> BoxFuture<io::Result<TcpStream>> {
        let port = self.change(|it| {
            it.connections.push(to.ip());
            it.ports.get(&to.ip()).copied()
        });
        Box::pin(async move {
            match port {
                Some(port) => TcpStream::connect(("127.0.0.1", port)).await,
                None => Err(io::ErrorKind::ConnectionRefused.into()),
            }
        })
    }

    fn fetch(&self, address: &str, max: usize) -> BoxFuture<Result<Fetched, FetchError>> {
        let found = self.change(|it| {
            it.fetched.push(address.to_owned());
            it.web.get(address).cloned()
        });
        Box::pin(async move {
            match found {
                Some(body) if body.len() > max => Err(FetchError::TooBig),
                Some(body) => Ok(Fetched { kind: None, body }),
                None => Err(FetchError::Status(404)),
            }
        })
    }

    fn fetch_exactly(&self, address: &str, max: usize) -> BoxFuture<Result<Fetched, FetchError>> {
        let found = self.change(|it| {
            it.fetched.push(address.to_owned());
            it.policies.get(address).cloned()
        });
        Box::pin(async move {
            match found {
                Some((_, body)) if body.len() > max => Err(FetchError::TooBig),
                Some((kind, body)) => Ok(Fetched { kind, body }),
                None => Err(FetchError::Status(404)),
            }
        })
    }
}

/// The certificate a stand-in server shows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Cert {
    /// One nobody vouches for, as many mail servers have.
    #[default]
    SelfSigned,
    /// One the stand-in authority made for this name, which Mail trusts in
    /// tests as an authority the computer has.
    Valid(String),
}

/// The stand-in authority, made once for every test.
pub struct Authority {
    pub der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

pub fn authority() -> &'static Authority {
    static AUTHORITY: OnceLock<Authority> = OnceLock::new();
    AUTHORITY.get_or_init(|| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Authority {
            der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        }
    })
}

/// A certificate chain and its key.
pub type Chain = (Vec<CertificateDer<'static>>, Vec<u8>);

/// How a mail server's encryption is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls {
    Works,
    /// Offered, but it hangs up once it starts.
    Broken,
    /// Someone between adds an answer of their own before it starts.
    Meddled,
    None,
}

type ToAnswer = Box<dyn Fn(&str) -> &'static str + Send>;

/// A mail server, and what it took.
pub struct Post {
    pub tls: Tls,
    pub cert: Cert,
    /// The username and password it asks for, as a relay does.
    pub auth: Option<(&'static str, &'static str)>,
    pub greeting: &'static str,
    pub size: Option<u64>,
    /// What it answers to an address, such as "250 OK". Tests change it.
    pub to: Mutex<ToAnswer>,
    /// What it answers once it has a message.
    pub end: Mutex<&'static str>,
    /// How long it looks at a message before answering.
    pub slow: Duration,
    /// Whether a client went on after someone meddled.
    pub went_on: AtomicBool,
    /// Whether a client tried to sign in, rightly or not.
    pub heard_auth: AtomicBool,
    pub got: Mutex<Vec<Got>>,
}

/// A message a mail server took.
#[derive(Clone, Debug, Default)]
pub struct Got {
    pub hello: String,
    pub encrypted: bool,
    /// Who signed in, and with what password.
    pub signed_in: Option<(String, String)>,
    pub from: String,
    pub to: Vec<String>,
    pub message: Vec<u8>,
}

impl Default for Post {
    fn default() -> Self {
        Self {
            tls: Tls::Works,
            cert: Cert::SelfSigned,
            auth: None,
            greeting: "220 ready",
            size: Some(35_000_000),
            to: Mutex::new(Box::new(|_| "250 OK")),
            end: Mutex::new("250 2.0.0 OK queued"),
            slow: Duration::ZERO,
            went_on: AtomicBool::new(false),
            heard_auth: AtomicBool::new(false),
            got: Mutex::default(),
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

impl Post {
    pub fn answer_to(&self, answer: impl Fn(&str) -> &'static str + Send + 'static) {
        *self.to.lock().unwrap() = Box::new(answer);
    }

    /// Waits until it has `count` messages, and returns them.
    pub async fn took(&self, count: usize) -> Vec<Got> {
        for _ in 0..200 {
            let got = self.got.lock().unwrap().clone();
            if got.len() >= count {
                assert_eq!(got.len(), count);
                return got;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("never got {count}: {:?}", self.got.lock().unwrap().len());
    }

    async fn answer(&self, stream: TcpStream) -> io::Result<()> {
        let mut talk: BufReader<Box<dyn Stream>> = BufReader::new(Box::new(stream));
        let mut got = Got::default();
        talk.write_all(format!("{}\r\n", self.greeting).as_bytes())
            .await?;
        loop {
            let mut line = String::new();
            if talk.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            let line = line.trim_end();
            let inside = |line: &str| {
                let start = line.find('<').unwrap() + 1;
                line[start..line.find('>').unwrap()].to_owned()
            };
            let reply = match line.split([' ', ':']).next().unwrap() {
                "EHLO" => {
                    line[5..].clone_into(&mut got.hello);
                    let mut reply = "250-hello\r\n".to_owned();
                    if let Some(size) = self.size {
                        reply.push_str(&format!("250-SIZE {size}\r\n"));
                    }
                    if self.tls != Tls::None && !got.encrypted {
                        reply.push_str("250-STARTTLS\r\n");
                    }
                    if self.auth.is_some() {
                        reply.push_str("250-AUTH LOGIN PLAIN\r\n");
                    }
                    reply + "250 HELP"
                }
                "STARTTLS" => {
                    if self.tls == Tls::Meddled {
                        talk.write_all(b"220 go on\r\n250 hello\r\n").await?;
                        // The client hangs up rather than go on.
                        let mut rest = Vec::new();
                        talk.read_until(0, &mut rest).await?;
                        self.went_on.store(!rest.is_empty(), Ordering::SeqCst);
                        return Ok(());
                    }
                    talk.write_all(b"220 go on\r\n").await?;
                    if self.tls == Tls::Broken {
                        return Ok(());
                    }
                    let stream = TlsAcceptor::from(self.certificate())
                        .accept(talk.into_inner())
                        .await?;
                    talk = BufReader::new(Box::new(stream));
                    got.encrypted = true;
                    continue;
                }
                "AUTH" => {
                    self.heard_auth.store(true, Ordering::SeqCst);
                    let given = line.strip_prefix("AUTH PLAIN ").unwrap_or_default();
                    let decoded = Base64::decode_vec(given).unwrap_or_default();
                    let parts: Vec<String> = decoded
                        .split(|byte| *byte == 0)
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect();
                    match (parts.as_slice(), self.auth) {
                        ([none, user, password], Some((wanted_user, wanted_password)))
                            if none.is_empty()
                                && user == wanted_user
                                && password == wanted_password =>
                        {
                            got.signed_in = Some((user.clone(), password.clone()));
                            "235 2.7.0 Signed in".to_owned()
                        }
                        _ => "535 5.7.8 Wrong username or password".to_owned(),
                    }
                }
                "MAIL" if self.auth.is_some() && got.signed_in.is_none() => {
                    "530 5.7.0 Sign in first".to_owned()
                }
                "MAIL" => {
                    got.from = inside(line);
                    "250 OK".to_owned()
                }
                "RCPT" => {
                    let to = inside(line);
                    let answer = (self.to.lock().unwrap())(&to);
                    if answer.starts_with('2') {
                        got.to.push(to);
                    }
                    answer.to_owned()
                }
                "DATA" => {
                    talk.write_all(b"354 go on\r\n").await?;
                    loop {
                        let mut line = Vec::new();
                        talk.read_until(b'\n', &mut line).await?;
                        if line == b".\r\n" {
                            break;
                        }
                        assert!(line.ends_with(b"\r\n"), "a line that ends by itself");
                        let line = line.strip_prefix(b".").unwrap_or(&line);
                        got.message.extend_from_slice(line);
                    }
                    tokio::time::sleep(self.slow).await;
                    let end = *self.end.lock().unwrap();
                    if end.starts_with('2') {
                        self.got.lock().unwrap().push(got.clone());
                    }
                    end.to_owned()
                }
                "QUIT" => {
                    return talk.write_all(b"221 bye\r\n").await;
                }
                other => format!("500 what is {other}"),
            };
            talk.write_all(format!("{reply}\r\n").as_bytes()).await?;
            talk.flush().await?;
        }
    }
}

impl Post {
    /// The certificate chain it shows, with its key, made once for each
    /// kind.
    pub fn chain(&self) -> Chain {
        static MADE: OnceLock<Mutex<HashMap<Cert, Chain>>> = OnceLock::new();
        let mut made = MADE.get_or_init(Mutex::default).lock().unwrap();
        made.entry(self.cert.clone())
            .or_insert_with(|| match &self.cert {
                Cert::SelfSigned => {
                    let made =
                        rcgen::generate_simple_self_signed(vec!["someone.else.example".into()])
                            .unwrap();
                    (
                        vec![made.cert.der().clone()],
                        made.signing_key.serialize_der(),
                    )
                }
                Cert::Valid(host) => {
                    let key = KeyPair::generate().unwrap();
                    let cert = CertificateParams::new(vec![host.clone()])
                        .unwrap()
                        .signed_by(&key, &authority().issuer)
                        .unwrap();
                    (
                        vec![cert.der().clone(), authority().der.clone()],
                        key.serialize_der(),
                    )
                }
            })
            .clone()
    }

    fn certificate(&self) -> Arc<ServerConfig> {
        let (chain, key) = self.chain();
        server_config(chain, key)
    }
}

/// Encryption with [`certificate`], as the server's own.
fn encrypt() -> Encrypt {
    Arc::new(|stream: Box<dyn Connection>| {
        Box::pin(async move {
            let secured = TlsAcceptor::from(certificate()).accept(stream).await?;
            let secured: Box<dyn Connection> = Box::new(secured);
            Ok((secured, "TLSv1.3".to_owned()))
        })
    })
}

/// A certificate nobody vouches for, as many mail servers have.
fn certificate() -> Arc<ServerConfig> {
    let made = rcgen::generate_simple_self_signed(vec!["someone.else.example".into()]).unwrap();
    server_config(
        vec![made.cert.der().clone()],
        made.signing_key.serialize_der(),
    )
}

#[allow(deprecated)]
pub fn server_config(chain: Vec<CertificateDer<'static>>, key: Vec<u8>) -> Arc<ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    )
}
