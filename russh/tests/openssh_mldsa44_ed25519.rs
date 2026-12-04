#![cfg(all(unix, feature = "mldsa44-ed25519"))]

use std::borrow::Cow;
use std::fs;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use russh::keys::agent::client::AgentClient;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{
    Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
};
use russh::{Preferred, client, kex};

const HYBRID: Algorithm = Algorithm::MlDsa44Ed25519;
const HOST: &str = "127.0.0.1";
const TIMEOUT: Duration = Duration::from_secs(10);

fn run(command: &mut Command) -> Result<String> {
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

struct KnownHost {
    port: u16,
    path: PathBuf,
}

impl client::Handler for KnownHost {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, presented: &PublicKeyOrCertificate) -> Result<bool> {
        let key = presented.public_key();
        Ok(key.algorithm() == HYBRID
            && russh::keys::check_known_hosts_path(HOST, self.port, &key, &self.path)?)
    }
}

async fn connect(
    sshd: &Path,
    config: &Path,
    known_hosts: &Path,
    host_key: &PublicKey,
) -> Result<client::Handle<KnownHost>> {
    // Each instance inherits a loopback socket and uses only the test config.
    let listener = tokio::net::TcpListener::bind((HOST, 0)).await?;
    let address: SocketAddr = listener.local_addr()?;
    fs::write(
        known_hosts,
        format!("[{HOST}]:{} {}\n", address.port(), host_key.to_openssh()?),
    )?;
    let (sshd, config) = (sshd.to_owned(), config.to_owned());
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let socket = socket.into_std()?;
        socket.set_nonblocking(false)?;
        let stdin = OwnedFd::from(socket.try_clone()?);
        let stdout = OwnedFd::from(socket);
        tokio::process::Command::new(sshd)
            .args(["-i", "-e", "-f"])
            .arg(config)
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .kill_on_drop(true)
            .status()
            .await
    });

    let config = client::Config {
        preferred: Preferred {
            kex: Cow::Borrowed(&[kex::MLKEM768X25519_SHA256]),
            key: Cow::Borrowed(&[HYBRID]),
            ..Preferred::DEFAULT
        },
        public_key_auth_algorithms: Some(Cow::Borrowed(&[HYBRID])),
        ..client::Config::default()
    };
    let handler = KnownHost {
        port: address.port(),
        path: known_hosts.to_owned(),
    };
    tokio::time::timeout(TIMEOUT, client::connect(Arc::new(config), address, handler)).await?
}

#[tokio::test]
#[ignore = "requires an OpenSSH 10.6 installation in OPENSSH_10_6_PREFIX"]
async fn openssh_10_6_hybrid_host_user_keys_and_agent() -> Result<()> {
    let prefix =
        PathBuf::from(std::env::var_os("OPENSSH_10_6_PREFIX").context("missing OpenSSH prefix")?);
    let sshd = prefix.join("sbin/sshd");
    let ssh_keygen = prefix.join("bin/ssh-keygen");
    let version = Command::new(prefix.join("bin/ssh")).arg("-V").output()?;
    ensure!(
        String::from_utf8_lossy(&version.stderr).starts_with("OpenSSH_10.6"),
        "expected OpenSSH 10.6"
    );

    let tmp = tempfile::tempdir()?;
    let host_key = tmp.path().join("host_key");
    run(Command::new(&ssh_keygen)
        .args([
            "-q",
            "-t",
            "mldsa44-ed25519",
            "-N",
            "",
            "-C",
            "interop-host",
            "-f",
        ])
        .arg(&host_key))?;
    let host = russh::keys::load_secret_key(&host_key, None)?;
    assert_eq!(host.algorithm(), HYBRID);
    assert_eq!(
        host.public_key().key_data(),
        russh::keys::load_public_key(host_key.with_extension("pub"))?.key_data()
    );

    let key = Arc::new(PrivateKey::random(&mut rand::rng(), HYBRID)?);
    let user_key = tmp.path().join("user_key");
    key.write_openssh_file(&user_key, LineEnding::LF)?;
    assert_eq!(fs::metadata(&user_key)?.permissions().mode() & 0o777, 0o600);
    let extracted = run(Command::new(&ssh_keygen).arg("-y").arg("-f").arg(&user_key))?;
    assert_eq!(
        PublicKey::from_openssh(extracted.trim_end())?.key_data(),
        key.public_key().key_data()
    );
    let authorized_keys = tmp.path().join("authorized_keys");
    fs::write(
        &authorized_keys,
        format!("{}\n", key.public_key().to_openssh()?),
    )?;

    let config = tmp.path().join("sshd_config");
    fs::write(
        &config,
        format!(
            "HostKey \"{}\"\nAuthorizedKeysFile \"{}\"\n\
             KexAlgorithms mlkem768x25519-sha256\n\
             HostKeyAlgorithms ssh-mldsa44-ed25519\n\
             PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n\
             AuthenticationMethods publickey\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             UsePAM no\nStrictModes no\n",
            host_key.display(),
            authorized_keys.display()
        ),
    )?;
    let known_hosts = tmp.path().join("known_hosts");
    let user = run(Command::new("id").arg("-un"))?;
    let user = user.trim_end();
    let mut session = connect(&sshd, &config, &known_hosts, host.public_key()).await?;
    let ed25519 = Arc::new(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?);
    assert!(
        !tokio::time::timeout(
            TIMEOUT,
            session.authenticate_publickey(user, PrivateKeyWithHashAlg::new(ed25519, None))
        )
        .await??
        .success()
    );
    assert!(
        tokio::time::timeout(
            TIMEOUT,
            session.authenticate_publickey(user, PrivateKeyWithHashAlg::new(key.clone(), None))
        )
        .await??
        .success()
    );
    drop(session);

    let agent_socket = tmp.path().join("agent.sock");
    let _agent_process = tokio::process::Command::new(prefix.join("bin/ssh-agent"))
        .args(["-D", "-a"])
        .arg(&agent_socket)
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut agent = tokio::time::timeout(TIMEOUT, async {
        loop {
            if let Ok(agent) = AgentClient::connect_uds(&agent_socket).await {
                break agent;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    agent.add_identity(&key, &[]).await?;
    let identities = agent.request_identities().await?;
    assert_eq!(identities.len(), 1);
    let mut session = connect(&sshd, &config, &known_hosts, host.public_key()).await?;
    assert!(
        tokio::time::timeout(
            TIMEOUT,
            session.authenticate_publickey_with(user, key.public_key().clone(), None, &mut agent),
        )
        .await??
        .success()
    );
    Ok(())
}
