"""
ssl_utils.py – Jackfruit Link Failure Detection & Recovery

Generates a self-signed PKI (CA → server cert + client cert) and exposes
ssl.SSLContext factories for server-side (controller / switch data-plane)
and client-side (switches / network client) connections.

Mutual TLS (mTLS) is enforced: both sides present and verify certificates.
"""

import os
import ssl
import subprocess
import logging

logger = logging.getLogger(__name__)

_CERT_DIR    = 'certs'
_CA_KEY      = os.path.join(_CERT_DIR, 'ca.key')
_CA_CERT     = os.path.join(_CERT_DIR, 'ca.crt')
_SERVER_KEY  = os.path.join(_CERT_DIR, 'server.key')
_SERVER_CSR  = os.path.join(_CERT_DIR, 'server.csr')
_SERVER_CERT = os.path.join(_CERT_DIR, 'server.crt')
_CLIENT_KEY  = os.path.join(_CERT_DIR, 'client.key')
_CLIENT_CSR  = os.path.join(_CERT_DIR, 'client.csr')
_CLIENT_CERT = os.path.join(_CERT_DIR, 'client.crt')


def generate_certificates(force: bool = False) -> None:
    """
    Generate a local PKI with OpenSSL (subprocess):
      1.  CA key + self-signed root certificate
      2.  Server (controller) key, CSR, certificate signed by CA
      3.  Client (switch/client) key, CSR, certificate signed by CA

    If the files already exist *force* must be True to regenerate.
    Requires OpenSSL ≥ 1.1.1 on PATH.
    """
    os.makedirs(_CERT_DIR, exist_ok=True)

    if not force and os.path.exists(_SERVER_CERT) and os.path.exists(_CLIENT_CERT):
        logger.info("[SSL] Certificates already present – skipping generation.")
        return

    logger.info("[SSL] Generating self-signed PKI with OpenSSL …")

    def run(*args):
        subprocess.run(list(args), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # ── 1. CA ────────────────────────────────────────────────────────────────
    run('openssl', 'genrsa', '-out', _CA_KEY, '2048')
    run('openssl', 'req', '-new', '-x509',
        '-key', _CA_KEY, '-out', _CA_CERT,
        '-days', '3650',
        '-subj', '/C=IN/ST=KA/O=Jackfruit/CN=JackfruitCA')

    # ── 2. Server (controller) ───────────────────────────────────────────────
    run('openssl', 'genrsa', '-out', _SERVER_KEY, '2048')
    run('openssl', 'req', '-new',
        '-key', _SERVER_KEY, '-out', _SERVER_CSR,
        '-subj', '/C=IN/ST=KA/O=Jackfruit/CN=controller')
    run('openssl', 'x509', '-req',
        '-in', _SERVER_CSR,
        '-CA', _CA_CERT, '-CAkey', _CA_KEY, '-CAcreateserial',
        '-out', _SERVER_CERT, '-days', '3650')

    # ── 3. Client (switches + network client) ───────────────────────────────
    run('openssl', 'genrsa', '-out', _CLIENT_KEY, '2048')
    run('openssl', 'req', '-new',
        '-key', _CLIENT_KEY, '-out', _CLIENT_CSR,
        '-subj', '/C=IN/ST=KA/O=Jackfruit/CN=switch')
    run('openssl', 'x509', '-req',
        '-in', _CLIENT_CSR,
        '-CA', _CA_CERT, '-CAkey', _CA_KEY, '-CAcreateserial',
        '-out', _CLIENT_CERT, '-days', '3650')

    logger.info(f"[SSL] PKI written to {_CERT_DIR}/")


# ── SSL context factories ────────────────────────────────────────────────────

def get_server_context() -> ssl.SSLContext:
    """
    SSL context for any *listening* socket (controller port, switch data port).
    Requires client certificate (mutual TLS).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(_SERVER_CERT, _SERVER_KEY)
    ctx.load_verify_locations(_CA_CERT)
    ctx.verify_mode = ssl.CERT_REQUIRED          # enforce mTLS
    return ctx


def get_client_context() -> ssl.SSLContext:
    """
    SSL context for any *connecting* socket (switches, network client).
    Presents client certificate; verifies server against our CA.
    Hostname checking is disabled because we use 127.0.0.1 throughout.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_cert_chain(_CLIENT_CERT, _CLIENT_KEY)
    ctx.load_verify_locations(_CA_CERT)
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_REQUIRED
    return ctx
