"""TLS 1.3 measurements on OpenSSL (the OpenSSL bundled with the Python
`cryptography` package, accessed through pyOpenSSL).

Go's TLS stack has no ML-DSA signature scheme, so conventional certificate
chains signed with ML-DSA, and the DIT certificate profile, are measured here.
The certificates, keys and DIT staple are written by `ditbench serve -export`
for the same deployment the Go server uses.

Configurations (one TCP port each, base port + index):
    ecdsa    conventional chain, ECDSA P-256 (leaf with two SCTs, intermediate)
    mldsa44  the same chain with ML-DSA-44 keys and signatures
    mldsa65  the same chain with ML-DSA-65 keys and signatures
    ditc     DIT certificate profile, offline delegation: an epoch certificate
             issued by the domain's identity key, CertificateVerify by the
             epoch key, and the staple. The specification carries the staple
             in the certificate-status field; OpenSSL 4.1 as used here did not
             deliver custom status payloads in TLS 1.3, so the measurement
             carries it in a non-critical extension of the epoch certificate
             (see ditc-carriage.json for the byte difference).

Commands:
    serve  --dir D --host H --port P [--sequential] [--configs ...]
    probe  --dir D --host H --port P --config C --n N --conc K --out F
    bytes  --dir D --config C --reps R
    cpu    --dir D --config C --seconds S --workers W     (server pinned to CPU 0)
"""
import argparse, json, os, socket, struct, subprocess, sys, threading, time, resource
from OpenSSL import SSL

CONFIGS = ['ecdsa', 'mldsa44', 'mldsa65', 'ditc']
DOMAIN = {'ecdsa': b'www.hybrid.test', 'mldsa44': b'www.hybrid.test', 'mldsa65': b'www.hybrid.test',
          'ditc': b'od.example'}


def server_ctx(d, cfg):
    ctx = SSL.Context(SSL.TLS_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.use_certificate_chain_file(os.path.join(d, cfg + '-chain.pem'))
    ctx.use_privatekey_file(os.path.join(d, cfg + '-key.pem'))
    ctx.check_privatekey()
    # ditc: the staple is inside the epoch certificate (see certprof); the
    # OpenSSL build used did not deliver custom status payloads in TLS 1.3.
    return ctx


served = 0
served_lock = threading.Lock()


def handle(ctx, c):
    global served
    try:
        # A kernel receive timeout keeps the socket blocking (a Python socket
        # timeout would make it non-blocking, which OpenSSL does not expect).
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 60, 0))
        # Disable Nagle's algorithm, as Go and production servers do; with it,
        # small TLS records wait for an acknowledgement and add a round trip.
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s = SSL.Connection(ctx, c)
        s.set_accept_state()
        s.do_handshake()
        with served_lock:
            served += 1
        try:
            b = s.recv(1)
            if b:
                s.send(b)
        except (SSL.Error, OSError):
            pass
    except (SSL.Error, OSError):
        pass
    finally:
        c.close()


def serve(args):
    ths = []
    for i, cfg in enumerate(CONFIGS):
        if args.configs and cfg not in args.configs.split(','):
            continue
        ctx = server_ctx(args.dir, cfg)
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((args.host, args.port + i))
        ls.listen(256)

        def loop(ls=ls, ctx=ctx):
            while True:
                c, _ = ls.accept()
                if args.sequential:
                    handle(ctx, c)
                else:
                    threading.Thread(target=handle, args=(ctx, c), daemon=True).start()
        t = threading.Thread(target=loop, daemon=True)
        t.start()
        ths.append(t)
    # control port: "stat" -> "served cpu_seconds"
    cs = socket.socket()
    cs.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    cs.bind((args.host, args.port + 100))
    cs.listen(4)
    print('READY', flush=True)
    while True:
        c, _ = cs.accept()
        c.recv(16)
        ru = resource.getrusage(resource.RUSAGE_SELF)
        with served_lock:
            c.sendall(('%d %.6f\n' % (served, ru.ru_utime + ru.ru_stime)).encode())
        c.close()


class Verifier:
    """Persistent ditverify process (certificate-profile staple checks)."""

    def __init__(self, d, binpath):
        self.p = subprocess.Popen([binpath, '-trust', os.path.join(d, 'trust.json'),
                                   '-anchor', os.path.join(d, 'anchor.bin')],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.lock = threading.Lock()

    def verify(self, domain, cert, staple):
        body = bytes([len(domain)]) + domain + len(cert).to_bytes(3, 'big') + cert + len(staple).to_bytes(3, 'big') + staple
        with self.lock:
            self.p.stdin.write(struct.pack('>I', len(body)) + body)
            self.p.stdin.flush()
            st = self.p.stdout.read(1)[0]
            n = struct.unpack('>H', self.p.stdout.read(2))[0]
            msg = self.p.stdout.read(n)
        if st != 0:
            raise RuntimeError('DIT verification failed: ' + msg.decode())


def client_ctx(d, cfg):
    ctx = SSL.Context(SSL.TLS_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    if cfg == 'ditc':
        # Certification-path validation is replaced by DIT verification; the
        # staple is kept on the connection object for the check.
        ctx.set_verify(SSL.VERIFY_NONE, lambda *a: True)

        def ocsp_cb(conn, data, _):
            conn._dit_staple = data
            return True
        ctx.set_ocsp_client_callback(ocsp_cb)
    else:
        ctx.load_verify_locations(os.path.join(d, cfg + '-root.pem'))
        ctx.set_verify(SSL.VERIFY_PEER, lambda *a: a[-1])
    return ctx


def connect(ctx, cfg, host, port, verifier, timeout):
    """One connection, driven through memory BIOs so every TLS byte is
    counted. Returns (ms to authenticated, bytes client->server, server->client)."""
    t0 = time.perf_counter()
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.settimeout(timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c = SSL.Connection(ctx, None)
    c.set_tlsext_host_name(DOMAIN[cfg])
    if cfg != 'ditc':
        vp = SSL._lib.SSL_get0_param(c._ssl)
        SSL._lib.X509_VERIFY_PARAM_set1_host(vp, DOMAIN[cfg], 0)
    c.set_connect_state()
    up = down = 0
    try:
        while True:
            try:
                c.do_handshake()
                done = True
            except SSL.WantReadError:
                done = False
            try:
                out = c.bio_read(1 << 20)
                raw.sendall(out)
                up += len(out)
            except SSL.WantReadError:
                pass
            if done:
                break
            data = raw.recv(1 << 16)
            if not data:
                raise ConnectionError('server closed during handshake')
            down += len(data)
            c.bio_write(data)
        if cfg == 'ditc':
            x = c.get_peer_certificate()
            from OpenSSL import crypto
            der = crypto.dump_certificate(crypto.FILETYPE_ASN1, x)
            verifier.verify(DOMAIN[cfg], der, b'')
        ms = (time.perf_counter() - t0) * 1e3
        return ms, up, down
    finally:
        raw.close()


def probe(args):
    ctx = client_ctx(args.dir, args.config)
    verifier = Verifier(args.dir, args.ditverify) if args.config == 'ditc' else None
    port = args.port + CONFIGS.index(args.config)
    samples, lock = [], threading.Lock()

    def worker(n):
        for _ in range(n):
            try:
                ms, up, down = connect(ctx, args.config, args.host, port, verifier, args.timeout)
                s = {'ms': ms, 'up': up, 'down': down}
            except Exception as e:
                s = {'ms': args.timeout * 1e3, 'err': str(e)[:80]}
            with lock:
                samples.append(s)
    per = args.n // args.conc
    ths = [threading.Thread(target=worker, args=(per,)) for _ in range(args.conc)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    out = {'config': 'ossl_' + args.config, 'samples': samples}
    with open(args.out, 'w') as f:
        json.dump(out, f)


def start_server(args, sequential, pin=None):
    # The server binds base+index and base+100; pick bases below the kernel's
    # ephemeral range and retry, since another process may hold one of them.
    import random
    for _ in range(20):
        port = random.randrange(20000, 30000)
        cmd = [sys.executable, '-I', os.path.abspath(__file__), 'serve', '--dir', args.dir, '--host', '127.0.0.1',
               '--port', str(port), '--configs', args.config]
        if sequential:
            cmd.append('--sequential')
        if pin is not None:
            cmd = ['taskset', '-c', pin] + cmd
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if p.stdout.readline().strip() == b'READY':
            return p, port
        p.wait()
    raise SystemExit('could not start the OpenSSL server')


def stat(port):
    c = socket.create_connection(('127.0.0.1', port + 100)); c.sendall(b'stat')
    n, cpu = c.recv(64).split(); c.close(); return int(n), float(cpu)


def bytes_(args):
    p, port = start_server(args, sequential=True)
    ctx = client_ctx(args.dir, args.config)
    verifier = Verifier(args.dir, args.ditverify) if args.config == 'ditc' else None
    ups, downs = [], []
    for _ in range(args.reps):
        _, up, down = connect(ctx, args.config, '127.0.0.1', port + CONFIGS.index(args.config), verifier, 10)
        ups.append(up); downs.append(down)
    p.kill()
    print(json.dumps({'config': 'ossl_' + args.config, 'c2s': sum(ups) / len(ups), 's2c': sum(downs) / len(downs)}))


def cpu(args):
    """Server restricted to CPU 0 and handling one connection at a time;
    load generators on the other CPUs. Reports server CPU per handshake."""
    p, port = start_server(args, sequential=True, pin='0')
    ncpu = os.cpu_count()
    gens = []
    for i in range(args.workers):
        cmd = ['taskset', '-c', '1-%d' % (ncpu - 1), sys.executable, '-I', os.path.abspath(__file__), 'probe',
               '--dir', args.dir, '--host', '127.0.0.1', '--port', str(port), '--config', args.config,
               '--n', '1000000', '--conc', '4', '--out', '/dev/null', '--ditverify', args.ditverify]
        gens.append(subprocess.Popen(cmd))
    time.sleep(args.warmup)
    n0, c0 = stat(port); t0 = time.time()
    time.sleep(args.seconds)
    n1, c1 = stat(port); el = time.time() - t0
    for g in gens:
        g.kill()
    p.kill()
    n = n1 - n0
    print(json.dumps({'config': 'ossl_' + args.config, 'handshakes_per_second': n / el,
                      'server_cpu_ms_per_handshake': 1e3 * (c1 - c0) / max(n, 1),
                      'server_cpu_utilisation': (c1 - c0) / el, 'handshakes': n}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cmd')
    ap.add_argument('--dir', required=True)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=9400)
    ap.add_argument('--configs', default='')
    ap.add_argument('--config', default='ecdsa')
    ap.add_argument('--sequential', action='store_true')
    ap.add_argument('--n', type=int, default=200)
    ap.add_argument('--conc', type=int, default=4)
    ap.add_argument('--reps', type=int, default=50)
    ap.add_argument('--seconds', type=float, default=8)
    ap.add_argument('--warmup', type=float, default=2)
    ap.add_argument('--workers', type=int, default=3)
    ap.add_argument('--timeout', type=float, default=30)
    ap.add_argument('--out', default='/dev/stdout')
    ap.add_argument('--ditverify', default='ditverify')
    a = ap.parse_args()
    {'serve': serve, 'probe': probe, 'bytes': bytes_, 'cpu': cpu}[a.cmd](a)


if __name__ == '__main__':
    main()
