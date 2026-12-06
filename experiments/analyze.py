"""Turn the raw experiment outputs in results/ into the numbers the paper
uses: LaTeX macros (\\res{key}) and plot data. Nothing in the paper is typed
by hand; this script and `ditbench tex` write every reported value.

    python3 experiments/analyze.py results paper/generated

Inputs (all optional; missing experiments are skipped):
    results/bench/results.json, results.tex, *.dat   ditbench all
    results/openssl/{bytes,cpu}.jsonl, ditc-carriage.json
    results/net/hs_<rtt>_<loss>_<config>.json        handshake_net.sh
    results/witnessnet/<run>/rounds.jsonl, w*.stats.json
    results/dnssec/dnssec_real.json                  dnsreal
Outputs:
    <gen>/results.tex       ditbench macros (copied)
    <gen>/results-ext.tex   macros of the experiments above
    <gen>/*.dat             plot data
    results/summary.json    the same numbers, machine-readable
"""
import glob, json, math, os, shutil, statistics, sys

RES, GEN = sys.argv[1], sys.argv[2]
os.makedirs(GEN, exist_ok=True)
macros, summary = {}, {}


def pct(v, p):
    v = sorted(v)
    if not v:
        return float('nan')
    k = (len(v) - 1) * p / 100
    f, c = math.floor(k), math.ceil(k)
    return v[f] if f == c else v[f] + (v[c] - v[f]) * (k - f)


def group(x):
    n = int(round(x))
    s = str(abs(n))
    if len(s) > 3:
        parts = []
        while len(s) > 3:
            parts.insert(0, s[-3:]); s = s[:-3]
        s = s + '{,}' + '{,}'.join(parts)
    return ('\\ensuremath{-}' if n < 0 else '') + s


def fx(x, d=1):
    return ('%.' + str(d) + 'f') % x


def put(k, v):
    macros[k] = v


# ---- ditbench -------------------------------------------------------------
bench = os.path.join(RES, 'bench')
if os.path.exists(os.path.join(bench, 'results.tex')):
    shutil.copy(os.path.join(bench, 'results.tex'), os.path.join(GEN, 'results.tex'))
    for f in glob.glob(os.path.join(bench, '*.dat')):
        shutil.copy(f, GEN)
B = json.load(open(os.path.join(bench, 'results.json'))) if os.path.exists(os.path.join(bench, 'results.json')) else None
bytes_go = {b['config']: b for b in B['handshake_bytes']} if B else {}

# ---- OpenSSL --------------------------------------------------------------
osd = os.path.join(RES, 'openssl')
ossl = {}
if os.path.exists(os.path.join(osd, 'bytes.jsonl')):
    for line in open(os.path.join(osd, 'bytes.jsonl')):
        r = json.loads(line)
        c = r['config'].replace('ossl_', '')
        ossl.setdefault(c, {}).update(c2s=r['c2s'], s2c=r['s2c'])
        put('ossl_%s_c2s' % c, group(r['c2s'])); put('ossl_%s_s2c' % c, group(r['s2c']))
        put('ossl_%s_total' % c, group(r['c2s'] + r['s2c']))
        put('ossl_%s_kb' % c, fx((r['c2s'] + r['s2c']) / 1000))
        put('ossl_%s_segs' % c, str(math.ceil(r['s2c'] / 1448)))
if os.path.exists(os.path.join(osd, 'cpu.jsonl')):
    for line in open(os.path.join(osd, 'cpu.jsonl')):
        r = json.loads(line)
        c = r['config'].replace('ossl_', '')
        ossl.setdefault(c, {}).update(cpu=r['server_cpu_ms_per_handshake'], hs=r['handshakes_per_second'], util=r['server_cpu_utilisation'])
        put('ossl_%s_srv' % c, fx(r['server_cpu_ms_per_handshake'], 3))
        # The single-connection server is not saturated (utilisation < 1), so
        # capacity is reported per second of server processor time.
        put('ossl_%s_hs' % c, group(1000.0 / r['server_cpu_ms_per_handshake']))
        put('ossl_%s_util' % c, str(int(round(100 * r['server_cpu_utilisation']))))
utils = [int(round(100 * v['util'])) for v in ossl.values() if 'util' in v]
if utils:
    put('ossl_util_min', str(min(utils))); put('ossl_util_max', str(max(utils)))
if os.path.exists(os.path.join(osd, 'ditc-carriage.json')):
    ca = json.load(open(os.path.join(osd, 'ditc-carriage.json')))
    extra = (ca['cert_with_staple'] - ca['cert_plain']) - ca['status_ext']
    put('ditc_carriage_extra', str(extra)); put('ditc_staple', group(ca['staple']))
    summary['ditc_carriage'] = dict(ca, extra=extra)
    if 'ditc' in ossl:
        spec = ossl['ditc']['s2c'] - extra
        put('ossl_ditc_spec_s2c', group(spec)); put('ossl_ditc_spec_total', group(spec + ossl['ditc']['c2s']))
        ossl['ditc']['spec_s2c'] = spec
# measured versus computed (same certificates and encodings)
for c, k in [('mldsa65', 'pki_mldsa65_full'), ('mldsa44', 'pki_mldsa44_full'), ('ditc', 'ditc_od_full')]:
    if c in ossl and k in bytes_go:
        m = ossl[c].get('spec_s2c', ossl[c]['s2c'])
        diff = m - bytes_go[k]['server_to_client']
        put('mvc_%s_diff' % c, group(diff))
        summary.setdefault('measured_vs_computed', {})[c] = {'measured_s2c': m, 'computed_s2c': bytes_go[k]['server_to_client'], 'diff': diff}
for c in ossl:
    if 'cpu' in ossl.get('ecdsa', {}) and 'cpu' in ossl[c]:
        put('ossl_%s_cpu_ratio' % c, fx(ossl[c]['cpu'] / ossl['ecdsa']['cpu'], 2))
summary['openssl'] = ossl

# ---- handshakes under RTT and loss ------------------------------------------
net = {}
for f in glob.glob(os.path.join(RES, 'net', 'hs_*.json')):
    base = os.path.basename(f)[3:-5]
    rtt, loss, cfg = base.split('_', 2)
    s = json.load(open(f))['samples']
    ok = [x['ms'] for x in s if not x.get('err')]
    fail = len(s) - len(ok)
    # Failed connections (timeouts) are counted at the timeout in percentiles.
    allv = [x['ms'] for x in s]
    lp = str(int(round(float(loss) * 100)))
    rec = {'n': len(s), 'fail': fail, 'p50': pct(allv, 50), 'p95': pct(allv, 95), 'p99': pct(allv, 99),
           'mean': statistics.mean(allv)}
    net.setdefault(rtt, {}).setdefault(lp, {})[cfg] = rec
    key = 'net_%s_%s_%s' % (rtt, lp, cfg)
    put(key + '_p50', fx(rec['p50'], 0)); put(key + '_p95', fx(rec['p95'], 0)); put(key + '_p99', fx(rec['p99'], 0))
    put(key + '_fail', str(fail))
    put(key + '_rt', fx(rec['p50'] / int(rtt), 1))
    put(key + '_rtn', str(int(round(rec['p50'] / int(rtt)))))
summary['net'] = net
if net:
    recs = [r for a in net.values() for b in a.values() for r in b.values()]
    put('net_fail_total', group(sum(r['fail'] for r in recs))); put('net_conns_total', group(sum(r['n'] for r in recs)))
NETCFG = ['tls_hybrid_full', 'ossl_ecdsa', 'ossl_mldsa44', 'ossl_mldsa65', 'ossl_ditc', 'dit_od_newdomain',
          'dit_od_repeat', 'tls_hybrid_resumed', 'dit_od_resumed']
for rtt in net:
    for stat in ('p50', 'p95'):
        with open(os.path.join(GEN, 'net_%s_%s.dat' % (rtt, stat)), 'w') as o:
            o.write('loss ' + ' '.join(NETCFG) + '\n')
            for lp in sorted(net[rtt], key=int):
                o.write(lp + ' ' + ' '.join(fx(net[rtt][lp].get(c, {}).get(stat, float('nan')), 1) for c in NETCFG) + '\n')
if '150' in net and '0' in net['150'] and '5' in net['150']:
    for c in NETCFG:
        a, b = net['150']['0'].get(c), net['150']['5'].get(c)
        if a and b:
            put('net_150_%s_p95_growth' % c, fx(b['p95'] / a['p95'], 1))

# ---- distributed witnesses -------------------------------------------------
wn = {}
for d in sorted(glob.glob(os.path.join(RES, 'witnessnet', '*'))):
    name = os.path.basename(d)
    rf = os.path.join(d, 'rounds.jsonl')
    if not os.path.exists(rf):
        continue
    rounds = [json.loads(l) for l in open(rf) if l.strip()]
    stats = {}
    for i in range(1, 8):
        p = os.path.join(d, 'w%d.stats.json' % i)
        try:
            stats['w%d' % i] = json.load(open(p))
        except Exception:
            pass
    wn[name] = {'rounds': rounds, 'stats': stats}


def loaded(rounds):
    # Rounds carrying the driver's batch (skip the bootstrap and empty rounds).
    return [r for r in rounds if r['ops'] > 0]


wsum = {}
for name, v in wn.items():
    if not name.startswith('per'):
        continue
    per, loss = name[3:].split('_loss')
    rs = loaded(v['rounds'])
    mixed = rs[1:] if len(rs) > 1 else rs  # the first loaded round is enrolment (genesis)
    q = [r['quorum_ms'] for r in mixed if r['quorum_ms'] >= 0]
    al = [r['all_ms'] for r in mixed]
    ops = sum(r['ops'] for r in mixed)
    w_ops = sum(s.get('ops', 0) for s in v['stats'].values())
    w_cpu = sum(s.get('cpu_seconds', 0) for s in v['stats'].values())
    w_ver = sum(s.get('verify_ms', 0) for s in v['stats'].values())
    rec = {'rounds': len(mixed), 'anchored': sum(1 for r in mixed if r['quorum_ms'] >= 0),
           'quorum_p50': pct(q, 50), 'quorum_p95': pct(q, 95), 'all_p50': pct(al, 50),
           'bundle_mb': statistics.mean(r['bundle_bytes'] for r in mixed) / 1e6,
           'bundle_per_op': sum(r['bundle_bytes'] for r in mixed) / max(ops, 1),
           'seal_p50': pct([r['seal_ms'] for r in mixed], 50),
           'witness_verify_us_per_op': 1e3 * w_ver / max(w_ops, 1),
           'witness_cpu_us_per_op': 1e6 * w_cpu / max(w_ops, 1),
           'per_witness_p50': {w: pct([x['ms'] for r in mixed for x in r['witnesses'] if x['name'] == w and x['status'] == 'ok'], 50)
                               for w in ['w%d' % i for i in range(1, 8)]}}
    wsum.setdefault(per, {})[loss] = rec
    lp = str(int(round(float(loss) * 100)))
    k = 'wn_%s_%s' % (per, lp)
    put(k + '_q50', group(rec['quorum_p50'])); put(k + '_q95', group(rec['quorum_p95']))
    put(k + '_all50', group(rec['all_p50'])); put(k + '_bundle_mb', fx(rec['bundle_mb'], 2))
    put(k + '_seal', group(rec['seal_p50'])); put(k + '_anchored', '%d/%d' % (rec['anchored'], rec['rounds']))
    put(k + '_wverify', group(rec['witness_verify_us_per_op'])); put(k + '_wcpu', group(rec['witness_cpu_us_per_op']))
    put(k + '_bpo', group(rec['bundle_per_op']))
    # Components of the time to quorum: transfer of the bundle over a witness's
    # 100 Mbit/s access link, and re-execution of the batch by the witness.
    put(k + '_xfer', group(rec['bundle_mb'] * 8e6 / 100e6 * 1e3))
    put(k + '_vms', group(rec['witness_verify_us_per_op'] * int(per) / 1e3))
    put(k + '_w1', group(rec['per_witness_p50']['w1']))
summary['witnessnet'] = wsum
with open(os.path.join(GEN, 'witnessnet.dat'), 'w') as o:
    o.write('per q0 q1 q5 a0\n')
    for per in sorted(wsum, key=int):
        g = lambda l, f: wsum[per].get(l, {}).get(f, float('nan'))
        o.write('%s %.1f %.1f %.1f %.1f\n' % (per, g('0', 'quorum_p50'), g('0.01', 'quorum_p50'), g('0.05', 'quorum_p50'),
                                             g('0', 'all_p50')))

faults = {}
for sc in ['down2', 'down3', 'crash', 'fork']:
    v = wn.get('fault_' + sc)
    if not v:
        continue
    rs = v['rounds']
    f = {'rounds': len(rs)}
    def st(r, w):
        return next(x for x in r['witnesses'] if x['name'] == w)['status']
    loadedr = [r for r in rs if r['ops'] > 0][1:]   # skip the enrolment round
    if sc == 'down2':
        after = [r for r in rs if st(r, 'w6') != 'ok' and st(r, 'w7') != 'ok']
        before = [r for r in loadedr if all(x['status'] == 'ok' for x in r['witnesses'])]
        f['anchored_after'] = sum(1 for r in after if r['quorum_ms'] >= 0)
        f['after'] = len(after)
        f['quorum_p50_after'] = pct([r['quorum_ms'] for r in after if r['quorum_ms'] >= 0 and r['ops'] > 0], 50)
        f['quorum_p50_before'] = pct([r['quorum_ms'] for r in before], 50)
    if sc == 'down3':
        mid = [r for r in rs if st(r, 'w5') != 'ok']
        f['stalled'] = sum(1 for r in mid if r['quorum_ms'] < 0)
        f['mid'] = len(mid)
        back = [r['n'] for r in rs if st(r, 'w5') == 'ok' and r['n'] > max([m['n'] for m in mid] or [0])]
        late = [r for r in rs if back and r['n'] > back[0]]
        f['anchored_late'] = sum(1 for r in late if r['quorum_ms'] >= 0)
        f['late'] = len(late)
        cu = [x for r in rs for x in r['witnesses'] if x['name'] == 'w5' and x['catchups'] > 0]
        f['w5_catchups'] = cu[0]['catchups'] if cu else 0
        f['w5_catchup_ms'] = cu[0]['ms'] if cu else float('nan')
    if sc == 'crash':
        cu = [x for r in rs for x in r['witnesses'] if x['name'] == 'w3' and x['catchups'] > 0]
        f['w3_catchups'] = cu[0]['catchups'] if cu else 0
        f['w3_catchup_ms'] = cu[0]['ms'] if cu else float('nan')
        f['anchored'] = sum(1 for r in rs if r['quorum_ms'] >= 0)
        f['missing'] = sum(1 for r in rs if st(r, 'w3') != 'ok')
    if sc == 'fork':
        fr = [r for r in rs if r.get('fork')]
        if fr:
            f['cosigs_a'] = fr[0]['fork']['cosigs_a']; f['cosigs_b'] = fr[0]['fork']['cosigs_b']
            f['fork_n'] = fr[0]['n']
            f['anchored_after_fork'] = sum(1 for r in rs if r['n'] >= fr[0]['n'] and r['quorum_ms'] >= 0)
            f['after_fork'] = sum(1 for r in rs if r['n'] >= fr[0]['n'])
            f['refused_after'] = sum(1 for r in rs if r['n'] > fr[0]['n'] for x in r['witnesses'] if x['status'] != 'ok')
    faults[sc] = f
    for k2, val in f.items():
        put('wf_%s_%s' % (sc, k2.replace('_', '')), group(val) if isinstance(val, (int, float)) and not (isinstance(val, float) and math.isnan(val)) else str(val))
summary['witness_faults'] = faults
# Cosignatures per checkpoint in each fault scenario (fork: the log's own version).
tl = {sc: {r['n']: r['cosigs'] for r in wn['fault_' + sc]['rounds']} for sc in ['down2', 'down3', 'crash', 'fork'] if 'fault_' + sc in wn}
if tl:
    ns = sorted(set().union(*[set(v) for v in tl.values()]))
    with open(os.path.join(GEN, 'faults_timeline.dat'), 'w') as o:
        o.write('n ' + ' '.join(tl) + '\n')
        for n in ns:
            o.write('%d %s\n' % (n, ' '.join(str(tl[sc].get(n, 'nan')) for sc in tl)))
if wsum.get('100', {}).get('0'):
    rec = wsum['100']['0']['per_witness_p50']
    for w, v in rec.items():
        put('wn_100_0_%s' % w, group(v))

# ---- real DNSSEC -------------------------------------------------------------
dpath = os.path.join(RES, 'dnssec', 'dnssec_real.json')
if os.path.exists(dpath):
    D = json.load(open(dpath))
    r = D['records']
    ok = [x for x in r if x['status'] == 'ok']
    resolvable = [x for x in r if not x['status'].startswith('error:rcode') and x['status'] != 'error:query']
    pb = [x['proof_bytes'] for x in ok]; vu = [x['verify_us'] for x in ok]
    mv = [x['min_validity_hours'] for x in ok]
    alg = {8: 'RSA/SHA-256', 13: 'ECDSA P-256', 15: 'Ed25519', 10: 'RSA/SHA-512', 14: 'ECDSA P-384', 7: 'RSA/SHA-1', 5: 'RSA/SHA-1'}
    leaf = {}
    for x in ok:
        a = alg.get(x['algorithms'][-1], str(x['algorithms'][-1])); leaf[a] = leaf.get(a, 0) + 1
    depth = {}
    for x in ok:
        depth[len(x['zones'])] = depth.get(len(x['zones']), 0) + 1
    ds = {'domains': len(r), 'top': D['top'], 'sample': D['sample'], 'tranco': D.get('tranco_list', ''),
          'collected_unix': D['collected_unix'], 'ok': len(ok), 'ok_top': sum(1 for x in ok if x['rank'] <= D['top']),
          'resolvable': len(resolvable), 'unsigned': sum(1 for x in r if x['status'] == 'unsigned'),
          'insecure': sum(1 for x in r if x['status'] == 'error:insecure-delegation'),
          'verify_fail': sum(1 for x in r if x['status'].startswith('error:verify')),
          'proof_p50': pct(pb, 50), 'proof_p90': pct(pb, 90), 'proof_p99': pct(pb, 99), 'proof_max': max(pb), 'proof_min': min(pb),
          'verify_p50': pct(vu, 50), 'verify_p90': pct(vu, 90), 'verify_p99': pct(vu, 99), 'verify_max': max(vu),
          'minvalid_p50': pct(mv, 50), 'minvalid_p10': pct(mv, 10), 'minvalid_min': min(mv),
          'leaf_alg': leaf, 'depth': depth, 'dnskeys_p50': pct([x['dnskeys'] for x in ok], 50),
          'tlds': len(set(x['tld'] for x in ok))}
    summary['dnssec_real'] = ds
    for k, v in ds.items():
        if isinstance(v, (int, float)):
            put('dr_' + k.replace('_', ''), group(v))
    put('dr_signedpct', fx(100 * len(ok) / len(resolvable), 1))
    put('dr_insecurepct', fx(100 * ds['insecure'] / len(resolvable), 1))
    put('dr_failpct', fx(100 * ds['verify_fail'] / max(len(ok) + ds['verify_fail'], 1), 1))
    put('dr_depththreepct', fx(100 * depth.get(3, 0) / len(ok), 0))
    put('dr_ecdsapct', fx(100 * leaf.get('ECDSA P-256', 0) / len(ok), 0))
    put('dr_rsapct', fx(100 * sum(v for k, v in leaf.items() if k.startswith('RSA')) / len(ok), 0))
    put('dr_date', __import__('time').strftime('%Y-%m-%d', __import__('time').gmtime(D['collected_unix'])))
    put('dr_tranco', ds['tranco'])
    # CDF of proof sizes and verification times
    with open(os.path.join(GEN, 'dnssec_cdf.dat'), 'w') as o:
        o.write('bytes cdf\n')
        s = sorted(pb)
        for i, v in enumerate(s):
            if i % max(1, len(s) // 200) == 0 or i == len(s) - 1:
                o.write('%d %.4f\n' % (v, (i + 1) / len(s)))
    # Log growth with real chain proofs: a genesis or renewal entry carries a
    # chain proof; replace the synthetic proof by the measured median.
    if B:
        synth = B['sizes']['dns_proof']
        put('dr_synthproof', group(synth))
        with open(os.path.join(GEN, 'dnssec_synth.dat'), 'w') as o:
            o.write('bytes cdf\n%d 0\n%d 1\n' % (synth, synth))
        put('dr_extra_per_renew', group(ds['proof_p50'] - synth))
        w = {x['op']: x for x in B['witness']}
        renew_real = w['renew']['entry_bytes'] + ds['proof_p50'] - synth
        put('dr_renew_entry', group(renew_real))
        ren, rot = 365 / 60, 1.0
        logb = ren * renew_real + rot * w['rotate']['entry_bytes']
        put('dr_load_1e8_tb', fx(1e8 * logb / 1e12, 2))
        summary['dnssec_real']['load_1e8_tb'] = 1e8 * logb / 1e12

with open(os.path.join(GEN, 'results-ext.tex'), 'w') as o:
    o.write('% Generated by experiments/analyze.py. Do not edit.\n\\makeatletter\n')
    for k in sorted(macros):
        o.write('\\expandafter\\def\\csname res@%s\\endcsname{%s}\n' % (k, macros[k]))
    o.write('\\makeatother\n')
with open(os.path.join(RES, 'summary.json'), 'w') as o:
    json.dump(summary, o, indent=1, default=lambda x: None)
print('analyze: %d macros' % len(macros))
