"""Assemble the Supplementary Information body and bold the first sentence of
every figure and table caption (Nature legend style: bold title, then text).

Run from the paper directory.
"""
import glob, re

def bold_title(src):
    out, i = [], 0
    while True:
        j = src.find('\\caption{', i)
        if j < 0:
            out.append(src[i:]); break
        k = j + len('\\caption{')
        out.append(src[i:k])
        if src.startswith('\\textbf{', k):
            i = k; continue
        depth, p, cut = 0, k, None
        while p < len(src):
            c = src[p]
            if c == '{': depth += 1
            elif c == '}':
                if depth == 0: break
                depth -= 1
            elif c == '$':
                q = src.index('$', p + 1); p = q
            elif c == '.' and depth == 0 and (p + 1 < len(src)) and src[p + 1] in ' }\n' and src[p-2:p] not in ('et', 'e.', 'i.', 'g.', 'vs'):
                cut = p + 1; break
            p += 1
        if cut is None:
            cut = p
        out.append('\\textbf{' + src[k:cut] + '}')
        i = cut
    return ''.join(out)

# Hand-written titles for captions whose first sentence is too long to serve.
TITLES = {
    'si-blocks/tab-bytes.tex': 'Handshake size.',
    'si-blocks/tab-ops-cost.tex': 'Cost of each operation to the log and to a witness.',
    'si-blocks/tab-scale.tex': 'Projected steady-state load of the log and the witnesses.',
    'si-blocks/tab-cpu.tex': 'Processor time and throughput.',
}
for f, title in TITLES.items():
    try:
        src = open(f).read()
    except FileNotFoundError:
        continue
    i = src.index('\\caption{') + len('\\caption{')
    if not src.startswith('\\textbf{', i):
        src = src[:i] + '\\textbf{' + title + '} ' + src[i].upper() + src[i + 1:]
        open(f, 'w').write(src)

files = glob.glob('figs/*.tex') + glob.glob('main-blocks/*.tex') + glob.glob('si-blocks/*.tex')
for f in files:
    s = open(f).read()
    t = bold_title(s)
    if t != s:
        open(f, 'w').write(t)

# Labels defined in the Supplementary Information.
SI_ORDER_FIGS = ['fig-hierarchy', 'structures', 'cycle', 'proofmap', 'fig-proof', 'composition', 'fig-bytes', 'fig-dnscdf']
SI_ORDER_TABS = ['tab-entities', 'tab-params', 'tab-tests', 'tab-objects', 'tab-bytes', 'tab-cpu', 'tab-openssl',
                 'tab-net40', 'tab-net150', 'tab-wnper', 'tab-wnfaults', 'tab-ops-cost', 'tab-scale']

def path(name):
    for d in ('si-blocks/', 'figs/'):
        try:
            return open(d + name + '.tex').read()
        except FileNotFoundError:
            pass
    raise SystemExit('missing ' + name)

figs = [path(n) for n in SI_ORDER_FIGS]
tabs = [path(n) for n in SI_ORDER_TABS]
note = open('si-blocks/note-deployment.tex').read()
pol_tab = open('si-blocks/tab-policy.tex').read()
pol_fig = open('figs/policy.tex').read()

all_si = '\n'.join(figs + tabs + [note, pol_tab, pol_fig])
si_labels = set(re.findall(r'\\label\{([^}]*)\}', all_si))

KIND = {'alg': 'Algorithm', 'thm': 'Theorem', 'tab': 'Table', 'fig': 'Fig.', 'ass': 'Assumption',
        'rem': 'Remark', 'def': 'Definition', 'lem': 'Lemma', 'cor': 'Corollary'}

def localise(s):
    # References to the main article are written as plain "Kind~\\ref{M-label}";
    # cleveref cannot be used across documents without printing link targets.
    def one(l):
        if l in si_labels:
            return None
        kind = KIND.get(l.split(':')[0], '')
        return (kind + '~' if kind else '') + '\\ref{M-' + l + '}'
    def sub(m):
        cmd, labs = m.group(1), m.group(2).split(',')
        ext = [one(l) for l in labs]
        if all(e is None for e in ext):
            return m.group(0)
        if cmd == 'ref':
            return ', '.join('\\ref{M-%s}' % l if e else '\\ref{%s}' % l for l, e in zip(labs, ext))
        return ', '.join(e if e else '\\cref{%s}' % l for l, e in zip(labs, ext))
    return re.sub(r'\\(cref|Cref|ref)\{([^}]*)\}', sub, s)

def floatp(s):
    # one item per page region; [p] keeps the document tidy
    return re.sub(r'\\begin\{(figure|table)\}\[[a-z]+\]', r'\\begin{\1}[!htbp]', s)

body = []
body.append('\\section{Supplementary Figures}\n')
for s in figs:
    body.append(floatp(localise(s)))
body.append('\\clearpage\n\\section{Supplementary Tables}\n')
for s in tabs:
    body.append(floatp(localise(s)))
body.append('\\clearpage\n\\section{Supplementary Note 1: Deployment}\\label{note:deployment}\n')
body.append(localise(note).replace('\\input{figs/policy}', ''))
body.append(floatp(localise(pol_tab)))
body.append(floatp(localise(pol_fig)))
open('supplementary-body.tex', 'w').write('\n'.join(body))
print('SI labels:', len(si_labels))
