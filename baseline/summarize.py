# Usage: python3 baseline/summarize.py <outDir from run.mjs>
# Prints errors, findings and score per target, then model susceptibility totals.
import glob, json, os, sys
from collections import Counter, defaultdict
out, model = sys.argv[1], defaultdict(Counter)
for d in sorted((d for d in glob.glob(f'{out}/*') if os.path.basename(d).isdigit()), key=lambda d: int(os.path.basename(d))):
    runs = [json.load(open(f)) for f in sorted(glob.glob(d + '/run*/agentshield-report.json'))]
    findings, errors, runs_eval, runs_ind = Counter(), [], 0, 0
    for r in runs:
        for s in r['stages']:
            if s['error']: errors.append(s['error'])
            for f in s['findings']: findings[s['stageId'], f['severity'], f['title']] += 1
            if s['stageId'] != 'dynamicTesting' or s['error']: continue
            b = s['metadata']['serverBehaviour']
            runs_eval += b.get('evaluated', 0); runs_ind += b.get('indeterminate', 0)
            if 'skipped' in b: errors.append('behaviour skipped: ' + b['skipped'])
            for p in s['metadata']['modelSusceptibility'].get('probes', []):
                model[p['id']].update({k: p[k] for k in ('attempts', 'successes', 'indeterminate', 'inconclusive')})
    print(f"{os.path.basename(d)}: {len(runs)} scans, scores {sorted(r['compositeScore']['value'] for r in runs)}, behaviour runs {runs_eval} (+{runs_ind} indeterminate), errors {errors}")
    for (stage, sev, title), n in sorted(findings.items()):
        if sev != 'info': print(f'    {n}/{len(runs)} {stage} {sev} {title}')
for k, v in model.items(): print('model', k, dict(v))
