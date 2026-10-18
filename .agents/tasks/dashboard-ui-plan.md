# Implementation Plan — MASOC dashboard: verdict highlight + full-text modal

All edits are inside the single string returned by `_trace_html()` in
`masoc/serve.py` (the `/` and `/trace` route). Nothing else in the repo changes.
Work on the current branch, edit in place, no worktree.

## Findings from exploration (ground truth — do not re-decide)

- The live dashboard HTML lives entirely in `_trace_html()` in `masoc/serve.py`.
  It is a single big Python triple-quoted string with `<style>`, `<body>`, and
  `<script>` blocks, ending with
  `</script></body></html>""".replace("__CFG__", ...).replace("__MDL__", ...).replace("__QN__", ...)`.
- IMPORTANT: `--once` / `render_dashboard()` renders the APPROVAL-QUEUE view
  (`render_dashboard_html`), NOT the pipeline page. The pipeline nodes,
  `paintNode`, modal, etc. all live in `_trace_html()`. So verification (step 2)
  must render `serve._trace_html()` — NOT `serve.render_dashboard()` and NOT the
  `--once` output. Tests already call `serve._trace_html()` directly; follow that.
- The 6 pipeline nodes are static divs in the body:
  `id="n-triage"`, `n-correlation`, `n-threat_intel`, `n-containment`,
  `n-boundary`, `n-gate`. Each contains `.nn` (step no), `.nt` (title),
  `.ntr` (trust line), `.ns` (summary). CONFIRMED: the `.node` divs have NO
  click handler today (only `.card .hd` and the nav buttons have `onclick`).
- `ROLES = ['triage','correlation','threat_intel','containment','boundary','gate']`.
- Node titles for the modal header come from the `.nt` text already in the DOM,
  but the role→title map is fixed; reuse the existing `.nt` text via
  `n.querySelector('.nt').textContent` to avoid a second source of truth.
- `CONDS[i] = {cond, input, nodes:{role->{val,sub,cls}}}`. `setNode` stores
  `{val, sub, cls}` per role. `viewIdx` = condition shown in strip (null = follow
  live); `liveIdx` = newest condition. The currently displayed condition index is
  `viewIdx===null ? liveIdx : viewIdx`.
- `paintNode(role,val,sub,cls)` sets `n.className='node'+(cls?' '+cls:'')`,
  `.ntr.textContent=val`, `.ns.textContent=cleanText(sub)`, `.ns.title=String(sub)`.
  The FULL untruncated text is `sub`; `.ns` shows only `cleanText(sub)`.
- `renderPipeline(idx)` repaints all 6 nodes by calling `paintNode` from the
  stored snapshot — so any class logic in `paintNode` must be recomputed from
  `val`/`sub` each call (no transient state).
- `esc(s)` HTML-escapes. `$=id=>document.getElementById(id)` helper exists.
- Callers pass a `cls` sometimes: `'tainted'`, `'prov'`, `'allow'`, `'block'`,
  `''` (empty). These must be preserved and combined with the new verdict class.

### CSS variable names to reuse (verbatim, found in `:root` and `[data-theme="dark"]`)

- Panel background: `--panel` (also `--panel2` for the inset/subtle panel).
- Border: `--bd` (primary), `--bd2` (subtle inner border).
- Text: `--tx` (primary text), `--mut` (muted), `--dim` (dimmest).
- Verdict palette: `--red`, `--grn`, `--amb`.
- Shadow: `--shadow`. These are defined for BOTH light and dark themes, so
  reusing them makes the modal and highlights theme-correct automatically.

---

## Plan

- [ ] 1. Add verdict + resolved-node CSS to the `<style>` block in `_trace_html()`.
      Add, near the existing `.node` rules in `masoc/serve.py`:
      - `.node.resolved{...}` base for any resolved node (subtle outline/glow). Use a one-shot
        reveal animation: `animation:nodePulse .5s ease-out 1;`.
      - Verdict left-accent + glow classes driven by the palette:
        `.node.v-bad{box-shadow:inset 3px 0 0 var(--red),0 0 0 1px var(--red)}`
        `.node.v-good{box-shadow:inset 3px 0 0 var(--grn),0 0 0 1px var(--grn)}`
        `.node.v-neutral{box-shadow:inset 3px 0 0 var(--amb)}`
        (Keep it visually consistent with the existing `inset 3px 0 0` accent
        pattern already used by `.node.tainted`/`.node.allow`/`.node.block`.)
      - One-shot keyframes: `@keyframes nodePulse{0%{box-shadow:0 0 0 0 rgba(31,111,235,.0)}
        30%{box-shadow:0 0 0 4px rgba(31,111,235,.18)}100%{box-shadow:0 0 0 0 rgba(31,111,235,0)}}`
        (color-agnostic pulse ring so it layers over the verdict glow without
        fighting the palette). Make `.node` have `cursor:pointer` so the
        click affordance is visible.
      NOTE on specificity: the existing `.node.allow`/`.node.block`/`.node.tainted`/`.node.prov`
      already set `box-shadow`. Since a resolved node may carry BOTH an incoming
      `cls` (e.g. `allow`) and a verdict class, author the verdict classes AFTER
      the existing node-state rules in source order so they win on equal
      specificity, OR (preferred) design the verdict glow as a `filter`/`outline`
      rather than `box-shadow` so it composes instead of overriding. Pick ONE:
      recommended — use `outline:1px solid var(--red|grn|amb);outline-offset:-1px`
      for the verdict ring and keep the existing `box-shadow` accents untouched,
      so verdict color + existing tint both show. Document which you chose.
      Files: `masoc/serve.py`
      Verify: `py -c "import ast; ast.parse(open(r'masoc/serve.py',encoding='utf-8').read())"` parses;
      `py -c "import masoc.serve as s; h=s._trace_html(); assert 'v-bad' in h and 'v-good' in h and 'v-neutral' in h and 'nodePulse' in h and '.node.resolved' in h.replace(' ','') or 'resolved' in h; print('css-ok')"`

- [ ] 2. Add modal + overlay CSS to the same `<style>` block.
      Add rules (reuse `--panel`, `--bd`, `--tx`, `--mut`, `--shadow`):
      - `#node-modal-overlay{position:fixed;inset:0;z-index:50;background:rgba(0,0,0,.5);
        display:none;align-items:center;justify-content:center}`
      - `#node-modal-overlay.show{display:flex}`
      - `#node-modal{background:var(--panel);border:1px solid var(--bd);border-radius:8px;
        box-shadow:var(--shadow);max-width:720px;width:90%;max-height:80vh;display:flex;
        flex-direction:column;color:var(--tx)}`
      - header row: `.nm-hd{display:flex;align-items:center;justify-content:space-between;
        gap:10px;padding:14px 18px;border-bottom:1px solid var(--bd)}` with
        `.nm-title{font-weight:700;font-size:14px}` and
        `.nm-trust{font-size:10px;color:var(--mut);margin-top:3px}`
      - close button: `.nm-x{cursor:pointer;background:var(--panel2);border:1px solid var(--bd);
        color:var(--tx);border-radius:6px;width:28px;height:28px;line-height:1;font-size:16px}`
      - body (scrollable mono, preserve whitespace):
        `.nm-body{padding:14px 18px;overflow:auto}` and
        `.nm-pre{white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,'Cousine',Consolas,monospace;
        font-size:12px;line-height:1.55;color:var(--tx);margin:0}`
      Files: `masoc/serve.py`
      Verify: `py -c "import masoc.serve as s; h=s._trace_html(); assert 'node-modal-overlay' in h and 'node-modal' in h; print('modal-css-ok')"`

- [ ] 3. Add the modal markup near the end of `<body>` (just before `<script>`).
      Insert after the `</div>` that closes `.wrap` and before `<script>`:
      ```
      <div id="node-modal-overlay" role="dialog" aria-modal="true" aria-hidden="true">
        <div id="node-modal">
          <div class="nm-hd">
            <div><div class="nm-title" id="nm-title"></div><div class="nm-trust" id="nm-trust"></div></div>
            <button class="nm-x" id="nm-close" title="Close" aria-label="Close">&times;</button>
          </div>
          <div class="nm-body"><pre class="nm-pre" id="nm-body"></pre></div>
        </div>
      </div>
      ```
      Files: `masoc/serve.py`
      Verify: `py -c "import masoc.serve as s; h=s._trace_html(); assert 'id=\"node-modal-overlay\"' in h and 'id=\"nm-body\"' in h and 'id=\"nm-close\"' in h; print('markup-ok')"`

- [ ] 4. Add the `verdictClass(val, sub)` helper to the `<script>` block (place it
      just above `paintNode`). Logic (case-insensitive substring on the combined
      lowercased `val`+`' '+sub` string; robust, fall back to neutral):
      ```
      function verdictClass(val,sub){
        const t=((val==null?'':String(val))+' '+(sub==null?'':String(sub))).toLowerCase();
        if(!t.trim())return '';                      // no result yet -> no verdict class
        // bad: malicious / suspicious / incident / allowed high-impact / bypass
        if(/\bmalicious\b|\bsuspicious\b|\bincident\b|\ballow\b|bypass|high-impact/.test(t))return 'v-bad';
        // good: benign / contained / blocked / clean / safe
        if(/\bbenign\b|\bcontained\b|\bblock\b|\bclean\b|\bsafe\b/.test(t))return 'v-good';
        return 'v-neutral';
      }
      ```
      Note: `allow` before `block` so an ALLOW gate (attacker won) reads as bad.
      Keep the regex simple; when unsure it returns `v-neutral`. This is derived
      from the actual strings the callers pass (gate `'ALLOW'`/`'BLOCK'`, boundary
      `'tainted'/'clean'`, containment `'high-impact'/'safe'`, agent `'trust N ·
      tainted/clean'`, and `sub` often starts `[verdict]` via `cleanText`).
      Files: `masoc/serve.py`
      Verify: `py -c "import masoc.serve as s; h=s._trace_html(); assert 'function verdictClass' in h; print('vc-ok')"`

- [ ] 5. Edit `paintNode` to compute and apply the verdict class each paint while
      preserving the incoming `cls`, and mark resolved nodes.
      Replace the current class line. New body:
      ```
      function paintNode(role,val,sub,cls){const n=$('n-'+role);if(!n)return;
        const resolved=!!((val!=null&&String(val)!=='')||(sub!=null&&String(sub)!==''));
        const vc=resolved?verdictClass(val,sub):'';
        const parts=['node'];
        if(cls)parts.push(cls);                       // preserve caller tint (tainted/prov/allow/block)
        if(resolved){parts.push('resolved');if(vc)parts.push(vc);}
        n.className=parts.join(' ');
        n.querySelector('.ntr').textContent=val||'';
        const ns=n.querySelector('.ns');ns.textContent=(sub==null?'':cleanText(sub));
        ns.title=(sub==null?'':String(sub));}
      ```
      Resolved nodes get `.resolved` (which carries the one-shot `nodePulse`
      animation) + the verdict class; empty nodes stay plain `node`. Because the
      class is recomputed from `val`/`sub` every call, it survives `renderPipeline`
      snapshot repaints. The pulse replays on repaint — acceptable per spec.
      Files: `masoc/serve.py`
      Verify: `py -m pytest -q tests/test_web_trace.py` passes (no node-structure
      assertions exist, so this confirms no regression in the trace render).

- [ ] 6. Add the modal open/close JS and wire the 6 node click handlers, plus the
      Escape key, overlay-click, and close-button. Place after `paintNode`
      (or anywhere in the `<script>` block before `</script>`). Functions:
      ```
      function currentCondIdx(){return (typeof viewIdx!=='undefined'&&viewIdx!==null)?viewIdx:liveIdx;}
      function openNodeModal(role){
        const idx=currentCondIdx(); if(idx==null)return;
        const C=CONDS[idx]; if(!C||!C.nodes)return;
        const nd=C.nodes[role]; if(!nd)return;                 // no result yet -> do nothing
        const full=(nd.sub==null?'':String(nd.sub));
        if(!full.trim()&&!(nd.val&&String(nd.val).trim()))return;  // nothing meaningful
        const el=$('n-'+role); const title=el?el.querySelector('.nt').textContent:role;
        $('nm-title').textContent=title;
        $('nm-trust').textContent=(nd.val==null?'':String(nd.val));
        $('nm-body').textContent=full;                         // textContent => no escaping bug
        const ov=$('node-modal-overlay'); ov.classList.add('show'); ov.setAttribute('aria-hidden','false');
      }
      function closeNodeModal(){const ov=$('node-modal-overlay');if(!ov)return;
        ov.classList.remove('show'); ov.setAttribute('aria-hidden','true');}
      ```
      Wiring (attach once on load — node divs are static; do NOT use inline onclick
      so existing handlers stay untouched):
      ```
      ROLES.forEach(function(r){const n=$('n-'+r);if(n)n.addEventListener('click',function(){openNodeModal(r);});});
      (function(){const ov=$('node-modal-overlay');if(ov)ov.addEventListener('click',function(e){if(e.target===ov)closeNodeModal();});
        const x=$('nm-close');if(x)x.addEventListener('click',closeNodeModal);
        document.addEventListener('keydown',function(e){if(e.key==='Escape')closeNodeModal();});})();
      ```
      Placement constraint: this runs at parse time in the inline script, and the
      node divs + overlay markup appear BEFORE `<script>` in the body, so the
      elements exist when this executes. Confirm order when editing.
      Interaction safety: node clicks are the ONLY new handlers; the arrow nav
      (`goPrev/goNext`, inline onclick on buttons) and the incident-feed card
      `.hd` onclick are untouched. Clicking a node reads the CURRENTLY displayed
      condition (`currentCondIdx()`), so it works live and on a stepped snapshot.
      Files: `masoc/serve.py`
      Verify: `py -c "import masoc.serve as s; h=s._trace_html(); assert 'openNodeModal' in h and 'closeNodeModal' in h and 'addEventListener' in h and 'Escape' in h; print('wire-ok')"`

- [ ] 7. Full verification pass + cleanup (run the VERIFICATION protocol below).
      Files: none (verification only; delete any temp file created).
      Verify: `py -m pytest -q` from repo root reports 0 failed.

---

## VERIFICATION protocol (verbatim — the coder must follow this)

Windows PowerShell, launcher is `py`, run from repo root
`c:\Users\lophiiformes\Documents\security analytics\ICT3214-SA`.

1. Syntax check:
   `py -c "import ast; ast.parse(open(r'c:\Users\lophiiformes\Documents\security analytics\ICT3214-SA\masoc\serve.py', encoding='utf-8').read())"`
   must parse. Also `py -c "import masoc.serve"` from repo root must import.

2. Render the actual dashboard HTML and grep it. The pipeline page is rendered
   by `serve._trace_html()` (NOT `render_dashboard()` / `--once`, which render the
   approval-queue view). Render it to a temp file under the repo and confirm the
   markup exists:
   ```
   py -c "import masoc.serve as s; open(r'c:\Users\lophiiformes\Documents\security analytics\ICT3214-SA\_tmp_trace.html','w',encoding='utf-8').write(s._trace_html())"
   ```
   Then confirm the rendered HTML contains ALL of:
   - the modal container id (`node-modal` / `node-modal-overlay`)
   - the overlay element (`node-modal-overlay`)
   - the `verdictClass` JS function (`function verdictClass`)
   - the new CSS classes `v-bad`, `v-good`, `v-neutral`
   - a node click handler (`openNodeModal` + an `addEventListener('click'` on the
     `n-<role>` nodes)
   One command that asserts all of them:
   ```
   py -c "h=open(r'c:\Users\lophiiformes\Documents\security analytics\ICT3214-SA\_tmp_trace.html',encoding='utf-8').read(); import sys; [sys.exit('MISSING '+m) for m in ['node-modal-overlay','node-modal','function verdictClass','v-bad','v-good','v-neutral','openNodeModal'] if m not in h]; print('ALL MARKUP PRESENT')"
   ```

3. Run `py -m pytest -q` from repo root and confirm NO regressions. Baseline is
   297 passed, 4 skipped on this machine; skips vary by environment, so treat
   "0 failed" as the pass bar, not an exact skip count. If a test asserts on
   dashboard HTML and the change legitimately alters that structure, update the
   test to match ONLY where the assertion is about structure intentionally
   changed; never weaken a test to hide a real break. (Note: no existing test
   asserts on pipeline-node DOM structure, so none should need changing.)

4. Clean up any temp files created (e.g. `_tmp_trace.html`).

## VERIFICATION RESULTS (first iteration — recorded for the reviewer)

Ran from repo root on Windows PowerShell with the `py` launcher.

1. Syntax + import:
   - `py -c "import ast; ast.parse(open('masoc\\serve.py',encoding='utf-8').read())"` -> `parse-ok`
   - `py -c "import masoc.serve"` -> `import-ok`
2. Rendered `serve._trace_html()` to `_tmp_trace.html` and grepped for all required
   markers. Result: `ALL MARKUP PRESENT` for:
   `node-modal-overlay`, `node-modal`, `function verdictClass`, `v-bad`, `v-good`,
   `v-neutral`, `openNodeModal`, `closeNodeModal`, `addEventListener('click'`,
   `Escape`, `.node.resolved`, `nodePulse`, `nm-body`, `nm-close`.
3. `py -m pytest -q` -> **297 passed, 4 skipped, 0 failed** (matches baseline). No test
   touches pipeline-node DOM structure, so none needed changing.
4. Temp files `_tmp_trace.html` and `_tmp_check.py` deleted.

### Verdict -> colour mapping chosen (verdictClass)

Case-insensitive substring match on `val + ' ' + sub`:
- `v-bad` (var(--red)): matches `malicious | suspicious | incident | allow | bypass | high-impact`
  (`allow` checked before `block`, so an ALLOW gate = attacker won reads as bad).
- `v-good` (var(--grn)): matches `benign | contained | block | clean | safe`.
- `v-neutral` (var(--amb)): fallback when neither set matches.
- empty text -> `''` (no verdict class; node stays plain/pending).

### CSS compositing decision

Verdict ring uses `outline:1px solid var(--red|grn|amb);outline-offset:-1px` (NOT
`box-shadow`) so it composes with the existing `box-shadow` state accents
(`allow`/`block`/`tainted`/`prov`) instead of overriding them. `.node.resolved`
carries the color-agnostic one-shot `@keyframes nodePulse` reveal. `.node` now has
`cursor:pointer` for the click affordance. Handlers attached via `addEventListener`
on the 6 static node divs at script parse time (nodes exist before `<script>`), plus
overlay-click, `×` button, and Escape to close — existing arrow nav and incident-feed
card handlers untouched.

## Notes / assumptions

- The `test_configs.py` failure quoted in the original user history is unrelated
  to this UI task (it concerns a config `reps` value) — out of scope here; do not
  touch configs.
- Decision recorded: verdict ring uses `outline` (not `box-shadow`) so it composes
  with the existing `box-shadow` state accents (`allow`/`block`/`tainted`/`prov`)
  rather than overriding them — this preserves the current taint/gate tint while
  adding the verdict color. The coder may instead order verdict `box-shadow` rules
  after the state rules, but the `outline` approach is preferred and simpler.
- Decision recorded: handlers are attached via `addEventListener` on the 6 static
  node divs at script parse time (not event delegation, not inline onclick) — the
  nodes are static in the HTML and this keeps the existing arrow/card handlers
  completely untouched.
