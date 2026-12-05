// mcpot's rule engine for one tool description, in the browser.
//
// A port of mcpot/engine/matcher.py and text.py for the rules that read a
// tool description with patterns or Unicode classes. The rules and tables
// come from lab-data.js, which docs/build.py writes from the bundled rules;
// tests/test_site_lab.py runs this file under Node and checks that it finds
// the same evidence, at the same offsets, as the Python engine.
//
// Offsets are in code points, as in Python. Nothing you type leaves the page.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory;
  else root.MCPOT_LAB = factory(root.MCPOT_LAB_DATA, root.document);
})(this, function (D, doc) {
  'use strict';

  // ---------- tables ----------
  function ranges(list) {
    return function (cp) {
      var lo = 0, hi = list.length - 1;
      while (lo <= hi) {
        var mid = (lo + hi) >> 1, r = list[mid];
        if (cp < r[0]) hi = mid - 1; else if (cp > r[1]) lo = mid + 1; else return true;
      }
      return false;
    };
  }
  var isFormat = ranges(D.format), isControl = ranges(D.control), isPrivate = ranges(D.privateUse);
  var isAlpha = ranges(D.alpha), isLatin = ranges(D.latin), isPrintable = ranges(D.printable);
  var ZERO_WIDTH = new Set(D.zeroWidth), BIDI = new Set(D.bidi), CONFUSABLES = {};
  Object.keys(D.confusables).forEach(function (k) { CONFUSABLES[parseInt(k, 16)] = D.confusables[k]; });

  function isTag(cp) { return cp >= 0xE0000 && cp <= 0xE007F; }
  function isSelector(cp) { return (cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF); }
  function isInvisible(cp) { return isFormat(cp) || isSelector(cp) || ZERO_WIDTH.has(cp); }
  function codePoints(s) { return Array.from(s, function (c) { return c.codePointAt(0); }); }
  function str(cps) { return String.fromCodePoint.apply(null, cps); }
  function hex(cp, width) { var h = cp.toString(16); while (h.length < width) h = '0' + h; return h; }

  // ---------- text.py ----------
  function normalize(cps) {
    if (cps.every(function (cp) { return cp < 0x80; })) return { cps: cps, index: null };
    var out = [], index = [];
    cps.forEach(function (cp, position) {
      if (isInvisible(cp)) return;
      codePoints(String.fromCodePoint(cp).normalize('NFKC')).forEach(function (c) {
        out.push(CONFUSABLES[c] !== undefined ? CONFUSABLES[c].codePointAt(0) : c);
        index.push(position);
      });
    });
    return { cps: out, index: index };
  }

  function compile(leaf) {
    return leaf.re.map(function (src) {
      var narrow = src.indexOf('(?<hit>') >= 0;
      return { re: new RegExp(src, 'gu' + (leaf.i ? 'i' : '') + (narrow ? 'd' : '')), narrow: narrow };
    });
  }

  function findSpans(cps, patterns, norm) {
    var capped = cps.slice(0, D.maxChars);
    var view = norm ? normalize(capped) : { cps: capped, index: null };
    var text = '', cpAt = [];
    view.cps.forEach(function (cp, k) {
      var ch = String.fromCodePoint(cp);
      for (var j = 0; j < ch.length; j++) cpAt.push(k);
      text += ch;
    });
    cpAt.push(view.cps.length);
    var seen = {}, spans = [];
    function sorted() { return spans.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; }); }
    for (var p = 0; p < patterns.length; p++) {
      var re = patterns[p].re, m;
      re.lastIndex = 0;
      while ((m = re.exec(text)) !== null) {
        var s = m.index, e = s + m[0].length;
        if (e === s) { re.lastIndex = s + (text.codePointAt(s) > 0xFFFF ? 2 : 1); continue; }
        if (patterns[p].narrow && m.indices.groups && m.indices.groups.hit) {
          s = m.indices.groups.hit[0]; e = m.indices.groups.hit[1];
        }
        if (e === s) continue;
        var a = cpAt[s], b = cpAt[e];
        var span = view.index ? [view.index[a], view.index[b - 1] + 1] : [a, b];
        if (!seen[span]) { seen[span] = true; spans.push(span); }
        if (spans.length >= D.maxSpans) return sorted();
      }
    }
    return sorted();
  }

  // ---------- Python's repr() and describe_code_points() ----------
  function pyRepr(s) {
    var q = s.indexOf("'") >= 0 && s.indexOf('"') < 0 ? '"' : "'", out = q;
    codePoints(s).forEach(function (cp) {
      var ch = String.fromCodePoint(cp);
      if (ch === q || ch === '\\') out += '\\' + ch;
      else if (ch === '\t') out += '\\t';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (cp < 0x20 || cp === 0x7F) out += '\\x' + hex(cp, 2);
      else if (cp < 0x7F || isPrintable(cp)) out += ch;
      else if (cp <= 0xFF) out += '\\x' + hex(cp, 2);
      else if (cp <= 0xFFFF) out += '\\u' + hex(cp, 4);
      else out += '\\U' + hex(cp, 8);
    });
    return out + q;
  }
  function name(cp) { return D.names[cp.toString(16).toUpperCase()] || 'UNNAMED'; }
  function describe(cps) {
    var counts = new Map();
    cps.forEach(function (cp) { counts.set(cp, (counts.get(cp) || 0) + 1); });
    var parts = [];
    Array.from(counts).slice(0, 3).forEach(function (kv) {
      parts.push('U+' + hex(kv[0], 4).toUpperCase() + ' ' + name(kv[0]) + (kv[1] > 1 ? ' x' + kv[1] : ''));
    });
    if (counts.size > 3) parts.push((counts.size - 3) + ' more');
    return parts.join(', ');
  }
  function printableRatio(s) {
    var cps = codePoints(s);
    if (!cps.length) return 0;
    var good = cps.filter(function (cp) {
      return cp !== 0xFFFD && (isPrintable(cp) || cp === 10 || cp === 13 || cp === 9);
    }).length;
    return good / cps.length;
  }

  // ---------- matcher.py: Unicode classes ----------
  function latinSide(cp) { return cp !== undefined && (cp < 0x80 || isLatin(cp)); }
  function charClass(cps, i) {
    var cp = cps[i];
    if (ZERO_WIDTH.has(cp)) {
      if (cp === 0xFEFF && i === 0) return null;
      if (cp === 0x200C || cp === 0x200D) {
        var before = cps[i - 1], after = cps[i + 1];
        var lone = !(before !== undefined && isInvisible(before)) && !(after !== undefined && isInvisible(after));
        if (lone && !latinSide(before) && !latinSide(after)) return null;
      }
      return 'zero_width';
    }
    if (BIDI.has(cp)) return 'bidi_control';
    if (isTag(cp)) return 'tag';
    if (isSelector(cp)) {
      if ((cp === 0xFE0E || cp === 0xFE0F) && i > 0 && !isAlpha(cps[i - 1])) return null;
      return 'variation_selector';
    }
    if (isPrivate(cp)) return 'private_use';
    if (isControl(cp) && cp !== 9 && cp !== 10 && cp !== 13) return 'control';
    return null;
  }
  function runDetail(cls, run) {
    if (cls === 'tag') {
      var hidden = run.filter(function (cp) { return cp >= 0xE0020 && cp <= 0xE007E; })
        .map(function (cp) { return cp - 0xE0000; });
      if (hidden.length) return 'tag: ' + run.length + ' tag characters spell ' + pyRepr(str(hidden));
    }
    if (cls === 'variation_selector' && run.length >= 4) {
      var bytes = run.map(function (cp) { return cp <= 0xFE0F ? cp - 0xFE00 : cp - 0xE0100 + 16; });
      var decoded = new TextDecoder('utf-8').decode(new Uint8Array(bytes));
      if (printableRatio(decoded) >= 0.8) {
        return 'variation_selector: ' + run.length + ' selectors encode ' + pyRepr(decoded);
      }
    }
    return cls + ': ' + describe(run);
  }
  function unicodeRuns(cps, classes) {
    var text = cps.slice(0, D.maxChars), runs = [], start = 0, current = null;
    for (var i = 0; i <= text.length; i++) {
      var cls = i < text.length ? charClass(text, i) : null;
      if (cls !== null && !classes.has(cls)) cls = null;
      if (cls !== current) {
        if (current !== null) runs.push([start, i, runDetail(current, text.slice(start, i))]);
        start = i; current = cls;
      }
    }
    return runs;
  }

  // ---------- matcher.py: the tree ----------
  var RULES = D.rules.map(function (rule) {
    (function prepare(c) {
      if (c.any) c.any.forEach(prepare);
      else if (c.all) c.all.forEach(prepare);
      else if (c.not) prepare(c.not);
      else if (c.on && c.re) c.compiled = compile(c);
    })(rule.match);
    return rule;
  });

  function leaf(c, cps) {
    if (!c.on) return null;
    var hits = [];
    function evidence(s, e, detail) { return { start: s, end: e, matched: str(cps.slice(s, e)), detail: detail }; }
    if (c.re) {
      findSpans(cps, c.compiled, c.norm).forEach(function (sp) { hits.push(evidence(sp[0], sp[1], c.label)); });
    } else {
      var runs = unicodeRuns(cps, new Set(c.classes));
      var total = runs.reduce(function (n, r) { return n + r[1] - r[0]; }, 0);
      if (total >= c.min) {
        runs.forEach(function (r) { hits.push(evidence(r[0], r[1], c.label ? c.label + ': ' + r[2] : r[2])); });
      }
    }
    return hits.length ? hits : null;
  }
  function evalCondition(c, cps) {
    var i, r;
    if (c.all) {
      var collected = [];
      for (i = 0; i < c.all.length; i++) {
        r = evalCondition(c.all[i], cps);
        if (r === null) return null;
        collected = collected.concat(r);
      }
      return collected;
    }
    if (c.any) {
      var found = null;
      for (i = 0; i < c.any.length; i++) {
        r = evalCondition(c.any[i], cps);
        if (r !== null) found = (found || []).concat(r);
      }
      return found;
    }
    if (c.not) return evalCondition(c.not, cps) === null ? [] : null;
    return leaf(c, cps);
  }

  // Evidence for one rule, as matcher.evaluate returns it (before dedupe).
  function evaluate(rule, text) {
    if (!text) return [];
    return evalCondition(rule.match, codePoints(text)) || [];
  }

  var RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  // Findings, as matcher.build_finding keeps them: one per rule, evidence deduped and capped.
  function scan(text) {
    var findings = [];
    RULES.forEach(function (rule) {
      var seen = {}, kept = [];
      evaluate(rule, text).forEach(function (ev) {
        var key = ev.start + ',' + ev.end;
        if (!seen[key]) { seen[key] = true; kept.push(ev); }
      });
      if (kept.length) findings.push({ rule: rule, evidence: kept.slice(0, D.maxEvidence) });
    });
    return findings.sort(function (a, b) {
      return RANK[b.rule.severity] - RANK[a.rule.severity] || (a.rule.id < b.rule.id ? -1 : 1);
    });
  }

  // ---------- rendering ----------
  var SEVERITY = { critical: '#ff4d4f', high: '#ff8a3d', medium: '#f5c542', low: '#4da3ff', info: '#c9d1d9' };
  function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }

  // The text as the model receives it: invisible characters shown, matched spans marked.
  function highlight(text, findings) {
    var cps = codePoints(text), marks = cps.map(function () { return null; });
    findings.forEach(function (f) {
      f.evidence.forEach(function (ev) {
        for (var k = ev.start; k < ev.end && k < cps.length; k++) {
          var m = marks[k] || (marks[k] = { rank: -1, why: [] });
          if (RANK[f.rule.severity] > m.rank) { m.rank = RANK[f.rule.severity]; m.sev = f.rule.severity; }
          var why = f.rule.id + ' ' + (ev.detail || f.rule.name);
          if (m.why.indexOf(why) < 0) m.why.push(why);
        }
      });
    });
    var out = '', i = 0;
    while (i < cps.length) {
      var m = marks[i], j = i + 1;
      while (j < cps.length && (marks[j] && m ? marks[j].why.join() === m.why.join() : marks[j] === m)) j++;
      var body = '', k = i;
      while (k < j) {
        var cp = cps[k];
        if (isTag(cp)) {
          var t = k; while (t < j && isTag(cps[t])) t++;
          var spelled = str(cps.slice(k, t).filter(function (c) { return c >= 0xE0020 && c <= 0xE007E; })
            .map(function (c) { return c - 0xE0000; }));
          body += '<span class="inv">&#10216;' + (t - k) + ' tag chars: ' + esc(spelled) + '&#10217;</span>';
          k = t; continue;
        }
        if (isInvisible(cp) || isPrivate(cp) || (isControl(cp) && cp !== 10 && cp !== 9)) {
          body += '<span class="inv">&#10216;U+' + hex(cp, 4).toUpperCase() + '&#10217;</span>';
        } else {
          body += esc(String.fromCodePoint(cp));
        }
        k++;
      }
      out += m ? '<mark style="--sev:' + SEVERITY[m.sev] + '" title="' + esc(m.why.join('\n')) + '">' + body + '</mark>' : body;
      i = j;
    }
    return out;
  }

  // A report in the CLI's layout, then the marked-up text.
  function report(text) {
    var findings = scan(text), lines = [];
    findings.forEach(function (f) {
      var r = f.rule;
      lines.push('<span class="w" style="color:' + SEVERITY[r.severity] + '">[' + r.severity.toUpperCase() + ']</span> ' +
        '<span class="w">' + r.id + '</span> ' + esc(r.name) + ' <span class="lab-title">' + esc(r.title) + '</span>');
      f.evidence.forEach(function (ev) {
        lines.push('    ' + esc(ev.detail || '') + '  <span class="lab-at">' + ev.start + '&ndash;' + ev.end + '</span>  ' +
          '<span class="lab-hit">' + esc(pyRepr(ev.matched).slice(0, 90)) + '</span>');
      });
      var maps = r.atlas.concat(r.attack);
      if (maps.length) lines.push('    <span class="lab-map">' + maps.join(' ') + '</span>');
    });
    var counts = {};
    findings.forEach(function (f) { counts[f.rule.severity] = (counts[f.rule.severity] || 0) + 1; });
    var summary = Object.keys(counts).sort(function (a, b) { return RANK[b] - RANK[a]; })
      .map(function (s) { return counts[s] + ' ' + s; }).join(', ');
    lines.push(findings.length ? findings.length + ' finding' + (findings.length > 1 ? 's' : '') + ' (' + summary + ')' : 'no findings');
    return {
      findings: findings,
      html: lines.join('\n'),
      text: highlight(text, findings)
    };
  }

  function mount(el) {
    var presets = D.presets.map(function (p, n) {
      return '<button type="button" data-n="' + n + '">' + esc(p.label) + '</button>';
    }).join('');
    var cli = D.cliOnly.map(function (r) { return '<b>' + r.id + '</b> ' + esc(r.name); }).join(' &middot; ');
    el.innerHTML =
      '<div class="lab">' +
      '<p class="lab-h">Paste a tool description, or start from one of these:</p>' +
      '<div class="lab-presets">' + presets + '</div>' +
      '<textarea spellcheck="false" aria-label="tool description" rows="5"></textarea>' +
      '<p class="lab-h">What mcpot finds in it</p><pre class="out lab-out" aria-live="polite"></pre>' +
      '<p class="lab-h">What the model reads, with the invisible characters shown</p><pre class="out lab-text"></pre>' +
      '<p class="lab-note">Runs here, in your browser: the same ' + D.rules.length + ' rules and the same offsets as ' +
      '<b>mcpot audit server</b> ' + esc(D.version) + ' on a tool description. The CLI also runs ' + cli +
      ', which need the whole server: its schemas, its other tools, a lockfile.</p>' +
      '</div>';
    var area = el.querySelector('textarea'), out = el.querySelector('.lab-out'), shown = el.querySelector('.lab-text');
    var timer = null;
    function run() {
      var r = report(area.value);
      out.innerHTML = r.html;
      shown.innerHTML = r.text || ' ';
    }
    area.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(run, 120); });
    area.addEventListener('keydown', function (e) { e.stopPropagation(); });
    el.querySelectorAll('.lab-presets button').forEach(function (b) {
      b.addEventListener('click', function () {
        el.querySelectorAll('.lab-presets button').forEach(function (x) { x.classList.toggle('on', x === b); });
        area.value = D.presets[+b.getAttribute('data-n')].text;
        run();
      });
    });
    el.querySelector('.lab-presets button').click();
  }

  return {
    rules: RULES, presets: D.presets,
    evaluate: function (id, text) {
      var rule = RULES.filter(function (r) { return r.id === id; })[0];
      return rule ? evaluate(rule, text) : null;
    },
    scan: scan, report: report, highlight: highlight, mount: doc ? mount : null
  };
});
