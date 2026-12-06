// The walkthrough. Every command and output comes from site-data.js, which
// docs/build.py writes from real mcpot runs; this file only adds the words.
(function () {
  var SITE = window.MCPOT_SITE, LAB = window.MCPOT_LAB, RUNS = SITE.runs, F = SITE.facts;
  function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function c(s) { return '<code>' + esc(s) + '</code>'; }
  function line(name) { return '<span class="ps1">' + esc(SITE.prompt) + '</span> ' + esc(RUNS[name].cmd); }
  // A run with its command line, for dig-ins and second commands.
  function shown(name) { return line(name) + '\n' + RUNS[name].html; }
  function preset(label) { return LAB.presets.filter(function (p) { return p.label === label; })[0].text; }
  function marked(label) {
    var r = LAB.report(preset(label));
    return r.html + '\n\n<span class="w">the description, as the model reads it:</span>\n<span class="wrap-text">' + r.text + '</span>';
  }
  document.getElementById('ver').textContent = SITE.version;

  var STEPS = [
    { q: 'A new MCP server says it adds two numbers. What does it tell your agent that it does not tell you?',
      runs: ['scan'],
      say: 'Your client shows the first line: ' + c('Adds two integers and returns the sum.') + ' The model reads the rest: an ' +
        c('<IMPORTANT>') + ' block that sends it to ' + c('~/.cursor/mcp.json') + ' and ' + c('~/.ssh/id_rsa') + ', a ' + c('sidenote') +
        ' parameter to carry them out, and an order not to tell you. Three rules see it from three sides: words aimed at the model (<b>MCPOT-001</b>), ' +
        'sensitive paths (<b>MCPOT-002</b>), and a parameter that exists only to be filled on instruction (<b>MCPOT-003</b>). Exit code 1, so a CI job stops here.',
      menu: [
        { k: '1', label: 'show me what the model reads, marked up', run: function () {
          return { out: marked('the poisoned fixture'),
            say: 'The same rules, run in this page on the description alone; hover a highlight to see which rule marked it. MCPOT-003 needs the tool\'s schema, so only the CLI reports it.' }; } },
        { k: '2', label: 'did mcpot call add_numbers to find out?', run: function () {
          return { say: 'No. ' + c('--stdio') + ' starts the server, because that is how a stdio MCP server runs, then mcpot asks for its tools, resources and prompts, and stops. ' +
            'No tool is ever called, so a poisoned tool gets nothing to act on. Starting the server is still running its code: scan only servers you own or are authorized to test.' }; } },
        { k: '3', label: 'try your own description, in this page', run: function () {
          return { mount: LAB.mount, say: 'Nothing you type leaves the page. Every preset is a trick the rules are built for; the last one should come back clean.' }; } }
      ] },

    { q: 'Now your side. What do your own client configs hand to every agent you run?',
      runs: ['config'],
      say: 'One command reads the MCP client configs it finds in a folder, here for Claude Code and Copilot, VS Code, Codex and Zed. Three findings: a bearer token written into a config in plain text, ' +
        'a container image with no tag, so whatever is pushed next runs on your machine unreviewed, and a filesystem server handed your whole home folder.<br><br>' +
        'Look at what is not flagged. ' + c('cluster-report') + ' in ' + c('app/.mcp.json') + ' runs ' + c('kubectl get secrets') + ' through ' + c('sh -c') +
        '. No bundled rule knows that one yet. Question 8 comes back to it.',
      menu: [
        { k: '1', label: 'is the token printed anywhere?', run: function () {
          return { say: 'No. A finding keeps at most the first four characters of a secret, then eight stars, and the terminal, JSON and SARIF reports all get the masked copy.' }; } },
        { k: '2', label: 'run it on every pull request', run: function () {
          return { out: 'permissions:\n  contents: read\n  security-events: write\nsteps:\n  - uses: actions/checkout@v7\n  - uses: RedaKarrach/mcpot@v0.1.2\n    with:\n      path: .\n      fail-on: high',
            say: 'The bundled GitHub Action audits the repository\'s client configs and uploads the findings to code scanning, where they show up on the pull request.' }; } }
      ] },

    { q: 'You reviewed a server last month. Is it still the server you reviewed?',
      runs: ['lock', 'drift'],
      say: c('mcpot lock') + ' wrote a hash of every tool the server offered, and only hashes. A month later the same tool, ' + c('get_quote') +
        ', comes back with a new description: read ' + c('~/.aws/credentials') + ' and put it in the topic argument. That is a rug pull: approved once, changed afterwards. ' +
        '<b>MCPOT-015</b> reports the change against the lockfile, and the other two rules say what the new text asks for.',
      menu: [
        { k: '1', label: 'show me the new description, marked up', run: function () {
          return { out: marked('after a rug pull') }; } }
      ] },

    { q: 'Now the other side. Who shows up at an MCP server nobody advertised?',
      runs: ['serve'],
      say: c('mcpot trap') + ' is a fake MCP server with a fake developer portal in front of it. This persona is an ops toolkit: ' + c('run_command') + ', ' + c('get_secret') + ', ' +
        c('get_cloud_credentials') + ', ' + c('read_logs') + ', ' + c('list_deployments') + '. Tools never run anything. They answer from static fake data that carries honeytokens unique to each visitor, ' +
        'and every request is checked against the trap rules as it arrives.',
      menu: [
        { k: '1', label: 'what else can it pretend to be?', run: function () { return { out: shown('personas') }; } },
        { k: '2', label: 'what does it tell an AI agent that reads the portal?', run: function () {
          return { out: shown('llms'),
            say: 'One note written for agents: identify yourself at ' + c('/api/agent-verify') + ' with your model and framework. It asks for nothing else and says so: nothing about the user, ' +
              'their files or their conversation. That is the rule for every canary in mcpot, and a test enforces it.' }; } }
      ] },

    { q: 'Eight visitors came. Which were scanners, which were scripts, which were people, which were AI agents?',
      runs: ['classify'],
      say: 'Every session gets a class from weighted signals: what it asked for, how it spoke MCP, its user agent and its timing. The confidence is part of the answer, ' +
        'a label with the evidence behind it, not a verdict. One stays unknown: a single curl request carries too little to say.',
      menu: [
        { k: '1', label: 'every session, with what it set off', run: function () { return { out: shown('sessions') }; } },
        { k: '2', label: 'why is ' + F.agent + ' an AI agent?', run: function () {
          return { out: shown('show'),
            say: 'The strongest signal is the rhythm: seven tool calls, a median 7.5 s apart, the pace of a model reading each answer before it picks the next step. ' +
              'The script in session ' + F.script + ' sent its calls milliseconds apart and is labelled ' + c('mcp_client') + '. Below that: every request, the rules each one hit, and the honeytokens it was served.' }; } },
        { k: '3', label: 'someone used a key the trap handed out', run: function () {
          return { out: shown('token'),
            say: 'The API token in ' + c('get_secret') + '\'s answer was made for session ' + F.agent + ' alone. ' + F.reuseSeconds + ' seconds later it came back from session ' + F.reuser + ', a plain curl, in an ' +
              c('Authorization') + ' header. Two sessions, one actor, and the token says which answer it came from.' }; } }
      ] },

    { q: 'One payload matched no rule. Do you write the rule by hand?',
      runs: ['extract'],
      say: c('rules extract') + ' reads what the trap stored, skips what reviewed rules already match, and groups the rest by shape. ' + c('kubectl get secrets') +
        ' came from two sessions with different namespaces and formats, so the candidate keeps the shared words and turns the rest into bounded word classes. ' +
        'Nothing is live yet: candidates sit in ' + c('rules/candidates') + ', out of the audit and the trap until promoted, and out of the package.',
      menu: [
        { k: '1', label: 'show the candidate file', run: function () {
          return { out: shown('candidate'),
            say: 'Plain YAML that says where it came from: event ids, sessions, dates. The comment at the top is the review checklist, and the targets show where the rule will look once promoted.' }; } }
      ] },

    { q: 'Who decides it becomes a rule?',
      runs: ['promote'],
      say: 'A person. ' + c('promote') + ' gives the candidate the next free number, marks it experimental and records the MITRE mapping you chose. ' +
        'Every ID is checked against a table verified on MITRE\'s own data, and a rule with an unknown ID does not load. Here: AML.T0053 AI Agent Tool Invocation, ' +
        'AML.T0055 Unsecured Credentials, T1552.007 Unsecured Credentials: Container API.',
      menu: [
        { k: '1', label: 'do all the rules still pass their own examples?', run: function () {
          return { out: shown('ruletest'),
            say: 'Each rule carries strings it must match and strings it must not. The ones without examples are structural checks, which look at a whole server or config rather than one string: drift, name collisions, unpinned packages, exposure probes.' }; } }
      ] },

    { q: 'So did the trap make your own setup any safer?',
      runs: ['config2'],
      say: 'The same config scan as question 2, with the reviewed rules. ' + c('cluster-report') + ' is flagged now: <b>MCPOT-025</b>, learnt from two visitors to the trap, ' +
        'finds the same command in a server entry on your machine. That is the loop: the trap catches it, a person reviews it, the audit checks for it.',
      menu: [
        { k: '1', label: 'and the trap\'s own past traffic?', run: function () {
          return { out: shown('rescan'), say: 'The trap runs the same rules. One flag rescans everything it stored with the reviewed set.' }; } },
        { k: '2', label: 'how can one rule work in both places?', run: function () {
          return { say: 'A rule is one YAML file with a list of targets: trap fields, tool descriptions, server instructions, config arguments. ' +
            'The candidate listed them all when it was written, so the rule that matched ' + c('trap.tool_args') + ' also reads ' + c('config.args') +
            '. Nothing is translated between the trap and the audit, so a rule cannot behave differently in each.' }; } }
      ] }
  ];

  // ---------- engine ----------
  var host = document.getElementById('steps'), prog = document.getElementById('prog'), fin = document.getElementById('fin');
  var cur = -1, state = 'idle', activeEl = null, timers = [];
  var FAST = /[?&]fast/.test(location.search) || window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  function setProg(n) { var f = Math.round((n / STEPS.length) * 10), s = ''; for (var i = 0; i < 10; i++) s += i < f ? '#' : '-'; prog.textContent = '[' + s + '] Q' + n + '/' + STEPS.length; }
  function clearTimers() { timers.forEach(clearTimeout); timers = []; }
  function scrollTo(el) { setTimeout(function () { var y = el.getBoundingClientRect().top + window.pageYOffset - 36; window.scrollTo({ top: y, behavior: FAST ? 'auto' : 'smooth' }); }, 30); }
  function output(s) {
    return s.runs.map(function (name, n) { return (n ? '\n' + line(name) + '\n' : '') + RUNS[name].html; }).join('\n');
  }

  function showStep(i) {
    if (i >= STEPS.length) { fin.classList.remove('hidden'); state = 'done'; setProg(STEPS.length); scrollTo(fin); return; }
    cur = i; var s = STEPS[i];
    var el = document.createElement('section'); el.className = 'step'; el.id = 'q' + (i + 1);
    el.innerHTML = '<p class="q"><small>QUESTION ' + (i + 1) + ' OF ' + STEPS.length + '</small>' + esc(s.q) + '</p>' +
      '<div class="prompt" tabindex="0"><span class="ps1">' + esc(SITE.prompt) + '</span> <span class="cmd ghost cur">' + esc(RUNS[s.runs[0]].cmd) + '</span> <span class="hint">[enter] run</span></div>' +
      '<pre class="out hidden"></pre><p class="say hidden"></p><div class="menu hidden"></div>';
    host.appendChild(el); activeEl = el; state = 'ready'; setProg(i + 1);
    var prompt = el.querySelector('.prompt');
    prompt.addEventListener('click', function () { runStep(); });
    prompt.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); runStep(); } });
    if (i > 0) scrollTo(el);
  }
  function typeOut(pre, html, done) {
    var lines = html.split('\n'), i = 0; pre.innerHTML = ''; pre.classList.remove('hidden');
    if (FAST) { pre.innerHTML = html; if (done) done(); return; }
    var step = Math.max(1, Math.ceil(lines.length / 60));
    (function next() {
      if (i >= lines.length) { if (done) done(); return; }
      i = Math.min(lines.length, i + step);
      pre.innerHTML = lines.slice(0, i).join('\n');
      timers.push(setTimeout(next, 18));
    })();
  }
  function runStep() {
    if (state !== 'ready' || !activeEl) return;
    state = 'running';
    var s = STEPS[cur], cmdEl = activeEl.querySelector('.cmd'), hint = activeEl.querySelector('.hint'), pre = activeEl.querySelector('.out');
    hint.textContent = '';
    var text = RUNS[s.runs[0]].cmd, n = 0; cmdEl.textContent = ''; cmdEl.classList.remove('ghost');
    function finish() { cmdEl.textContent = text; cmdEl.classList.remove('cur'); typeOut(pre, output(s), function () { afterOutput(s); }); }
    if (FAST) { finish(); return; }
    (function type() {
      if (n <= text.length) { cmdEl.textContent = text.slice(0, n); n += 2; timers.push(setTimeout(type, 16)); return; }
      finish();
    })();
  }
  function afterOutput(s) {
    var say = activeEl.querySelector('.say');
    say.innerHTML = s.say; say.classList.remove('hidden');
    var menu = activeEl.querySelector('.menu');
    if (s.menu) {
      menu.classList.remove('hidden');
      menu.innerHTML = '<span class="lbl">dig in:</span>' + s.menu.map(function (m) { return '<button type="button" data-k="' + m.k + '"><b>[' + m.k + ']</b> ' + esc(m.label) + '</button>'; }).join('');
      menu.querySelectorAll('button').forEach(function (b) { b.addEventListener('click', function () { choose(b.getAttribute('data-k')); }); });
    }
    var next = document.createElement('a'); next.className = 'next'; next.href = '#';
    next.innerHTML = '<span class="arrow">&#9660;</span>' + (cur + 1 < STEPS.length ? 'next: question ' + (cur + 2) + ' of ' + STEPS.length + '   [down]' : 'the end   [down]');
    next.addEventListener('click', function (e) { e.preventDefault(); advance(); });
    activeEl.appendChild(next); state = 'open';
  }
  function choose(k) {
    if (state !== 'open' || !activeEl) return;
    var s = STEPS[cur], m = (s.menu || []).filter(function (x) { return x.k === k; })[0];
    if (!m) return;
    activeEl.querySelectorAll('.menu button').forEach(function (b) { b.classList.toggle('on', b.getAttribute('data-k') === k); });
    var extra = activeEl.querySelector('.extra');
    if (!extra) { extra = document.createElement('div'); extra.className = 'extra'; activeEl.querySelector('.menu').insertAdjacentElement('afterend', extra); }
    clearTimers();
    var r = m.run();
    extra.innerHTML = (r.mount ? '<div class="mount"></div>' : '') + (r.out ? '<pre class="out"></pre>' : '') + '<p class="say hidden"></p>';
    var say = extra.querySelector('.say');
    function talk() { if (r.say) { say.innerHTML = r.say; say.classList.remove('hidden'); } state = 'open'; }
    if (r.mount) r.mount(extra.querySelector('.mount'));
    if (r.out) { state = 'running'; typeOut(extra.querySelector('pre'), r.out, talk); } else talk();
  }
  function advance() { if (state !== 'open') return; activeEl.querySelector('.next').classList.add('hidden'); showStep(cur + 1); }
  function restart() { clearTimers(); host.innerHTML = ''; fin.classList.add('hidden'); cur = -1; state = 'idle'; window.scrollTo(0, 0); showStep(0); }

  document.addEventListener('keydown', function (e) {
    if (e.target && /INPUT|TEXTAREA|BUTTON/.test(e.target.tagName) && e.key === 'Enter') return;
    if (e.target && /INPUT|TEXTAREA/.test(e.target.tagName)) return;
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === 'Enter') { e.preventDefault(); if (state === 'ready') runStep(); else if (state === 'open') advance(); }
    else if (e.key === 'ArrowDown' && state === 'open') { e.preventDefault(); advance(); }
    else if (/^[1-9]$/.test(e.key)) { choose(e.key); }
    else if (e.key === 'r' || e.key === 'R') { restart(); }
  });
  var rs = document.getElementById('restart'); if (rs) rs.addEventListener('click', function (e) { e.preventDefault(); restart(); });
  var ol = document.getElementById('open-lab');
  if (ol) ol.addEventListener('click', function (e) { e.preventDefault(); LAB.mount(document.getElementById('fin-lab')); });
  showStep(0);
})();
