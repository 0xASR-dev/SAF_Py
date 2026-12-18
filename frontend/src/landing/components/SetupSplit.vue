<template>
  <!-- split-text-left on the surface band: the words, then the CLI running a port scan
       (terminal-run, the section's one loop) -->
  <section class="section ground-surface" id="setup" aria-labelledby="setup-h">
    <div class="wrap">
      <div class="grid fill">
        <div class="span-5 stack-6">
          <h2 id="setup-h">Runs on Python 3.11 and Node 22</h2>
          <p class="t-lead">Install the requirements, fill in the example env file, then start the API and the dashboard. The same engine runs from the command line with main.py.</p>
          <ul class="lp-facts">
            <li>SQLite for local use, PostgreSQL for a server</li>
            <li>A Docker Compose demo on port 3000</li>
            <li>Tests run in CI on every push</li>
          </ul>
        </div>
        <div class="frame frame--split frame--lit span-6 start-7" data-visual>
          <div class="stage">
            <div class="at-rise fit" style="--fit-max:520px;--ax:max(40px, 50% - 260px);--ay:56px;--ay-sm:24px" data-ui-loop>
              <div class="ui ui-panel ui-term" data-ui="terminal-run">
                <div class="ui-term__head">
                  <span class="ui-dots" aria-hidden="true"><i></i><i></i><i></i></span>
                  <span class="ui-term__title">SAF_Py</span>
                  <span class="ui-meta">bash</span>
                  <span class="ui-spacer"></span>
                  <span class="ui-chip ui-chip--plain ui-term__branch"><svg viewBox="0 0 16 16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="5" cy="3.5" r="1.5"/><circle cx="5" cy="12.5" r="1.5"/><circle cx="11" cy="5.5" r="1.5"/><path d="M5 5v6M11 7c0 2.6-6 1.8-6 4"/></svg>main</span>
                </div>
                <div class="ui-term__screen" data-term-screen>
                  <div class="ui-term__track" data-term-track>
                    <div class="ui-term__ln ui-term__cmd"><span class="ui-term__cwd">~/<span class="ui-term__up">code/</span>SAF_Py</span><span class="ui-term__sig">$</span><span class="ui-term__typed" data-term-cmd>python main.py demo</span></div>
                    <div class="ui-term__ln ui-term__meter" data-term-out data-term-meter><span class="ui-term__bar" style="--p:1"><i></i></span><span class="ui-term__count" data-term-count>6 of 6 checks</span></div>
                    <div class="ui-term__ln ui-term__log" data-term-out data-term-step><svg class="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 8.4 2.8 2.8 6.2-6.4"/></svg><span class="ui-term__path">80/tcp  HTTP</span><span class="ui-term__n">medium</span><span class="ui-term__t">open</span></div>
                    <div class="ui-term__ln ui-term__log" data-term-out data-term-step><svg class="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 8.4 2.8 2.8 6.2-6.4"/></svg><span class="ui-term__path">135/tcp MSRPC</span><span class="ui-term__n">info</span><span class="ui-term__t">open</span></div>
                    <div class="ui-term__ln ui-term__log" data-term-out data-term-step><svg class="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 8.4 2.8 2.8 6.2-6.4"/></svg><span class="ui-term__path">445/tcp SMB</span><span class="ui-term__n">high</span><span class="ui-term__t">open</span></div>
                    <div class="ui-term__ln ui-term__log" data-term-out data-term-step><svg class="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 8.4 2.8 2.8 6.2-6.4"/></svg><span class="ui-term__path">554/tcp RTSP</span><span class="ui-term__n">info</span><span class="ui-term__t">open</span></div>
                    <div class="ui-term__ln ui-term__log" data-term-out data-term-step><svg class="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 8.4 2.8 2.8 6.2-6.4"/></svg><span class="ui-term__path">902/tcp unknown</span><span class="ui-term__n">info</span><span class="ui-term__t">open</span></div>
                    <div class="ui-term__ln ui-term__log" data-term-out data-term-step><svg class="ui-term__tick" viewBox="0 0 16 16" aria-hidden="true"><path d="m3.5 8.4 2.8 2.8 6.2-6.4"/></svg><span class="ui-term__path">auth.log</span><span class="ui-term__n">33 findings</span><span class="ui-term__t">read</span></div>
                    <div class="ui-term__ln ui-term__gap" data-term-out aria-hidden="true"></div>
                    <div class="ui-term__ln ui-term__sum" data-term-out><span class="ui-term__key">Findings</span><span class="ui-term__val">1 high, 1 medium</span><span class="ui-term__dim">(8)</span></div>
                    <div class="ui-term__ln ui-term__sum" data-term-out><span class="ui-term__key">Risk score</span><span class="ui-term__val">6.6</span><span class="ui-term__dim">of 10</span></div>
                    <div class="ui-term__ln ui-term__done" data-term-out data-term-done><span class="ui-term__ok"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4.5 8.3 2.4 2.4 4.6-5"/></svg></span><b>Report written</b><span class="ui-term__dim">in 3m 24s</span></div>
                    <div class="ui-term__ln ui-term__cmd" data-term-next><span class="ui-term__cwd">~/<span class="ui-term__up">code/</span>SAF_Py</span><span class="ui-term__sig">$</span><span class="ui-term__typed"></span><i class="ui-term__caret" aria-hidden="true"></i></div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>
