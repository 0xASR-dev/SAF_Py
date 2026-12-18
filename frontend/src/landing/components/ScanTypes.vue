<template>
  <!-- bento (two screens): the wide card and one small card, then three small cards.
       Only the notify card loops; the others hold their finished picture. -->
  <section class="section g2" id="scans" aria-labelledby="scans-h">
    <div class="wrap">
      <div class="group">
        <div class="section-head">
          <h2 id="scans-h">5 scan types in one dashboard. <span class="muted">Each finding keeps its severity, evidence and fix.</span></h2>
        </div>
        <div class="grid">
          <article id="cve" class="card card--row card--open span-6 m-nolift">
            <h3>Looks up CVEs for each service version</h3>
            <p>Banners from OpenSSH, Apache, nginx, IIS and MySQL are matched in the NVD, scored by CVSS.</p>
            <div class="panel">
              <div class="stage stage--fade-b">
                <div class="at-corner" style="--ax:40px;--ay:40px">
                  <div class="ui ui-panel lp-table" role="img" aria-label="Three services with the CVE found for their version">
                    <div class="lp-table__head"><span>Port</span><span>Service</span><span>Version</span><span>CVE and CVSS</span></div>
                    <div class="lp-table__row is-on"><span>22</span><span>OpenSSH</span><span>8.2p1</span><span><span class="lp-cve">CVE-2023-38408</span><span class="lp-sev lp-sev--crit">9.8</span></span></div>
                    <div class="lp-table__row"><span>80</span><span>Apache</span><span>2.4.49</span><span><span class="lp-cve">CVE-2021-41773</span><span class="lp-sev lp-sev--high">7.5</span></span></div>
                    <div class="lp-table__row"><span>443</span><span>nginx</span><span>1.18.0</span><span><span class="lp-cve">CVE-2021-23017</span><span class="lp-sev lp-sev--high">7.7</span></span></div>
                    <div class="lp-table__row"><span>3306</span><span>MySQL</span><span>8.0.36</span><span>None found</span></div>
                    <div class="lp-table__row"><span>8080</span><span>HTTP</span><span>unknown</span><span>No banner</span></div>
                  </div>
                </div>
              </div>
            </div>
          </article>
          <article id="ports" class="card card--row card--open span-6 m-nolift">
            <h3>Scans ports 1 to 1000</h3>
            <p>A threaded connect scan names the service on each open port.</p>
            <div class="panel">
              <div class="stage stage--fade-b">
                <div class="at-rise fit" style="--fit-max:256px;--ax:max(24px, 50% - 128px);--ay:40px;--ay-sm:24px">
                  <div class="ui ui-panel lp-ports" role="img" aria-label="Open ports 80, 135, 445 and 554 on 127.0.0.1">
                    <div class="lp-ports__head">127.0.0.1 · 6 open</div>
                    <div class="lp-ports__row"><b>80</b><span>HTTP</span></div>
                    <div class="lp-ports__row is-on"><b>445</b><span>SMB</span><span class="lp-sev lp-sev--high">High</span></div>
                    <div class="lp-ports__row"><b>135</b><span>MSRPC</span></div>
                    <div class="lp-ports__row"><b>554</b><span>RTSP</span></div>
                    <div class="lp-ports__row"><b>902</b><span>unknown</span></div>
                  </div>
                </div>
              </div>
            </div>
          </article>
        </div>
      </div>
      <div class="grid">
        <article id="tls" class="card card--row card--open span-4 m-nolift">
          <h3>Checks TLS on port 443</h3>
          <p>Expiry, hostname, key size, cipher and protocol on every TLS port.</p>
          <div class="panel">
            <div class="stage stage--fade-b">
              <div class="at-rise fit" style="--fit-max:300px;--ax:max(24px, 50% - 150px);--ay:40px;--ay-sm:24px">
                <div class="ui ui-panel ui-checks" data-ui="checklist" data-ui-still>
                  <div class="ui-checks__head">
                    <div class="ui-title">TLS on port 443</div>
                    <span class="ui-spacer"></span>
                    <div class="ui-meta" data-checks-count>3 of 5</div>
                  </div>
                  <div class="ui-checks__bar"><i data-checks-bar style="--k:0.6"></i></div>
                  <ul class="ui-checks__list">
                    <li class="ui-check is-done"><span class="ui-check__box"><svg viewBox="0 0 16 16"><path d="m4.5 8.2 2.3 2.3 4.7-5"/></svg></span><span class="ui-check__label">Certificate in date</span></li>
                    <li class="ui-check is-done"><span class="ui-check__box"><svg viewBox="0 0 16 16"><path d="m4.5 8.2 2.3 2.3 4.7-5"/></svg></span><span class="ui-check__label">Hostname matches</span></li>
                    <li class="ui-check is-done"><span class="ui-check__box"><svg viewBox="0 0 16 16"><path d="m4.5 8.2 2.3 2.3 4.7-5"/></svg></span><span class="ui-check__label">Key of 2048 bits</span></li>
                    <li class="ui-check"><span class="ui-check__box"><svg viewBox="0 0 16 16"><path d="m4.5 8.2 2.3 2.3 4.7-5"/></svg></span><span class="ui-check__label">No TLS 1.0 or 1.1</span></li>
                    <li class="ui-check"><span class="ui-check__box"><svg viewBox="0 0 16 16"><path d="m4.5 8.2 2.3 2.3 4.7-5"/></svg></span><span class="ui-check__label">No weak ciphers</span></li>
                  </ul>
                </div>
              </div>
            </div>
          </div>
        </article>
        <article id="anomalies" class="card card--row card--open span-4 m-nolift">
          <h3>SAF-Py flags unusual log lines</h3>
          <p>An Isolation Forest marks lines no rule caught, as hints to check.</p>
          <div class="panel">
            <div class="stage stage--fade-b">
              <div class="at-rise fit" style="--fit-max:340px;--ax:max(24px, 50% - 170px);--ay:calc(100% - 180px);--ay-sm:calc(100% - 180px)" data-ui-loop>
                <div class="ui ui-notify" data-ui="notify">
                  <ul class="ui-notify__list" data-notify-list>
                    <li class="ui-note"><span class="ui-note__ico"><svg class="ui-icon" viewBox="0 0 16 16"><path d="M8 3v6M8 12h.01"/></svg></span><span class="ui-note__text"><span class="ui-note__title">Anomalous log line 30<time>now</time></span><span class="ui-note__body">Low · 412 requests from one IP</span></span></li>
                    <li class="ui-note"><span class="ui-note__ico"><svg class="ui-icon" viewBox="0 0 16 16"><path d="M8 3v6M8 12h.01"/></svg></span><span class="ui-note__text"><span class="ui-note__title">Anomalous log line 2<time>1m</time></span><span class="ui-note__body">Low · path of 214 characters</span></span></li>
                    <li class="ui-note"><span class="ui-note__ico"><svg class="ui-icon" viewBox="0 0 16 16"><path d="m3.5 8.4 2.8 2.8 6.2-6.4"/></svg></span><span class="ui-note__text"><span class="ui-note__title">auth.log analysed<time>2m</time></span><span class="ui-note__body">33 findings, 3 from the model</span></span></li>
                  </ul>
                </div>
              </div>
            </div>
          </div>
        </article>
        <article id="reports" class="card card--row card--open span-4 m-nolift">
          <h3>Writes reports in 3 formats</h3>
          <p>HTML, JSON and CSV for every completed scan, ready to download again.</p>
          <div class="panel">
            <div class="stage stage--fade-b">
              <div class="at-rise fit" style="--fit-max:300px;--ax:max(24px, 50% - 150px);--ay:40px;--ay-sm:24px">
                <div class="ui ui-panel lp-files" role="img" aria-label="Three report files for the auth log review">
                  <div class="lp-files__head">Auth log review</div>
                  <div class="lp-file"><span class="lp-file__ext" data-ext="html">HTML</span><b>report_1.html</b><span>48.2 KB</span></div>
                  <div class="lp-file"><span class="lp-file__ext" data-ext="json">JSON</span><b>report_1.json</b><span>21.7 KB</span></div>
                  <div class="lp-file"><span class="lp-file__ext" data-ext="csv">CSV</span><b>report_1.csv</b><span>6.4 KB</span></div>
                </div>
              </div>
            </div>
          </div>
        </article>
      </div>
    </div>
  </section>
</template>
