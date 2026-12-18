<template>
  <!-- nav-mega: one fixed bar; "Scans" opens the panel on hover, a click goes to #scans -->
  <header class="nav">
    <div class="wrap nav__bar">
      <a class="skip-link" href="#top">Skip to content</a>
      <a class="nav__logo" href="#top">SAF-Py</a>
      <nav class="nav__links" aria-label="Main">
        <div class="nav__item">
          <a class="nav__link" href="#scans">Scans <svg class="chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></a>
          <div class="nav__menu">
            <div class="wrap grid">
              <div class="menu-col span-3">
                <p class="t-label">Scan types</p>
                <a href="#ports">Port scan<span>Open TCP ports and services</span></a>
                <a href="#cve">Vulnerability scan<span>CVEs from the NVD by version</span></a>
                <a href="#tls">TLS checks<span>Expired and weak certificates</span></a>
              </div>
              <div class="menu-col span-3">
                <p class="t-label">Results</p>
                <a href="#reports">Reports<span>HTML, JSON and CSV files</span></a>
              </div>
              <a class="menu-card span-3 start-10" href="#anomalies">
                <div class="panel">
                  <div class="stage stage--fade-br">
                    <div class="at-corner" style="--ax:24px;--ay:24px">
                      <div class="ui ui-panel lp-mini" aria-hidden="true">
                        <span class="lp-sev lp-sev--low">Low</span>
                        <b>Anomalous log line 30</b>
                        <span class="lp-mini__meta">Isolation Forest · auth.log</span>
                      </div>
                    </div>
                  </div>
                </div>
                <span class="t-card">Anomaly detection</span>
                <span class="t-small muted">Now on log scans in the web app</span>
              </a>
            </div>
          </div>
        </div>
        <div class="nav__item"><a class="nav__link" href="#logs">Logs</a></div>
        <div class="nav__item"><a class="nav__link" href="#setup">Setup</a></div>
        <div class="nav__item"><a class="nav__link" href="#faq">Questions</a></div>
      </nav>
      <div class="nav__actions">
        <a v-if="signIn" class="nav__link" :href="signIn">Sign in</a>
        <a class="btn btn--primary" :href="primary.href">{{ primary.label }}</a>
      </div>
      <button class="nav__toggle" type="button" aria-expanded="false" aria-label="Menu">
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><path d="M2 5h14M2 13h14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
      </button>
    </div>
  </header>
</template>

<script setup>
import { primary, signIn } from '../links.js'
</script>
