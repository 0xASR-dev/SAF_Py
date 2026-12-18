<template>
  <!-- hero centred: pill, h1, lead, two buttons, then the SAF-Py window rising out of the lit frame.
       The window is the product shown whole: the scan list beside the open scan's findings. -->
  <section class="hero hero--centred" data-enter aria-labelledby="hero-h">
    <div class="wrap"><div class="hero-text">
      <div class="hero__c">
        <span class="pill"><span>MIT licence</span><span class="muted">Python 3.11</span></span>
        <h1 id="hero-h">Self-hosted network security scanner</h1>
        <p class="hero__lead">SAF-Py scans ports, looks up service versions in the NVD and reads auth, syslog, Apache and Nginx logs. Every finding lands in one dashboard on your machine.</p>
        <div class="btn-row">
          <a class="btn btn--primary" :href="primary.href">{{ primary.label }}<svg class="m-arrow" viewBox="0 0 12 12" aria-hidden="true"><path class="m-arrow__stem" d="M1 6h8"/><path class="m-arrow__head" d="M4.5 2.5 8 6l-3.5 3.5"/></svg></a>
          <a class="btn btn--secondary" href="#setup">See the setup</a>
        </div>
      </div>
      <div class="hero__window" role="img" aria-label="The SAF-Py dashboard showing a port scan of 127.0.0.1 with an exposed SMB service rated high">
        <div class="ly-piece lp-win" aria-hidden="true">
          <div class="lp-win__bar">
            <span class="lp-win__dots"><i></i><i></i><i></i></span>
            <span><b>Localhost port sweep</b> · 127.0.0.1 · ports 1-1000</span>
            <span class="lp-sp"></span>
            <span class="lp-chip lp-chip--done">Completed</span>
          </div>
          <div class="lp-win__body">
            <div class="lp-list">
              <div class="lp-list__q">Scans</div>
              <div class="lp-list__row is-on"><b>Localhost port sweep</b><span>Port scan · 8 findings</span><em>6.6</em></div>
              <div class="lp-list__row"><b>Auth log review</b><span>Log analysis · 33 findings</span><em>7.9</em></div>
              <div class="lp-list__row"><b>Nightly port scan</b><span>Scheduled · 0 0 * * *</span><em>–</em></div>
            </div>
            <div class="lp-findings" data-ly-steps="900">
              <div class="lp-findings__head"><span>Findings</span><span class="lp-sp"></span><span>Risk <b>6.6</b> / 10</span></div>
              <div class="lp-find"><span class="lp-sev lp-sev--high">High</span><b>SMB service exposed</b><span class="lp-find__port">445</span></div>
              <div class="lp-find" data-step><span class="lp-sev lp-sev--med">Medium</span><b>HTTP service, unencrypted</b><span class="lp-find__port">80</span></div>
              <div class="lp-find" data-step><span class="lp-sev">Info</span><b>Open port · MSRPC</b><span class="lp-find__port">135</span></div>
              <div class="lp-find" data-step><span class="lp-sev">Info</span><b>Open port · RTSP</b><span class="lp-find__port">554</span></div>
              <div class="lp-find" data-step><span class="lp-sev">Info</span><b>Open port · unknown</b><span class="lp-find__port">902</span></div>
            </div>
          </div>
        </div>
      </div>
    </div></div>
  </section>
</template>

<script setup>
import { primary } from '../links.js'
</script>
