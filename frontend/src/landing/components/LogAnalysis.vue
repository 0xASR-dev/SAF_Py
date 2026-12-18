<template>
  <!-- split-text-left: the words on span-5, the fan-in diagram (four log sources into SAF-Py, then
       alerts) in the frame on span-6 start-7 -->
  <section class="section" id="logs" style="--hm: 2" aria-labelledby="logs-h">
    <div class="wrap">
      <div class="grid fill">
        <div class="span-5 stack-6">
          <h2 id="logs-h">SAF-Py finds attacks in your server logs</h2>
          <p class="t-lead">Point SAF-Py at an auth, syslog, Apache or Nginx log. Rules catch brute force, SQL injection, XSS and privilege escalation, and failed logins are counted per IP.</p>
          <ul class="lp-facts">
            <li>The log format is detected from the file</li>
            <li>High and critical findings raise an alert</li>
            <li>The CLI writes alerts to data/alerts.log</li>
          </ul>
        </div>
        <div class="frame frame--split frame--lit span-6 start-7" data-visual>
          <div class="dg" :data-diagram="spec"></div>
        </div>
      </div>
    </div>
  </section>
</template>

<script setup>
const spec = JSON.stringify({
  layout: 'fanin',
  alt: 'Auth, syslog, Apache and Nginx logs go into SAF-Py, which raises an alert for high findings.',
  sources: [
    { label: 'auth.log', icon: 'ui:file-text', sub: 'SSH logins' },
    { label: 'syslog', icon: 'ui:file-text', sub: 'System' },
    { label: 'Apache', icon: 'logos:apache-http', sub: 'Access log' },
    { label: 'Nginx', icon: 'nginx', sub: 'Access log' }
  ],
  target: { label: 'SAF-Py', icon: 'ui:scan-text' },
  then: { label: 'Alert raised', icon: 'ui:bell-ring', meta: '15 high' }
})
</script>
