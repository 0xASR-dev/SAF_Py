<template>
  <!-- faq on the surface band: the page's split, every answer open -->
  <section class="section ground-surface" id="faq" aria-labelledby="faq-h">
    <div class="wrap">
      <div class="grid fill">
        <div class="span-5 stack-6">
          <h2 id="faq-h">Questions</h2>
          <p class="t-lead">What people ask before they run SAF-Py on their own network.</p>
        </div>
        <div class="faq span-6 start-7">
          <div v-for="item in items" :key="item.q" class="faq__item">
            <h3>{{ item.q }}</h3>
            <p>{{ item.a }}</p>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>

<script setup>
const items = [
  { q: 'Is SAF-Py free?', a: 'Yes. It is open source under the MIT licence.' },
  { q: 'Which hosts can SAF-Py scan?', a: 'Only networks listed in config.yaml: private ranges and 127.0.0.0/8 by default.' },
  { q: 'Does SAF-Py send data off my machine?', a: 'Only a product name and version, to the NVD. Set cve_lookup to false to stop it.' },
  { q: 'Does SAF-Py send email alerts?', a: 'Not yet. Alerts show in the dashboard; the sender is not connected.' },
  { q: 'Can SAF-Py scan hosts I do not own?', a: 'No. Scan only systems you own or have written permission to test.' }
]
</script>
