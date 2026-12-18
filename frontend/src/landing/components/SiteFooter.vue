<template>
  <!-- footer-statement: the close (close-type) and the directory in one last screen on the lit ground -->
  <footer class="footer closing footer--statement" id="contact" aria-labelledby="close-h">
    <div class="wrap">
      <div class="closing__cta close--type">
        <div class="section-head">
          <h2 id="close-h">Run SAF-Py on your own network</h2>
          <p class="t-small muted">Free under the MIT licence. Needs Python 3.11 and Node 22.</p>
        </div>
        <a class="btn btn--primary btn--xl btn--wide" :href="primary.href">{{ primary.label }}<svg class="m-arrow" viewBox="0 0 12 12" aria-hidden="true"><path class="m-arrow__stem" d="M1 6h8"/><path class="m-arrow__head" d="M4.5 2.5 8 6l-3.5 3.5"/></svg></a>
      </div>
      <div class="closing__links">
        <div class="grid">
          <div class="span-4 stack-4">
            <a class="nav__logo" href="#top">SAF-Py</a>
            <p class="footer__lede">A security scanner you run yourself.</p>
          </div>
          <div class="span-2 start-7 footer__col"><h3>Product</h3><ul><li><a href="#scans">Scans</a></li><li><a href="#logs">Logs</a></li></ul></div>
          <div class="span-2 footer__col"><h3>Start</h3><ul><li><a href="#setup">Setup</a></li><li><a href="#faq">Questions</a></li></ul></div>
          <div class="span-2 footer__col"><h3>{{ signIn ? 'Account' : 'Code' }}</h3><ul><li v-if="signIn"><a :href="signIn">Sign in</a></li><li><a :href="primary.href">{{ primary.label }}</a></li></ul></div>
        </div>
        <div class="footer__legal">
          <span>&copy; 2026 SAF-Py &nbsp; MIT licence</span>
          <div class="socials"></div>
        </div>
      </div>
    </div>
  </footer>
</template>

<script setup>
import { primary, signIn } from '../links.js'
</script>
