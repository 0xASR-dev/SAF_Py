import { createApp } from 'vue'
import LandingPage from './LandingPage.vue'
import './landing.css'

// The kit expects header.nav, main and footer.closing as direct children of <body>,
// so the landing page mounts straight into it (the dashboard keeps its own #app entry).
createApp(LandingPage).mount(document.body)

// The kit's behaviour (nav sheet, hover layer, hero entrance, fragments, diagrams, the
// scroll moment) reads the finished DOM, so its scripts load after Vue has rendered.
for (const src of ['system.js', 'motion/motion.js', 'layout/layout.js', 'diagrams/mount.js']) {
  const s = document.createElement('script')
  s.type = 'module'
  s.src = `${import.meta.env.BASE_URL}kit/${src}`
  document.body.appendChild(s)
}
