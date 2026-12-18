<template>
  <div v-if="scan" class="space-y-5">
    <!-- Header -->
    <section class="glass-card p-5">
      <div class="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
        <div class="min-w-0">
          <router-link to="/scans" class="btn-text mb-2 text-slate-400">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M19 12H5M11 6l-6 6 6 6"/></svg>
            All scans
          </router-link>
          <h2 class="text-xl font-semibold tracking-tight mb-2 break-words">{{ scan.name }}</h2>
          <div class="flex flex-wrap items-center gap-3 text-sm text-slate-400">
            <span :class="['badge', `badge-${scan.status}`]">{{ scan.status }}</span>
            <span>Target <b class="font-medium text-slate-300">{{ scan.target }}</b></span>
          </div>
        </div>

        <div class="flex gap-2 shrink-0">
          <button @click="generateReport('csv')" class="btn-secondary" type="button">Export CSV</button>
          <button @click="generateReport('html')" class="btn-primary" type="button">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></svg>
            Download report
          </button>
        </div>
      </div>

      <!-- Stats -->
      <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 mt-5 pt-5 border-t border-slate-800">
        <div>
          <p class="metric-value text-red-400">{{ scan.critical_count }}</p>
          <p class="metric-label">Critical</p>
        </div>
        <div>
          <p class="metric-value text-orange-400">{{ scan.high_count }}</p>
          <p class="metric-label">High</p>
        </div>
        <div>
          <p class="metric-value text-yellow-400">{{ scan.medium_count }}</p>
          <p class="metric-label">Medium</p>
        </div>
        <div>
          <p class="metric-value text-green-400">{{ scan.low_count }}</p>
          <p class="metric-label">Low</p>
        </div>
        <div>
          <p class="metric-value" :class="getRiskClass(scan.risk_score)">
            {{ scan.risk_score?.toFixed(1) }}<span class="text-sm text-slate-500 font-medium"> / 10</span>
          </p>
          <p class="metric-label">Risk score</p>
        </div>
      </div>
    </section>

    <!-- Findings -->
    <section class="glass-card p-5">
      <div class="card-header flex-wrap">
        <h3 class="card-title">Findings <span class="num text-slate-500 font-medium">{{ findings.length }}</span></h3>

        <label for="finding-severity-filter" class="sr-only">Filter by severity</label>
        <select id="finding-severity-filter" v-model="severityFilter" class="input-field text-[13px]">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
      </div>

      <div class="space-y-3">
        <article
          v-for="finding in filteredFindings"
          :key="finding.id"
          class="item-card"
          :class="`item-card-${finding.severity}`"
        >
          <div class="flex flex-wrap items-center gap-2 mb-1.5">
            <span :class="['badge', `badge-${finding.severity}`]">{{ finding.severity }}</span>
            <h4 class="font-semibold text-[15px]">{{ finding.title }}</h4>
          </div>
          <p class="text-slate-400 text-sm leading-relaxed">{{ finding.description }}</p>

          <div v-if="finding.evidence" class="mt-3">
            <p class="text-xs font-medium text-slate-500">Evidence</p>
            <pre class="evidence">{{ finding.evidence }}</pre>
          </div>

          <div v-if="finding.recommendation" class="recommendation">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 18h6M10 21h4M12 3a6 6 0 00-3.5 10.9c.6.4 1 1.1 1 1.8V16h5v-.3c0-.7.4-1.4 1-1.8A6 6 0 0012 3z"/></svg>
            <span><span class="sr-only">Recommendation: </span>{{ finding.recommendation }}</span>
          </div>

          <div v-if="finding.port || finding.service || finding.cve_id" class="item-meta mt-3">
            <span v-if="finding.port">Port <b class="num">{{ finding.port }}</b></span>
            <span v-if="finding.service">Service <b>{{ finding.service }}</b></span>
            <span v-if="finding.cve_id"><b>{{ finding.cve_id }}</b></span>
          </div>
        </article>

        <div v-if="filteredFindings.length === 0" class="empty-state">
          <div>
            <div class="empty-state-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>
            </div>
            <p class="empty-state-title">{{ findings.length ? 'No matching findings' : 'No findings' }}</p>
            <p>{{ findings.length ? 'Try a different severity filter.' : 'This scan found nothing to report.' }}</p>
          </div>
        </div>
      </div>
    </section>
  </div>

  <div v-else class="space-y-5" aria-busy="true">
    <div class="skeleton h-44"></div>
    <div class="skeleton h-72"></div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRoute } from 'vue-router'
import { scansAPI, generateAndDownloadReport } from '../api'
import { notifyError } from '../notify'

const route = useRoute()
const scan = ref(null)
const findings = ref([])
const severityFilter = ref('')

const filteredFindings = computed(() => {
  if (!severityFilter.value) return findings.value
  return findings.value.filter(f => f.severity === severityFilter.value)
})

const POLL_MS = 3000
let pollTimer = null

const isActive = () => scan.value && ['pending', 'running'].includes(scan.value.status)

// Keep refreshing until the scan reaches a final state
const poll = () => {
  clearTimeout(pollTimer)
  pollTimer = setTimeout(async () => {
    if (isActive()) await fetchScan({ silent: true })
    poll()
  }, POLL_MS)
}

const fetchScan = async ({ silent = false } = {}) => {
  try {
    const scanId = route.params.id
    const [scanRes, findingsRes] = await Promise.all([
      scansAPI.get(scanId),
      scansAPI.getFindings(scanId)
    ])
    scan.value = scanRes.data
    findings.value = findingsRes.data
  } catch (error) {
    if (!silent) notifyError(error, 'Could not load the scan')
  }
}

const generateReport = async (format) => {
  try {
    await generateAndDownloadReport(scan.value.id, format)
  } catch (error) {
    notifyError(error, 'Could not generate the report')
  }
}

const getRiskClass = (score) => {
  if (score >= 8) return 'text-red-400'
  if (score >= 6) return 'text-orange-400'
  if (score >= 4) return 'text-yellow-400'
  return 'text-green-400'
}


onMounted(() => { fetchScan(); poll() })
onUnmounted(() => clearTimeout(pollTimer))
</script>
