<template>
  <div class="space-y-5">
    <div>
      <h3 class="card-title">Scan reports</h3>
      <p class="card-subtitle">
        Generate an HTML, JSON or CSV report for any completed scan, or download one generated earlier.
      </p>
    </div>

    <div v-if="loading" class="space-y-3" aria-busy="true">
      <div v-for="i in 2" :key="i" class="skeleton h-28"></div>
    </div>

    <div v-else-if="!scans.length" class="glass-card empty-state">
      <div>
        <div class="empty-state-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24"><path d="M6 3h9l3 3v15H6z"/><path d="M15 3v4h4M9 12h6M9 16h6"/></svg>
        </div>
        <p class="empty-state-title">No completed scans yet</p>
        <p><router-link to="/scans" class="btn-text">Run a scan</router-link> first, then come back here.</p>
      </div>
    </div>

    <section v-for="scan in scans" :key="scan.id" class="glass-card p-5">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="min-w-0">
          <router-link :to="`/scans/${scan.id}`" class="font-semibold text-[15px] hover:text-primary-400">{{ scan.name }}</router-link>
          <div class="item-meta mt-1.5">
            <span class="badge badge-info">{{ scan.scan_type.replace(/_/g, ' ') }}</span>
            <span><b class="num">{{ scan.total_findings }}</b> findings</span>
            <span>Risk <b class="num">{{ scan.risk_score.toFixed(1) }} / 10</b></span>
            <span>{{ new Date(scan.created_at).toLocaleString() }}</span>
          </div>
        </div>
        <div class="flex flex-wrap gap-2">
          <button
            v-for="format in formats"
            :key="format"
            class="btn-secondary"
            type="button"
            :disabled="busy === `${scan.id}-${format}`"
            @click="generate(scan.id, format)"
          >
            {{ busy === `${scan.id}-${format}` ? 'Generating…' : `New ${format.toUpperCase()}` }}
          </button>
        </div>
      </div>

      <ul v-if="reports[scan.id]?.length" class="mt-4 border-t border-slate-800 divide-y divide-slate-800 text-sm">
        <li v-for="r in reports[scan.id]" :key="r.filename" class="flex flex-wrap items-center justify-between gap-2 py-2.5">
          <span class="font-mono text-[13px] text-slate-300 truncate">{{ r.filename }}</span>
          <span class="flex items-center gap-4 text-slate-500 text-xs">
            <span class="num">{{ (r.size / 1024).toFixed(1) }} KB · {{ new Date(r.created_at).toLocaleString() }}</span>
            <button class="btn-text" type="button" @click="download(scan.id, r.format)">
              <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></svg>
              {{ r.format.toUpperCase() }}
            </button>
          </span>
        </li>
      </ul>
      <p v-else class="mt-4 pt-4 border-t border-slate-800 text-sm text-slate-500">No reports generated for this scan yet.</p>
    </section>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { scansAPI, reportsAPI, generateAndDownloadReport, downloadReport } from '../api'
import { notifyError } from '../notify'

const formats = ['html', 'json', 'csv']
const scans = ref([])
const reports = ref({})
const loading = ref(true)
const busy = ref('')

const loadReports = async (scanId) => {
  const response = await reportsAPI.list(scanId)
  reports.value[scanId] = response.data.reports
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
}

const load = async () => {
  try {
    const response = await scansAPI.list({ status: 'completed', limit: 20 })
    scans.value = response.data
    await Promise.all(scans.value.map(s => loadReports(s.id)))
  } catch (error) {
    notifyError(error, 'Could not load reports')
  } finally {
    loading.value = false
  }
}

const generate = async (scanId, format) => {
  busy.value = `${scanId}-${format}`
  try {
    await generateAndDownloadReport(scanId, format)
    await loadReports(scanId)
  } catch (error) {
    notifyError(error, 'Could not generate the report')
  } finally {
    busy.value = ''
  }
}

const download = async (scanId, format) => {
  try {
    await downloadReport(scanId, format)
  } catch (error) {
    notifyError(error, 'Could not download the report')
  }
}

onMounted(load)
</script>
