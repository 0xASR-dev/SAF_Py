<template>
  <div class="space-y-6">
    <div class="glass-card p-6">
      <h3 class="text-lg font-semibold mb-1">Reports</h3>
      <p class="text-slate-400 text-sm">
        Generate an HTML, JSON or CSV report for any completed scan, or download one generated earlier.
      </p>
    </div>

    <div v-if="loading" class="text-slate-400">Loading completed scans...</div>

    <div v-else-if="!scans.length" class="glass-card p-6 text-slate-400">
      No completed scans yet. <router-link to="/scans" class="text-primary-400 hover:underline">Run a scan</router-link> first.
    </div>

    <div v-for="scan in scans" :key="scan.id" class="glass-card p-6">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div>
          <router-link :to="`/scans/${scan.id}`" class="text-white font-medium hover:underline">{{ scan.name }}</router-link>
          <p class="text-sm text-slate-400">
            {{ scan.scan_type.replace(/_/g, ' ') }} · {{ scan.total_findings }} findings ·
            risk {{ scan.risk_score.toFixed(1) }}/10 · {{ new Date(scan.created_at).toLocaleString() }}
          </p>
        </div>
        <div class="flex gap-2">
          <button
            v-for="format in formats"
            :key="format"
            class="btn-secondary text-sm"
            :disabled="busy === `${scan.id}-${format}`"
            @click="generate(scan.id, format)"
          >
            {{ busy === `${scan.id}-${format}` ? 'Generating...' : `New ${format.toUpperCase()}` }}
          </button>
        </div>
      </div>

      <ul v-if="reports[scan.id]?.length" class="mt-4 divide-y divide-slate-800 text-sm">
        <li v-for="r in reports[scan.id]" :key="r.filename" class="flex items-center justify-between py-2">
          <span class="text-slate-300">{{ r.filename }}</span>
          <span class="flex items-center gap-4 text-slate-500">
            {{ (r.size / 1024).toFixed(1) }} KB · {{ new Date(r.created_at).toLocaleString() }}
            <button class="text-primary-400 hover:underline" @click="download(scan.id, r.format)">
              Download latest {{ r.format.toUpperCase() }}
            </button>
          </span>
        </li>
      </ul>
      <p v-else class="mt-4 text-sm text-slate-500">No reports generated for this scan yet.</p>
    </div>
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
