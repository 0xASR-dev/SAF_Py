<template>
  <div v-if="scan" class="space-y-6">
    <!-- Header -->
    <div class="glass-card p-6">
      <div class="flex items-start justify-between">
        <div>
          <h2 class="text-2xl font-bold mb-2">{{ scan.name }}</h2>
          <div class="flex items-center gap-4 text-slate-400">
            <span>Target: {{ scan.target }}</span>
            <span :class="['badge', `badge-${scan.status}`]">{{ scan.status }}</span>
          </div>
        </div>
        
        <div class="flex gap-3">
          <button @click="generateReport('html')" class="btn-primary">
            Download Report
          </button>
          <button @click="generateReport('csv')" class="btn-secondary">
            Export CSV
          </button>
        </div>
      </div>
      
      <!-- Stats -->
      <div class="grid grid-cols-5 gap-4 mt-6">
        <div class="text-center">
          <p class="text-3xl font-bold text-red-400">{{ scan.critical_count }}</p>
          <p class="text-sm text-slate-400">Critical</p>
        </div>
        <div class="text-center">
          <p class="text-3xl font-bold text-orange-400">{{ scan.high_count }}</p>
          <p class="text-sm text-slate-400">High</p>
        </div>
        <div class="text-center">
          <p class="text-3xl font-bold text-yellow-400">{{ scan.medium_count }}</p>
          <p class="text-sm text-slate-400">Medium</p>
        </div>
        <div class="text-center">
          <p class="text-3xl font-bold text-green-400">{{ scan.low_count }}</p>
          <p class="text-sm text-slate-400">Low</p>
        </div>
        <div class="text-center">
          <p class="text-3xl font-bold" :class="getRiskClass(scan.risk_score)">
            {{ scan.risk_score?.toFixed(1) }}
          </p>
          <p class="text-sm text-slate-400">Risk Score</p>
        </div>
      </div>
    </div>

    <!-- Findings -->
    <div class="glass-card p-6">
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold">Findings ({{ findings.length }})</h3>
        
        <select v-model="severityFilter" class="input-field">
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
      </div>
      
      <div class="space-y-4">
        <div 
          v-for="finding in filteredFindings" 
          :key="finding.id"
          class="p-4 bg-slate-800 rounded-lg border-l-4"
          :class="getBorderClass(finding.severity)"
        >
          <div class="flex items-start justify-between">
            <div class="flex-1">
              <div class="flex items-center gap-2 mb-2">
                <span :class="['badge', `badge-${finding.severity}`]">{{ finding.severity }}</span>
                <h4 class="font-semibold">{{ finding.title }}</h4>
              </div>
              <p class="text-slate-400 text-sm mb-2">{{ finding.description }}</p>
              
              <div v-if="finding.evidence" class="mt-2">
                <p class="text-xs text-slate-500 mb-1">Evidence:</p>
                <pre class="text-xs bg-dark-200 p-2 rounded overflow-x-auto">{{ finding.evidence }}</pre>
              </div>
              
              <div v-if="finding.recommendation" class="mt-2 text-sm text-green-400">
                💡 {{ finding.recommendation }}
              </div>
              
              <div class="flex gap-4 mt-3 text-xs text-slate-500">
                <span v-if="finding.port">Port: {{ finding.port }}</span>
                <span v-if="finding.service">Service: {{ finding.service }}</span>
                <span v-if="finding.cve_id">{{ finding.cve_id }}</span>
              </div>
            </div>
          </div>
        </div>
        
        <div v-if="filteredFindings.length === 0" class="text-center py-8 text-slate-400">
          No findings match the filter.
        </div>
      </div>
    </div>
  </div>
  
  <div v-else class="text-center py-12 text-slate-400">
    Loading scan details...
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { useRoute } from 'vue-router'
import { scansAPI, reportsAPI } from '../api'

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
    if (isActive()) await fetchScan()
    poll()
  }, POLL_MS)
}

const fetchScan = async () => {
  try {
    const scanId = route.params.id
    const [scanRes, findingsRes] = await Promise.all([
      scansAPI.get(scanId),
      scansAPI.getFindings(scanId)
    ])
    scan.value = scanRes.data
    findings.value = findingsRes.data
  } catch (error) {
    console.error('Failed to fetch scan:', error)
  }
}

const generateReport = async (format) => {
  try {
    await reportsAPI.generate({
      scan_id: scan.value.id,
      format: format
    })
    
    // Download the report
    const response = await reportsAPI.download(scan.value.id, format)
    const blob = new Blob([response.data])
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `scan_${scan.value.id}.${format}`
    a.click()
    window.URL.revokeObjectURL(url)
  } catch (error) {
    console.error('Failed to generate report:', error)
  }
}

const getRiskClass = (score) => {
  if (score >= 8) return 'text-red-400'
  if (score >= 6) return 'text-orange-400'
  if (score >= 4) return 'text-yellow-400'
  return 'text-green-400'
}

const getBorderClass = (severity) => {
  const classes = {
    critical: 'border-red-500',
    high: 'border-orange-500',
    medium: 'border-yellow-500',
    low: 'border-green-500',
    info: 'border-blue-500'
  }
  return classes[severity] || 'border-slate-500'
}

onMounted(() => { fetchScan(); poll() })
onUnmounted(() => clearTimeout(pollTimer))
</script>
