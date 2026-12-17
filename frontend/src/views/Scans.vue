<template>
  <div class="space-y-6">
    <!-- Filters -->
    <div class="flex items-center gap-4">
      <select v-model="statusFilter" class="input-field">
        <option value="">All Status</option>
        <option value="completed">Completed</option>
        <option value="running">Running</option>
        <option value="pending">Pending</option>
        <option value="failed">Failed</option>
      </select>
      
      <button @click="fetchScans" class="btn-secondary">
        Refresh
      </button>
    </div>

    <!-- Scans Table -->
    <div class="glass-card overflow-hidden">
      <table class="w-full">
        <thead class="bg-slate-800">
          <tr class="text-left text-slate-400 text-sm">
            <th class="px-6 py-4 font-medium">Name</th>
            <th class="px-6 py-4 font-medium">Type</th>
            <th class="px-6 py-4 font-medium">Target</th>
            <th class="px-6 py-4 font-medium">Status</th>
            <th class="px-6 py-4 font-medium">Findings</th>
            <th class="px-6 py-4 font-medium">Risk Score</th>
            <th class="px-6 py-4 font-medium">Created</th>
            <th class="px-6 py-4 font-medium">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr 
            v-for="scan in scans" 
            :key="scan.id"
            class="border-b border-slate-800 hover:bg-slate-800/50"
          >
            <td class="px-6 py-4">
              <router-link :to="`/scans/${scan.id}`" class="font-medium hover:text-primary-400">
                {{ scan.name }}
              </router-link>
            </td>
            <td class="px-6 py-4">
              <span class="badge badge-info">{{ formatScanType(scan.scan_type) }}</span>
            </td>
            <td class="px-6 py-4 text-slate-400 max-w-xs truncate">{{ scan.target }}</td>
            <td class="px-6 py-4">
              <span :class="['badge', `badge-${scan.status}`]">
                {{ scan.status }}
              </span>
            </td>
            <td class="px-6 py-4">
              <div class="flex gap-1">
                <span v-if="scan.critical_count" class="badge badge-critical">{{ scan.critical_count }}</span>
                <span v-if="scan.high_count" class="badge badge-high">{{ scan.high_count }}</span>
                <span v-if="scan.medium_count" class="badge badge-medium">{{ scan.medium_count }}</span>
                <span class="text-slate-400">{{ scan.total_findings }} total</span>
              </div>
            </td>
            <td class="px-6 py-4">
              <span :class="getRiskClass(scan.risk_score)" class="font-bold">
                {{ scan.risk_score?.toFixed(1) }}/10
              </span>
            </td>
            <td class="px-6 py-4 text-slate-400 text-sm">
              {{ formatDate(scan.created_at) }}
            </td>
            <td class="px-6 py-4">
              <div class="flex gap-2">
                <router-link :to="`/scans/${scan.id}`" class="text-primary-400 hover:text-primary-300">
                  View
                </router-link>
                <button 
                  v-if="scan.status === 'running'"
                  @click="cancelScan(scan.id)"
                  class="text-orange-400 hover:text-orange-300"
                >
                  Cancel
                </button>
                <button 
                  @click="deleteScan(scan.id)"
                  class="text-red-400 hover:text-red-300"
                >
                  Delete
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
      
      <div v-if="scans.length === 0" class="empty-state">
        <div>
          <div class="empty-state-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/></svg>
          </div>
          <p>No scans found. Create a scan to begin.</p>
        </div>
      </div>
      
      <div v-if="loading" class="text-center py-12 text-slate-400">
        <p>Loading scans...</p>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted, watch } from 'vue'
import { scansAPI } from '../api'
import { notifyError } from '../notify'

const scans = ref([])
const loading = ref(false)
const statusFilter = ref('')

const POLL_MS = 3000
let pollTimer = null

const fetchScans = async ({ silent = false } = {}) => {
  if (!silent) loading.value = true
  try {
    const params = {}
    if (statusFilter.value) params.status = statusFilter.value
    
    const response = await scansAPI.list(params)
    scans.value = response.data
  } catch (error) {
    if (!silent) notifyError(error, 'Could not load scans')
  } finally {
    loading.value = false
  }
}

// Refresh in the background while any scan is still pending or running
const poll = () => {
  clearTimeout(pollTimer)
  pollTimer = setTimeout(async () => {
    if (scans.value.some(s => ['pending', 'running'].includes(s.status))) {
      await fetchScans({ silent: true })
    }
    poll()
  }, POLL_MS)
}

const cancelScan = async (id) => {
  if (!confirm('Cancel this scan?')) return
  
  try {
    await scansAPI.cancel(id)
    await fetchScans()
  } catch (error) {
    notifyError(error, 'Could not cancel the scan')
  }
}

const deleteScan = async (id) => {
  if (!confirm('Delete this scan and all its findings?')) return
  
  try {
    await scansAPI.delete(id)
    scans.value = scans.value.filter(s => s.id !== id)
  } catch (error) {
    notifyError(error, 'Could not delete the scan')
  }
}

const formatScanType = (type) => {
  return type.replace(/_/g, ' ')
}

const formatDate = (dateStr) => {
  return new Date(dateStr).toLocaleString()
}

const getRiskClass = (score) => {
  if (score >= 8) return 'text-red-400'
  if (score >= 6) return 'text-orange-400'
  if (score >= 4) return 'text-yellow-400'
  return 'text-green-400'
}

watch(statusFilter, () => fetchScans())
onMounted(() => { fetchScans(); poll() })
onUnmounted(() => clearTimeout(pollTimer))
</script>
