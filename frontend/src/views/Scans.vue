<template>
  <div class="space-y-5">
    <!-- Filters -->
    <div class="toolbar">
      <label for="scan-status-filter" class="sr-only">Filter by status</label>
      <select id="scan-status-filter" v-model="statusFilter" class="input-field">
        <option value="">All statuses</option>
        <option value="completed">Completed</option>
        <option value="running">Running</option>
        <option value="pending">Pending</option>
        <option value="failed">Failed</option>
      </select>

      <button @click="fetchScans" class="btn-secondary" type="button">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 11a8 8 0 10-2.3 5.7M20 5v6h-6"/></svg>
        Refresh
      </button>
    </div>

    <!-- Scans Table -->
    <div class="glass-card overflow-x-auto">
      <table class="data-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Target</th>
            <th>Status</th>
            <th>Findings</th>
            <th>Risk score</th>
            <th>Created</th>
            <th><span class="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="scan in scans" :key="scan.id">
            <td class="whitespace-nowrap">
              <router-link :to="`/scans/${scan.id}`" class="font-medium hover:text-primary-400">
                {{ scan.name }}
              </router-link>
            </td>
            <td><span class="badge badge-info">{{ formatScanType(scan.scan_type) }}</span></td>
            <td class="text-slate-400 max-w-[16rem] truncate" :title="scan.target">{{ scan.target }}</td>
            <td><span :class="['badge', `badge-${scan.status}`]">{{ scan.status }}</span></td>
            <td>
              <div class="flex items-center gap-1.5">
                <span v-if="scan.critical_count" class="badge badge-critical num">{{ scan.critical_count }}</span>
                <span v-if="scan.high_count" class="badge badge-high num">{{ scan.high_count }}</span>
                <span v-if="scan.medium_count" class="badge badge-medium num">{{ scan.medium_count }}</span>
                <span class="num text-slate-400 whitespace-nowrap">{{ scan.total_findings }} total</span>
              </div>
            </td>
            <td>
              <span :class="getRiskClass(scan.risk_score)" class="num font-semibold whitespace-nowrap">
                {{ scan.risk_score?.toFixed(1) }} / 10
              </span>
            </td>
            <td class="text-slate-400 whitespace-nowrap">{{ formatDate(scan.created_at) }}</td>
            <td>
              <div class="flex justify-end gap-3">
                <router-link :to="`/scans/${scan.id}`" class="btn-text">View</router-link>
                <button
                  v-if="scan.status === 'running'"
                  @click="cancelScan(scan.id)"
                  class="btn-text btn-text-warning"
                  type="button"
                >Cancel</button>
                <button @click="deleteScan(scan.id)" class="btn-text btn-text-danger" type="button">Delete</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>

      <div v-if="loading && scans.length === 0" class="space-y-2 p-4">
        <div v-for="i in 4" :key="i" class="skeleton h-10"></div>
      </div>
      <div v-else-if="scans.length === 0" class="empty-state">
        <div>
          <div class="empty-state-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/></svg>
          </div>
          <p class="empty-state-title">No scans found</p>
          <p>{{ statusFilter ? 'Try a different status filter.' : 'Use New scan in the top bar to start one.' }}</p>
        </div>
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
