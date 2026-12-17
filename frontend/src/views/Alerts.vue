<template>
  <div class="space-y-6">
    <!-- Stats -->
    <div class="grid grid-cols-4 gap-4">
      <div class="glass-card p-4 text-center">
        <p class="text-2xl font-bold text-red-400">{{ stats.critical }}</p>
        <p class="text-sm text-slate-400">Critical</p>
      </div>
      <div class="glass-card p-4 text-center">
        <p class="text-2xl font-bold text-orange-400">{{ stats.high }}</p>
        <p class="text-sm text-slate-400">High</p>
      </div>
      <div class="glass-card p-4 text-center">
        <p class="text-2xl font-bold text-yellow-400">{{ stats.unacknowledged }}</p>
        <p class="text-sm text-slate-400">Unacknowledged</p>
      </div>
      <div class="glass-card p-4 text-center">
        <p class="text-2xl font-bold">{{ stats.total }}</p>
        <p class="text-sm text-slate-400">Total</p>
      </div>
    </div>

    <!-- Filters -->
    <div class="flex items-center gap-4">
      <select v-model="severityFilter" class="input-field">
        <option value="">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      
      <select v-model="acknowledgedFilter" class="input-field">
        <option value="">All Status</option>
        <option value="false">Unacknowledged</option>
        <option value="true">Acknowledged</option>
      </select>
    </div>

    <!-- Alerts List -->
    <div class="space-y-3">
      <div 
        v-for="alert in alerts" 
        :key="alert.id"
        class="glass-card p-4 border-l-4"
        :class="[getBorderClass(alert.severity), { 'opacity-60': alert.acknowledged }]"
      >
        <div class="flex items-start justify-between">
          <div class="flex-1">
            <div class="flex items-center gap-2 mb-2">
              <span :class="['badge', `badge-${alert.severity}`]">{{ alert.severity }}</span>
              <h4 class="font-semibold">{{ alert.title }}</h4>
              <span v-if="alert.acknowledged" class="text-green-400 text-sm">✓ Acknowledged</span>
            </div>
            
            <p class="text-slate-400 text-sm mb-2">{{ alert.message }}</p>
            
            <div class="flex gap-4 text-xs text-slate-500">
              <span>Source: {{ alert.source || 'N/A' }}</span>
              <span>{{ formatDate(alert.created_at) }}</span>
            </div>
          </div>
          
          <div class="flex gap-2 ml-4">
            <button 
              v-if="!alert.acknowledged"
              @click="acknowledgeAlert(alert.id)"
              class="btn-primary text-sm"
            >
              Acknowledge
            </button>
            <button 
              @click="deleteAlert(alert.id)"
              class="btn-danger text-sm"
            >
              Delete
            </button>
          </div>
        </div>
      </div>
      
      <div v-if="alerts.length === 0" class="glass-card p-12 text-center text-slate-400">
        <p class="text-4xl mb-4">✅</p>
        <p>No alerts to display.</p>
      </div>
    </div>
  </div>
</template>

<script setup>
import { notify } from '../notify'
import { ref, onMounted, watch } from 'vue'
import { useAlertStore } from '../stores/alerts'

const alertStore = useAlertStore()

const alerts = ref([])
const stats = ref({ total: 0, unacknowledged: 0, critical: 0, high: 0 })
const severityFilter = ref('')
const acknowledgedFilter = ref('')

const fetchAlerts = async () => {
  const params = {}
  if (severityFilter.value) params.severity = severityFilter.value
  if (acknowledgedFilter.value) params.acknowledged = acknowledgedFilter.value === 'true'
  
  await alertStore.fetchAlerts(params)
  await alertStore.fetchStats()
  
  alerts.value = alertStore.alerts
  stats.value = alertStore.stats
}

const acknowledgeAlert = async (id) => {
  const result = await alertStore.acknowledgeAlert(id)
  if (!result.success) notify(result.error)
  await fetchAlerts()
}

const deleteAlert = async (id) => {
  if (!confirm('Delete this alert?')) return
  const result = await alertStore.deleteAlert(id)
  if (!result.success) notify(result.error)
  await fetchAlerts()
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

const formatDate = (dateStr) => {
  return new Date(dateStr).toLocaleString()
}

watch([severityFilter, acknowledgedFilter], fetchAlerts)
onMounted(fetchAlerts)
</script>
