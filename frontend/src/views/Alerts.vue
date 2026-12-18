<template>
  <div class="space-y-5">
    <!-- Stats -->
    <div class="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <div class="glass-card metric">
        <p class="metric-value text-red-400">{{ stats.critical ?? 0 }}</p>
        <p class="metric-label">Critical</p>
      </div>
      <div class="glass-card metric">
        <p class="metric-value text-orange-400">{{ stats.high ?? 0 }}</p>
        <p class="metric-label">High</p>
      </div>
      <div class="glass-card metric">
        <p class="metric-value text-yellow-400">{{ stats.unacknowledged ?? 0 }}</p>
        <p class="metric-label">Unacknowledged</p>
      </div>
      <div class="glass-card metric">
        <p class="metric-value">{{ stats.total ?? 0 }}</p>
        <p class="metric-label">Total</p>
      </div>
    </div>

    <!-- Filters -->
    <div class="toolbar">
      <label for="alert-severity-filter" class="sr-only">Filter by severity</label>
      <select id="alert-severity-filter" v-model="severityFilter" class="input-field">
        <option value="">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>

      <label for="alert-ack-filter" class="sr-only">Filter by status</label>
      <select id="alert-ack-filter" v-model="acknowledgedFilter" class="input-field">
        <option value="">All statuses</option>
        <option value="false">Unacknowledged</option>
        <option value="true">Acknowledged</option>
      </select>
    </div>

    <!-- Alerts List -->
    <div class="space-y-3">
      <article
        v-for="alert in alerts"
        :key="alert.id"
        class="item-card"
        :class="[`item-card-${alert.severity}`, { 'item-card-muted': alert.acknowledged }]"
      >
        <div class="flex flex-col sm:flex-row sm:items-start gap-4">
          <div class="flex-1 min-w-0">
            <div class="flex flex-wrap items-center gap-2 mb-1.5">
              <span :class="['badge', `badge-${alert.severity}`]">{{ alert.severity }}</span>
              <h4 class="font-semibold text-[15px]">{{ alert.title }}</h4>
              <span v-if="alert.acknowledged" class="inline-flex items-center gap-1 text-green-400 text-xs font-medium">
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>
                Acknowledged
              </span>
            </div>

            <p class="text-slate-400 text-sm mb-2.5 leading-relaxed">{{ alert.message }}</p>

            <div class="item-meta">
              <span>Source <b>{{ alert.source || 'N/A' }}</b></span>
              <span>{{ formatDate(alert.created_at) }}</span>
            </div>
          </div>

          <div class="flex gap-2 shrink-0">
            <button
              v-if="!alert.acknowledged"
              @click="acknowledgeAlert(alert.id)"
              class="btn-secondary"
              type="button"
            >Acknowledge</button>
            <button @click="deleteAlert(alert.id)" class="btn-danger" type="button">Delete</button>
          </div>
        </div>
      </article>

      <div v-if="alerts.length === 0" class="glass-card empty-state">
        <div>
          <div class="empty-state-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>
          </div>
          <p class="empty-state-title">All clear</p>
          <p>No alerts match these filters.</p>
        </div>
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


const formatDate = (dateStr) => {
  return new Date(dateStr).toLocaleString()
}

watch([severityFilter, acknowledgedFilter], fetchAlerts)
onMounted(fetchAlerts)
</script>
