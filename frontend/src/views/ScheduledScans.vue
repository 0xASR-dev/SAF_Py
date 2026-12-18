<template>
  <div class="space-y-5">
    <!-- Header -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h3 class="card-title">Recurring scans</h3>
        <p class="card-subtitle">Run checks automatically on a cron schedule.</p>
      </div>
      <button @click="showCreateModal = true" class="btn-primary" type="button">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>
        New schedule
      </button>
    </div>

    <!-- Scheduled Scans List -->
    <div class="space-y-3">
      <article v-for="schedule in schedules" :key="schedule.id" class="item-card">
        <div class="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div class="min-w-0">
            <h4 class="font-semibold text-[15px]">{{ schedule.name }}</h4>
            <p class="text-sm text-slate-400 mt-0.5 truncate">{{ schedule.target }}</p>
            <div class="item-meta mt-2.5">
              <span class="badge badge-info">{{ schedule.scan_type.replace(/_/g, ' ') }}</span>
              <span>Cron <b class="font-mono">{{ schedule.cron_expression }}</b></span>
              <span>Runs <b class="num">{{ schedule.run_count }}</b></span>
            </div>
          </div>

          <div class="flex flex-wrap items-center gap-5">
            <dl class="text-xs text-slate-500 md:text-right space-y-0.5">
              <div v-if="schedule.last_run_at"><dt class="inline">Last </dt><dd class="inline text-slate-400">{{ formatDate(schedule.last_run_at) }}</dd></div>
              <div v-if="schedule.next_run_at"><dt class="inline">Next </dt><dd class="inline text-slate-300">{{ formatDate(schedule.next_run_at) }}</dd></div>
            </dl>

            <button
              type="button"
              role="switch"
              class="switch"
              :aria-checked="String(!!schedule.is_active)"
              @click="toggleSchedule(schedule.id)"
            >
              <span class="switch-track" aria-hidden="true"></span>
              <span class="w-12 text-left">{{ schedule.is_active ? 'Active' : 'Paused' }}</span>
            </button>

            <button @click="deleteSchedule(schedule.id)" class="btn-text btn-text-danger" type="button">Delete</button>
          </div>
        </div>
      </article>

      <div v-if="schedules.length === 0" class="glass-card empty-state">
        <div>
          <div class="empty-state-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><path d="M12 8v5l3 2"/></svg>
          </div>
          <p class="empty-state-title">No schedules yet</p>
          <p>Create one to automate security checks.</p>
        </div>
      </div>
    </div>

    <!-- Create Modal -->
    <div v-if="showCreateModal" class="modal-backdrop" @click.self="showCreateModal = false">
      <div class="modal-panel max-w-md" role="dialog" aria-modal="true" aria-labelledby="schedule-title">
        <h3 id="schedule-title" class="modal-title">New scheduled scan</h3>
        <p class="modal-subtitle">The scan runs every time the cron expression matches.</p>

        <form @submit.prevent="createSchedule" class="space-y-4">
          <div>
            <label for="schedule-name" class="field-label">Name</label>
            <input id="schedule-name" v-model="newSchedule.name" type="text" class="input-field w-full" placeholder="Nightly port scan" required ref="firstField">
          </div>

          <div>
            <label for="schedule-target" class="field-label">Target</label>
            <input id="schedule-target" v-model="newSchedule.target" type="text" class="input-field w-full" placeholder="192.168.1.1" required>
          </div>

          <div>
            <label for="schedule-type" class="field-label">Scan type</label>
            <select id="schedule-type" v-model="newSchedule.scan_type" class="input-field w-full">
              <option value="port_scan">Port scan</option>
              <option value="vulnerability_scan">Vulnerability scan</option>
              <option value="full_scan">Full scan</option>
            </select>
          </div>

          <div>
            <label for="schedule-cron" class="field-label">Cron expression</label>
            <input id="schedule-cron" v-model="newSchedule.cron_expression" type="text" class="input-field w-full font-mono" placeholder="0 0 * * *">
            <p class="field-hint"><code class="text-slate-300">0 0 * * *</code> runs daily at midnight.</p>
          </div>

          <div class="modal-actions">
            <button type="button" @click="showCreateModal = false" class="btn-secondary">Cancel</button>
            <button type="submit" class="btn-primary">Create schedule</button>
          </div>
        </form>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, watch, nextTick } from 'vue'
import { onKeyStroke } from '@vueuse/core'
import { scheduledAPI } from '../api'
import { notifyError } from '../notify'

const schedules = ref([])
const showCreateModal = ref(false)
const firstField = ref(null)
watch(showCreateModal, async (open) => { if (open) { await nextTick(); firstField.value?.focus() } })
onKeyStroke('Escape', () => { showCreateModal.value = false })
const newSchedule = ref({
  name: '',
  target: '',
  scan_type: 'port_scan',
  cron_expression: '0 0 * * *'
})

const fetchSchedules = async () => {
  try {
    const response = await scheduledAPI.list()
    schedules.value = response.data
  } catch (error) {
    notifyError(error, 'Could not load scheduled scans')
  }
}

const createSchedule = async () => {
  try {
    await scheduledAPI.create(newSchedule.value)
    showCreateModal.value = false
    newSchedule.value = { name: '', target: '', scan_type: 'port_scan', cron_expression: '0 0 * * *' }
    await fetchSchedules()
  } catch (error) {
    notifyError(error, 'Could not create the schedule')
  }
}

const toggleSchedule = async (id) => {
  try {
    await scheduledAPI.toggle(id)
    await fetchSchedules()
  } catch (error) {
    notifyError(error, 'Could not change the schedule')
  }
}

const deleteSchedule = async (id) => {
  if (!confirm('Delete this scheduled scan?')) return
  
  try {
    await scheduledAPI.delete(id)
    schedules.value = schedules.value.filter(s => s.id !== id)
  } catch (error) {
    notifyError(error, 'Could not delete the schedule')
  }
}

const formatDate = (dateStr) => {
  return new Date(dateStr).toLocaleString()
}

onMounted(fetchSchedules)
</script>
