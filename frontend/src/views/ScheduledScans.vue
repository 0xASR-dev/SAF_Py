<template>
  <div class="space-y-6">
    <!-- Header -->
    <div class="flex items-center justify-between">
      <h3 class="text-lg font-semibold">Scheduled Scans</h3>
      <button @click="showCreateModal = true" class="btn-primary">
        + New Schedule
      </button>
    </div>

    <!-- Scheduled Scans List -->
    <div class="space-y-4">
      <div 
        v-for="schedule in schedules" 
        :key="schedule.id"
        class="glass-card p-4"
      >
        <div class="flex items-center justify-between">
          <div>
            <h4 class="font-semibold">{{ schedule.name }}</h4>
            <p class="text-sm text-slate-400">{{ schedule.target }}</p>
            <div class="flex gap-4 mt-2 text-xs text-slate-500">
              <span>Type: {{ schedule.scan_type }}</span>
              <span>Cron: {{ schedule.cron_expression }}</span>
              <span>Runs: {{ schedule.run_count }}</span>
            </div>
          </div>
          
          <div class="flex items-center gap-4">
            <div class="text-right text-sm">
              <p v-if="schedule.last_run_at" class="text-slate-400">
                Last: {{ formatDate(schedule.last_run_at) }}
              </p>
              <p v-if="schedule.next_run_at" class="text-slate-300">
                Next: {{ formatDate(schedule.next_run_at) }}
              </p>
            </div>
            
            <button 
              @click="toggleSchedule(schedule.id)"
              :class="schedule.is_active ? 'bg-green-600' : 'bg-slate-600'"
              class="px-4 py-2 rounded-lg text-sm"
            >
              {{ schedule.is_active ? 'Active' : 'Paused' }}
            </button>
            
            <button 
              @click="deleteSchedule(schedule.id)"
              class="text-red-400 hover:text-red-300"
            >
              Delete
            </button>
          </div>
        </div>
      </div>
      
      <div v-if="schedules.length === 0" class="glass-card empty-state">
        <div>
          <div class="empty-state-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><path d="M12 8v5l3 2"/></svg>
          </div>
          <p>No schedules. Create one to automate security checks.</p>
        </div>
      </div>
    </div>

    <!-- Create Modal -->
    <div v-if="showCreateModal" class="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
      <div class="glass-card p-6 w-full max-w-md">
        <h3 class="text-lg font-semibold mb-4">New Scheduled Scan</h3>
        
        <form @submit.prevent="createSchedule" class="space-y-4">
          <div>
            <label for="schedule-name" class="block text-sm text-slate-400 mb-1">Name</label>
            <input id="schedule-name" v-model="newSchedule.name" type="text" class="input-field w-full" required>
          </div>
          
          <div>
            <label for="schedule-target" class="block text-sm text-slate-400 mb-1">Target</label>
            <input id="schedule-target" v-model="newSchedule.target" type="text" class="input-field w-full" placeholder="192.168.1.1" required>
          </div>
          
          <div>
            <label for="schedule-type" class="block text-sm text-slate-400 mb-1">Scan Type</label>
            <select id="schedule-type" v-model="newSchedule.scan_type" class="input-field w-full">
              <option value="port_scan">Port Scan</option>
              <option value="vulnerability_scan">Vulnerability Scan</option>
              <option value="full_scan">Full Scan</option>
            </select>
          </div>
          
          <div>
            <label for="schedule-cron" class="block text-sm text-slate-400 mb-1">Cron Expression</label>
            <input id="schedule-cron" v-model="newSchedule.cron_expression" type="text" class="input-field w-full" placeholder="0 0 * * *">
            <p class="text-xs text-slate-500 mt-1">Example: "0 0 * * *" = Daily at midnight</p>
          </div>
          
          <div class="flex gap-3 pt-4">
            <button type="submit" class="btn-primary flex-1">Create</button>
            <button type="button" @click="showCreateModal = false" class="btn-secondary flex-1">Cancel</button>
          </div>
        </form>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { scheduledAPI } from '../api'
import { notifyError } from '../notify'

const schedules = ref([])
const showCreateModal = ref(false)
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
